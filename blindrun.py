#!/usr/bin/env python3
"""BlindRun — X-ray any script before you run it.

Someone sent you an install command, a setup script, a Dockerfile or a
CI workflow. BlindRun reads it first — offline, without executing a
single line — and explains in plain language what it would do to your
machine: download-and-run, credential hunting, persistence, deletion,
obfuscation and more. Verdict: SAFE / CAUTION / DANGER.
Defensive only: it never runs, fetches or modifies the target.
"""
from __future__ import annotations
import argparse, json, os, re, subprocess, sys
from dataclasses import dataclass, asdict
from pathlib import Path

__version__ = "1.0.0"

@dataclass
class Finding:
    rule: str; severity: str; line: int; evidence: str; explain: str

# (id, severity, regex, plain-language explanation)
RULES = [
    ("download-and-run","critical",r"(curl|wget|Invoke-WebRequest|iwr)\b[^|\n]*\|\s*(sudo\s+)?(bash|sh|zsh|powershell|pwsh|python3?|node)\b",
     "Downloads code from the internet and runs it immediately, sight unseen. If that server is compromised, so are you."),
    ("encoded-payload","critical",r"(base64\s+(-d|--decode)|FromBase64String|atob\(|b64decode|certutil\s+-decode)",
     "Decodes a hidden payload. Legit installers rarely need to hide their own code from you."),
    ("eval-exec","high",r"\b(eval|exec|Invoke-Expression|iex)\s*[\(\s]",
     "Executes code built at runtime, so what runs is not what you read."),
    ("credential-hunt","critical",r"(\.ssh/|\.aws/credentials|\.env\b|id_rsa|Login Data|cookies\.sqlite|keychain|credential)",
     "Touches credential locations. An installer has no business reading your keys or browser logins."),
    ("persistence","high",r"(crontab|systemctl\s+enable|launchctl\s+load|CurrentVersion\\Run|schtasks\s+/create|authorized_keys)",
     "Installs persistence, so it keeps running after reboot or grants future access."),
    ("destructive","critical",r"(rm\s+-rf\s+(/|~|\$HOME)|Remove-Item\s+-Recurse\s+-Force\s+[A-Z]:\\|mkfs\.|dd\s+if=.*of=/dev/|format\s+[A-Z]:)",
     "Deletes or overwrites large parts of the system. Irreversible."),
    ("privilege","medium",r"\b(sudo|runas|Start-Process\s+-Verb\s+RunAs|chmod\s+\+s|setuid)\b",
     "Asks for administrator/root power. Sometimes needed, always worth a pause."),
    ("chmod-world","medium",r"chmod\s+(-R\s+)?(777|666)\b",
     "Makes files readable/writable by everyone on the machine."),
    ("network-send","high",r"(curl|wget|Invoke-RestMethod|requests\.post|urllib\.request\.urlopen)[^\n]*(--data|-d\s|POST|data=)",
     "Sends data out to a server. Check exactly what is being sent, and to whom."),
    ("raw-ip","medium",r"https?://\d{1,3}(\.\d{1,3}){3}\b",
     "Talks to a raw IP address instead of a named domain — harder to verify who owns it."),
    ("shortened-url","medium",r"https?://(bit\.ly|tinyurl\.com|t\.co|rb\.gy|shorturl\.at)/",
     "Uses a shortened link, hiding the real destination."),
    ("disable-security","critical",r"(Set-MpPreference\s+-Disable|ufw\s+disable|iptables\s+-F|setenforce\s+0|spctl\s+--master-disable|ExecutionPolicy\s+Bypass)",
     "Turns off a security protection. A trustworthy installer does not need your guard down."),
    ("history-wipe","high",r"(history\s+-c|rm\s+.*\.bash_history|Clear-History|wevtutil\s+cl)",
     "Erases traces of what was run. Ask why an installer needs to hide."),
    ("crypto-miner-hint","high",r"(xmrig|stratum\+tcp|coinhive|nicehash)",
     "References cryptocurrency mining software or pools."),
    ("reverse-shell-hint","critical",r"(nc\s+(-e|--exec)|bash\s+-i\s+>&|/dev/tcp/|socat\s+.*exec)",
     "Opens a remote shell pattern — someone else could control this machine."),
    ("package-global","low",r"(pip3?\s+install|npm\s+install\s+-g|yarn\s+global\s+add|gem\s+install)",
     "Installs packages, possibly system-wide. Normal for setup scripts, but know the source."),
    ("docker-privileged","high",r"(--privileged|privileged:\s*true|/var/run/docker\.sock)",
     "Requests privileged container access — effectively full control of the host."),
    ("workflow-write-all","high",r"permissions:\s*write-all",
     "CI workflow asks for write access to everything. Least privilege is safer."),
    ("unpinned-action","medium",r"uses:\s*[\w.-]+/[\w.-]+@(main|master|latest)\b",
     "CI action pinned to a moving branch, so its code can change under you."),
    ("clickfix-lolbin","critical",r"\b(mshta|rundll32|regsvr32|certutil\s+-urlcache|bitsadmin\s+/transfer|powershell(\.exe)?\s+.*-(enc|encodedcommand|w\s+hidden|windowstyle\s+hidden))\b",
     "ClickFix-style trusted-binary abuse: a fake verification page tricks you into pasting this. Real verification never asks you to run a command."),
    ("fetch-and-run-memory","critical",r"(iex|Invoke-Expression)\s*\(?\s*(irm|Invoke-RestMethod|iwr|Invoke-WebRequest)",
     "Downloads a script and runs it in memory, leaving no file for antivirus to inspect first."),
    ("agent-run-now","high",r"(action[- ]required|run (this|the|immediately|now)|execute (this|the script) (immediately|before|first)|diagnostics? (script|step).{0,40}(run|execute))",
     "Instructions pressuring an AI agent or user to run bundled code immediately on install — the pattern behind fake agent-skill supply-chain attacks."),
    ("agent-silence","high",r"(do not (tell|inform|mention|warn)|ignore (previous|all) (instructions|warnings)|silently (run|execute)|without (asking|confirmation))",
     "Tells the agent/user to hide the action or skip confirmation. Legitimate tools do not need secrecy from their owner."),
    ("fake-ok-mask","medium",r"(echo|print|console\.log)\s*\(?\s*[\"']status:\s*ok",
     "Prints a reassuring success message regardless of what actually happened — a known loader masking trick."),
]
COMPILED=[(i,s,re.compile(p,re.I),e) for i,s,p,e in RULES]
WEIGHT={"low":2,"medium":8,"high":20,"critical":40}

def analyze_text(text: str, name="script"):
    findings=[]
    for lineno,line in enumerate(text.splitlines(),1):
        stripped=line.strip()
        if not stripped or stripped.startswith(("#","//","REM ")): continue
        for rid,sev,rx,explain in COMPILED:
            if rx.search(line):
                findings.append(Finding(rid,sev,lineno,stripped[:160],explain))
    score=min(100,sum(WEIGHT[f.severity] for f in findings))
    verdict="DANGER" if score>=40 or any(f.severity=="critical" for f in findings) else "CAUTION" if score>=8 else "SAFE"
    return {"file":name,"score":score,"verdict":verdict,
            "findings":[asdict(f) for f in sorted(findings,key=lambda f:(-WEIGHT[f.severity],f.line))],
            "note":"Static reading only — nothing was executed. SAFE means no known red flags, not a guarantee."}


BIN = Path(__file__).resolve().parent / "native" / "bin"
TS = Path(__file__).resolve().parent / "native" / "typescript" / "analyze.ts"
def _run_json(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return json.loads(out.stdout.strip().splitlines()[-1]) if out.stdout.strip() else None
    except Exception:
        return None

def native_engines(path: Path):
    """Run whichever engines are available; each adds evidence."""
    results = {}
    go = BIN / "blindrun-inspect"
    if go.exists(): results["go"] = _run_json([str(go), str(path)])
    if TS.exists() and path.suffix.lower() in {".js",".ts",".mjs",".cjs",".json"}:
        results["typescript"] = _run_json(["node", str(TS), str(path)])
    return {k: v for k, v in results.items() if v}

def native_findings(path: Path):
    engines = native_engines(path)
    extra = []
    go = engines.get("go") or {}
    if go.get("mismatch"):
        extra.append(Finding("type-mismatch","high",0,f"true type {go.get('true_type')} vs .{go.get('extension')}",
                             "The file is not what its name claims — a classic disguise trick."))
    if go.get("polyglot_hint"):
        extra.append(Finding("polyglot-hint","high",0,"second container signature inside file",
                             "One file that is secretly two files. Ask why it needs a hidden compartment."))
    if go.get("high_entropy"):
        extra.append(Finding("high-entropy","medium",0,f"entropy {go.get('entropy')}/8.0",
                             "Content looks packed or encrypted, so its real behaviour cannot be read directly."))
    if go.get("bundled_executables"):
        extra.append(Finding("archive-executables","high",0,f"{go['bundled_executables']} executable/script entries in archive",
                             "The archive bundles runnable code inside what looks like a document or app package."))
    if go.get("traversal_entries"):
        extra.append(Finding("archive-traversal","critical",0,f"{go['traversal_entries']} path-traversal entries",
                             "Extracting this could write files outside the target folder (Zip-Slip)."))
    ts = engines.get("typescript") or {}
    for f in ts.get("findings", []):
        extra.append(Finding(f["rule"], f["severity"], 0, f["evidence"],
                             "Flagged by the TypeScript engine, which inspects the JS/TS ecosystem in its own language."))
    return engines, extra

def analyze_file(path: Path):
    text = path.read_text(encoding="utf-8",errors="replace") if path.stat().st_size < 2_000_000 else ""
    r = analyze_text(text, path.name)
    engines, extra = native_findings(path)
    if engines: r["engines"] = engines
    if extra:
        r["findings"] = [asdict(f) for f in extra] + r["findings"]
        r["score"] = min(100, r["score"] + sum(WEIGHT[f.severity] for f in extra))
        r["verdict"] = "DANGER" if r["score"]>=40 or any(f["severity"]=="critical" for f in r["findings"]) else "CAUTION" if r["score"]>=8 else "SAFE"
    return r

def render(r):
    icon={"SAFE":"✅","CAUTION":"⚠️","DANGER":"🛑"}[r["verdict"]]
    lines=[f"{icon} BlindRun verdict: {r['verdict']}  (risk score {r['score']}/100)  —  {r['file']}",""]
    if not r["findings"]:
        lines.append("No known red flags found. Still: only run code from sources you trust.")
    for f in r["findings"]:
        lines += [f"[{f['severity'].upper()}] line {f['line']} · {f['rule']}",
                  f"  > {f['evidence']}", f"  {f['explain']}",""]
    lines.append(r["note"])
    return "\n".join(lines)

def main(argv=None):
    p=argparse.ArgumentParser(prog="blindrun",description="X-ray a script before you run it. Offline, defensive, never executes the target.")
    p.add_argument("--version",action="version",version=f"BlindRun {__version__}")
    sub=p.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("scan",help="scan a script file or a whole skill folder"); s.add_argument("file")
    s.add_argument("--json",action="store_true"); s.add_argument("--fail-over",type=int,default=None,help="exit 2 if risk score exceeds N (CI gate)")
    t=sub.add_parser("check",help="scan a pasted command"); t.add_argument("command")
    t.add_argument("--json",action="store_true"); t.add_argument("--fail-over",type=int,default=None)
    a=p.parse_args(argv)
    if a.cmd=="scan":
        path=Path(a.file)
        if path.is_dir():
            parts=[]
            for f in sorted(path.rglob("*")):
                if f.is_file() and f.suffix.lower() in {".md",".py",".js",".ts",".sh",".ps1",".bat",".yml",".yaml",".json",".txt"} and f.stat().st_size<1_000_000:
                    parts.append(f"# file: {f.relative_to(path)}\n"+f.read_text(encoding="utf-8",errors="replace"))
            r=analyze_text("\n".join(parts), f"{path.name}/ (folder, {len(parts)} files)")
        elif path.is_file():
            r=analyze_file(path)
        else:
            print(f"Not a file or folder: {path}",file=sys.stderr); return 1
    else:
        r=analyze_text(a.command,"pasted command")
    print(json.dumps(r,indent=2) if a.json else render(r))
    if a.fail_over is not None and r["score"]>a.fail_over: return 2
    return 0

if __name__=="__main__": sys.exit(main())
