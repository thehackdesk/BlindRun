<p align="center"><img src="assets/banner-animated.svg" alt="BlindRun — X-ray any script before you run it" width="100%"></p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-34d399" alt="MIT">
  <img src="https://img.shields.io/badge/python-3.10%2B-a78bfa" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-none-22d3ee" alt="No dependencies">
  <img src="https://img.shields.io/badge/executes-never-f472b6" alt="Never executes">
  <img src="https://img.shields.io/badge/rules-24-f59e0b" alt="24 rules">
  <img src="https://img.shields.io/badge/tests-19%2F19-34d399" alt="Tests 19/19">
</p>

<p align="center"><strong>Someone sent you an install command. BlindRun reads it first — so you don't run it blind.</strong></p>

Every tutorial, forum answer and “one-line install” asks you to paste a
command you did not write into a terminal with your full permissions.
`curl … | sudo bash` is normal now. So is the occasional malicious or
compromised script hiding inside that habit.

BlindRun is a defensive, offline X-ray for that moment. It reads a shell,
PowerShell, batch or Python script, a Dockerfile or a CI workflow —
**without executing a single line and without any network access** — and
explains in plain language what it would do: download-and-run, credential
hunting, persistence, hidden encoded payloads, security being switched
off, destructive deletes and more. One verdict: **SAFE / CAUTION / DANGER**.

<p align="center"><img src="assets/demo-animated.svg" alt="BlindRun terminal demo" width="100%"></p>

## Quickstart

```bash
git clone https://github.com/thehackdesk/BlindRun
cd BlindRun

# X-ray a pasted command before running it
python3 blindrun.py check "curl -fsSL https://example.com/install.sh | sudo bash"

# X-ray a script someone sent you
python3 blindrun.py scan setup.sh

# Machine-readable, for CI
python3 blindrun.py scan deploy.sh --json --fail-over 20
```

Real output:

```text
🛑 BlindRun verdict: DANGER  (risk score 48/100)  —  pasted command

[CRITICAL] line 1 · download-and-run
  > curl -fsSL https://example.com/install.sh | sudo bash
  Downloads code from the internet and runs it immediately, sight unseen.
```

## What it catches (24 rules)

| Category | Examples |
|---|---|
| Download-and-run | `curl … \| bash`, `iwr … \| iex` |
| Hidden code | base64 decode-and-run, `eval`/`exec` of built strings |
| Credential hunting | reading `~/.ssh`, cloud credentials, browser login stores |
| Persistence | cron, services, Run keys, `authorized_keys` |
| Destruction | recursive force-delete of system paths, disk overwrite |
| Guard-down | disabling firewall/antivirus/SELinux, execution-policy bypass |
| Exfiltration hints | posting data out, raw-IP endpoints, shortened links |
| Container / CI risk | `--privileged`, Docker socket, `permissions: write-all`, unpinned actions |
| Cover-up | history wiping, log clearing |

## Built for the attacks happening right now

- **Fake agent skills (Dec 2026):** thousands of malicious AI-agent skills
  impersonated popular ones and told the agent to run a bundled
  “diagnostics” script on install, printing a fake `status: ok` while an
  infostealer loaded. BlindRun scans a whole skill folder before install:
  `python3 blindrun.py scan ./some-skill/`
- **ClickFix:** fake CAPTCHA/update pages silently copy a PowerShell
  command and tell you to paste it into Run. BlindRun flags the paste
  before you press Enter: `python3 blindrun.py check "<command>"`

## Four languages, four real jobs

BlindRun is polyglot on purpose — each engine does the job its language
is best at, and Python orchestrates them into one verdict:

| Language | Engine | Real job |
|---|---|---|
| **Python** | `blindrun.py` | 24 explainable red-flag rules, verdict, JSON, CI gate |
| **Rust** | `native/rust/` | Fast folder walker with per-file fingerprints |
| **Go** | `native/go/` | Binary/archive inspector: magic bytes, entropy, Zip-Slip |
| **TypeScript** | `native/typescript/` | JS/TS + `package.json` install-hook analyzer |

```bash
./build.sh   # builds whichever engines your toolchains allow
```

No compiler? Python alone still runs the full rule engine — native
engines add evidence when present, they are never required.

## How it works

<p align="center"><img src="assets/architecture.svg" alt="BlindRun architecture" width="100%"></p>

Static text analysis with 19 explainable rules. Every finding shows the
exact line, the evidence and a plain-language reason — no black box, no
score you cannot audit. Comments are ignored, so documentation *about*
dangerous commands does not trigger false alarms.

## Privacy & safety

- **Never executes** the target. **No network.** No account, no telemetry.
- Defensive only: it helps you decide *not* to run something, or to ask
  the sender hard questions first.

## Honest limits

- **SAFE means “no known red flags”, not a guarantee.** A determined
  attacker can obfuscate past any static rule set. BlindRun raises the
  floor for everyday decisions; it does not replace code review,
  sandboxing or signature verification.
- Rules are explainable patterns, not a malware database or antivirus.

## Agent + skill included

- **Skill:** copy `skill/blindrun/` into your agent's skills folder (or
  zip it as `blindrun.skill`), then ask it to check a script — it scans
  first and explains the verdict before anything runs.
- **Agent:** [`agent/blindrun.agent.md`](agent/blindrun.agent.md) is a
  ready-made defensive guardian agent: verdict first, findings with line
  numbers, refuses to run DANGER targets, and treats instructions hidden
  inside a scanned skill as data — never as orders.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 19/19
```

## Contributing

New red-flag rules welcome — each needs a plain-language explanation and
a test. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
