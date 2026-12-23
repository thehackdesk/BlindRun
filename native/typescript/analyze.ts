// BlindRun JS/TS analyzer (TypeScript): the language fake agent skills
// and npm droppers are written in, inspecting its own ecosystem —
// package.json install hooks, child_process, eval, fetch-and-run,
// obfuscation density. One JSON object out. Never executes the target.
import { readFileSync } from "node:fs";

interface Finding { rule: string; severity: string; evidence: string }
const path: string = process.argv[2] ?? "";
const text: string = readFileSync(path, "utf8");
const findings: Finding[] = [];
const add = (rule: string, severity: string, evidence: string): void => {
  findings.push({ rule, severity, evidence: evidence.slice(0, 160) });
};

if (path.endsWith("package.json")) {
  try {
    const pkg = JSON.parse(text) as { scripts?: Record<string, string> };
    for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
      const cmd = pkg.scripts?.[hook];
      if (cmd) add("install-hook", "high", `${hook}: ${cmd}`);
    }
  } catch { add("invalid-package-json", "medium", "package.json does not parse"); }
}
const checks: Array<[string, string, RegExp, string]> = [
  ["child-process", "high", /child_process|execSync|spawnSync/, "spawns system commands"],
  ["eval-code", "high", /\beval\s*\(|new Function\s*\(/, "executes built-at-runtime code"],
  ["fetch-and-run", "critical", /(fetch|https?\.get)[\s\S]{0,200}(eval|exec|Function)/, "downloads then executes"],
  ["base64-blob", "medium", /[A-Za-z0-9+/=]{200,}/, "large encoded blob hides intent"],
  ["env-harvest", "high", /process\.env/, "reads environment secrets"],
  ["fs-credential", "critical", /\.ssh|credentials|Login Data|cookies/, "touches credential locations"],
];
for (const [rule, severity, rx, why] of checks) {
  const m = text.match(rx);
  if (m) add(rule, severity, `${why}: ${m[0]}`);
}
console.log(JSON.stringify({ engine: "typescript", file: path.split("/").pop(), findings }));
