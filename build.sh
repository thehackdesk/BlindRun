#!/bin/sh
# Build BlindRun's native engines. Four languages, four real jobs:
#   Python     -> orchestrator: 24 rules, verdict, JSON, CI gate (no build)
#   Rust       -> fast folder walker + fingerprints
#   Go         -> binary/archive inspector: magic, entropy, Zip-Slip
#   TypeScript -> JS/TS + package.json install-hook analyzer (Node runs it)
set -e
cd "$(dirname "$0")"
mkdir -p native/bin
if command -v cargo >/dev/null 2>&1; then
  (cd native/rust && cargo build --release -q && cp target/release/blindrun-walker ../bin/) && echo "Rust engine built"
else echo "cargo not found - Rust engine skipped"; fi
if command -v go >/dev/null 2>&1; then
  (cd native/go && go build -o ../bin/blindrun-inspect .) && echo "Go engine built"
else echo "go not found - Go engine skipped (CI builds it)"; fi
if command -v node >/dev/null 2>&1; then echo "TypeScript engine ready (Node runs analyze.ts directly)"
else echo "node not found - TypeScript engine skipped"; fi
echo "Done. Run: python3 blindrun.py scan <file-or-folder>"
