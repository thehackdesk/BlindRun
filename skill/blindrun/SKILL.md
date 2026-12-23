---
name: blindrun
description: X-ray a script or install command before running it — offline defensive scan with plain-language SAFE/CAUTION/DANGER verdict. Use whenever a user is about to run a script, setup command, Dockerfile or CI workflow they did not write.
---

# BlindRun

Never run an unfamiliar script first and check later. Scan first:

```bash
python3 scripts/blindrun.py scan <file>
python3 scripts/blindrun.py check "<pasted command>"
```

Report the verdict, the top findings with line numbers, and the plain-language
reason for each. SAFE means no known red flags, not a guarantee — say so.
BlindRun never executes the target and needs no network or dependencies.
