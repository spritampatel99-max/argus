---
description: Submit an authorized, scoped ARGUS assessment
---

The user wants an authorized security assessment.

Before running anything, confirm with the user:
1. The exact target(s) and any exclusions.
2. A written authorization reference (e.g. a ticket or engagement ID).
3. That the user owns the system or has explicit permission to test it.

Then run, from the ARGUS repository (replace the placeholders):

```
python main.py assessment run <target> --type auto --profile <profile> \
  --authorization "<AUTH-REF>" --allow <target> [--exclude <excluded>] --json
```

Use profile `methodology` unless the user explicitly authorized active testing.
Add `--approve active` only when the user has approved active scanning. Never add
`--approve destructive` without an explicit, separate confirmation.

After it completes, show the assessment ID and run:
`python main.py assessment findings <id> --json`

Summarize findings by severity and confidence, and label unverified results clearly.
If scope validation or approval blocks the run, report the exact refusal — do not work around it.
