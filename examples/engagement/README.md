# IcePick - shareable results

Safe to hand to another tool or person: cracked/guessed passwords are masked and
there is no raw evidence, captured hashes, or audit log in this folder.

- `report.json`   structured findings for any reporting platform - per finding: title,
                  severity, category, host/port/service/version, the confirming command,
                  the (redacted) output, remediation and references.
- `report.html`   human-readable report
- `summary.md`    markdown summary
- `NEXT_STEPS.md` suggested follow-ups

The full, unredacted assessment (../assessment.json, ../evidence/, ../loot/,
../icepick.log) stays in the run folder - it is the operator's working data and must
not be shared.
