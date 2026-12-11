# Example output

`engagement/` is a real IcePick run against a lab of known-vulnerable systems
(GOAD-Light domain controllers + Metasploitable 2) - the exact redacted `share/`
bundle IcePick writes on every run. It is here to show what the tool produces.

- `report.html` - the full report (overview / findings / evidence). GitHub shows
  HTML as source; to view it rendered, download it or open it through
  [htmlpreview](https://htmlpreview.github.io/?https://github.com/Zetascrub/Icepick/blob/main/examples/engagement/report.html).
- `report.json` - the platform-agnostic structured export (one object per finding:
  title, severity, host/port/service, confirming command, output, remediation, and
  per-account credentials) for feeding a reporting tool.
- `summary.md` / `NEXT_STEPS.md` - the Markdown summary and the follow-up advisor.

This run found 87 findings across 4 hosts and enumerated 66 accounts, including
Kerberoastable SPNs, captured database hashes, and a reused domain credential.

Everything here is the **redacted** bundle: discovered passwords are masked and
the operator's full `assessment.json` is not included. Nothing here is sensitive -
these are public, deliberately vulnerable practice targets.

Regenerate this (and the README demo GIF) with `scripts/record-demo.sh`.
