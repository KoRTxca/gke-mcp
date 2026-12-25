# KoRT Digital Advocate — `references/` payload

Four reference files that `SKILL.md` points at. Live source of record: this directory. Sync into the installed plugin at `.claude/plugins/.../kort-digital-advocate/skills/kort-digital-advocate/references/` when the plugin source repo is updated.

| File | Purpose |
|---|---|
| `bc-law.md` | Act names, section numbers, limitation periods, regulator contact list |
| `icbc-tactics.md` | ICBC playbook — first-call, documentation, treatment, wage loss, Fairness Officer, CRT, letter cadence, phrases |
| `pwd-guide.md` | PWD four-part test, application structure, DLA list, reconsideration, EAAT appeal, supplements, failure modes |
| `templates.md` | Fill-in letter templates: ICBC dispute, FOIPPA, Fairness Officer, PWD reconsideration, RTB deposit, generic cease-and-correct |

Rules:
- No placeholders left in generated output. Templates in `templates.md` are the only place `{braces}` are allowed; `SKILL.md` §Output Rules prohibits them shipping to the recipient.
- All statute citations include act name, RSBC/SBC chapter, section. Dollar figures and benefit caps verified against gov.bc.ca at time of citation (these change; re-verify annually).
- "Peer advocacy, not legal advice" footer on every letter.
- Mike's active claim (DA57244-0, adjuster Sukh Rai, MVA Jan 2 2026) is the live test case these payloads must support.
