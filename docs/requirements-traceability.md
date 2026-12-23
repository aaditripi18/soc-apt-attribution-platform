# Requirements traceability

This maps the project's own charter — the Core Principles and Attribution Philosophy in
[CLAUDE.md](../CLAUDE.md) — to the code, decisions and published validation that satisfy each
one. It is a reviewer's index: every row points at something that can be read or re-run, not a
claim. Paths are repository-relative; ADRs live under [docs/architecture/adr](architecture/adr).

Nothing here is new behaviour; it is a cross-reference of what already exists. Where a principle
is only *partly* met, the row says so and links the honest limitation rather than hiding it.

## Core Principles

| # | Principle | Where it is met | Evidence / how to check |
|---|---|---|---|
| 1 | Never fabricate cybersecurity functionality | Every result is recomputed from the served read model; no stored verdicts | `scripts/audit_served_read_model.py` re-fires every rule and rebuilds every candidate set before a result is trusted (README "What it concludes") |
| 2 | Never hard-code attribution to impress the UI | Attribution is computed from ATT&CK `uses` relationships and rule matches at run time | `src/attribution_platform/attribution/`; the console reads only the API (ADR-0009, ADR-0016) |
| 3 | Attribution based on observable evidence | A Group is named only on an artefact of its own tooling; overlap is never a name | ADR-0018; `data/validation/identification-coverage.json` (15 groups + 3 advisory leads = 18); `data/validation/actor-rule-firings.json` (1 firing / 1.15M observations) |
| 4 | Every important conclusion explainable | Each detection records its rule, matched values and raw record; the dossier explains the verdict | ADR-0017; `src/attribution_platform/investigation/`; per-investigation `dossier.md` |
| 5 | ATT&CK relationships modelled systematically | ATT&CK loaded as structured STIX, pinned to Enterprise v19.2, versioned | ADR-0011 / `11-attack-knowledge-versioning.md`; `data/attack/enterprise/v19.2/` |
| 6 | Telemetry has a clear, traceable path | Raw → observation → evidence → unit → sequence → attribution, each step persisted | Pipeline diagram in README; `src/attribution_platform/{sources,detection,correlation,attribution}/` |
| 7 | Elastic Stack is a core foundation | Elasticsearch persistence + read model; Kibana dashboard; Elastic prebuilt rules translated exactly | ADR-0009, ADR-0015, ADR-0024; `docker-compose.yml`; `tests/test_live_elasticsearch.py` (opt-in) |
| 8 | Prefer authoritative sources over recreating knowledge | SigmaHQ + Elastic detection rules + MITRE ATT&CK + CISA advisories, all pinned and hash-verified | ADR-0007, ADR-0008, ADR-0013, ADR-0015; manifests + NOTICE under `data/` |
| 9 | Every major capability has validation and tests | 2,983 tests; pre-registered unseen tests; known-answer checks; lab experiment | ADR-0027, ADR-0029, ADR-0030; `data/validation/`; `tests/` |
| 10 | Frontend connects to real backend | The console renders only the read-model API; no stub data | ADR-0016, ADR-0019; `frontend/` over `src/attribution_platform/api/` |
| 11 | Visual polish never over correctness | Backend + validation built and frozen before frontend; overlap shown as similarity, not confidence | README status; ADR-0006 (no confidence without calibration) |
| 12 | Decisions documented, not silently changed | 30 ADRs record every architectural decision, measurement and rejected alternative | [docs/architecture/adr](architecture/adr); index in `docs/architecture/README.md` |
| 13 | Modular, maintainable components | Clear package boundaries per concern | Repository map in README; `src/attribution_platform/` subpackages |
| 14 | No unnecessary complexity for appearance | Scope limits stated and held (not a SIEM; single-host lab; calibration deferred) | "How it relates to existing tools" and "What makes it different" in README |

## Attribution Philosophy

| Requirement | Where it is met | Evidence |
|---|---|---|
| Explain what was observed | Observations are ECS-aligned and persisted per investigation | `src/attribution_platform/domain/`; dossier "what was observed" |
| Explain what evidence was extracted | Evidence carries rule + matched values + ATT&CK mapping | ADR-0025 (declared vs. established); console detection view |
| Which techniques are supported, and why | Established-vs-declared policy; per-rule, per-event decisions | ADR-0025; `src/attribution_platform/detection/` |
| Which groups are consistent, with support/contradiction | ACH matrix over candidates with an explicit *unattributed* baseline | ADR-0005; `src/attribution_platform/attribution/` |
| How strong, what uncertainty, what would help | Diagnosticity per technique; evidence-collection guidance lists separating techniques | ADR-0005 Amendment E; dossier "what evidence would help" |
| Support competing hypotheses, not one answer | Candidates grouped into clusters the evidence cannot separate; overlap matrix | ADR-0021; console Attribution view |
| Confidence scores have an understandable methodology | No confidence emitted until the calibration gate passes; gate honestly not yet met | ADR-0006; README "What makes it different" (no confidence without calibration) |

## Partly met / explicitly deferred

| Item | State | Link |
|---|---|---|
| Calibrated confidence / likelihood | Gate defined, **not yet met** — needs isolated-lab recordings of ≥4 actors | ADR-0006; `docs/operations/lab-recording-guide.md` |
| Wazuh integration | Parser built and tested on sample alerts, **and now exercised end to end against a running manager** (4.14.9) | ADR-0023 + Amendment A; `data/validation/lab/wazuh-live/` |
| Network ↔ host linking | **Not adopted** — sensor/host clocks disagree; an offset would be inference | ADR-0012 |
| Recall on unseen data | ~45–50% of authors' techniques counted; gaps listed by technique, not hidden | ADR-0027, ADR-0029 |

Every "partly met" item is measured and published beside the capabilities it qualifies; none is a
silent gap. The lab experiment that most directly exercises the attribution discipline is
pre-registered and reported favourable-or-not in [ADR-0030](architecture/adr/0030-lab-emulation-pre-registration.md)
with records under [data/validation/lab](../data/validation/lab).
