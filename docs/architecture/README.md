# Architecture Documentation — SOC APT Attribution Platform

**Status (2026-10-08): architecture accepted and largely implemented.** ADR-0001 and ADR-0002 were
accepted after the [final architecture review](10-final-architecture-review.md) (modifications M1/M2 applied);
the later ADRs below record each subsystem as it was designed, measured and built. What remains is listed under
[Remaining work](#remaining-work). Read alongside [CLAUDE.md](../../CLAUDE.md).

## Reading order

| Doc | Purpose |
|---|---|
| [01-architecture-options.md](01-architecture-options.md) | Three compared architectures (A Elastic-Centric · B Evidence-Graph Core · C Provenance/ML) across all dimensions + a 14-criteria matrix |
| [02-recommended-architecture.md](02-recommended-architecture.md) | The recommendation — **Option B, Evidence-Graph Core** — in depth: layers, domain model, pipeline, modules, phasing |
| [03-system-data-flow.md](03-system-data-flow.md) | End-to-end data flow (live + offline-replay), stage-by-stage object transforms, provenance manifest |
| [04-component-boundaries.md](04-component-boundaries.md) | Who provides what: Elastic vs MITRE/authoritative vs reused OSS vs **our code** |
| [05-architecture-open-questions.md](05-architecture-open-questions.md) | The decisions to review (Q1–Q10); notes which are resolved by ADR-0002 |
| [06-evidence-model.md](06-evidence-model.md) | Precise definition of every entity in the attribution provenance chain (fields, provenance, validation, "must-not-infer") |
| [07-attribution-scoring-spec.md](07-attribution-scoring-spec.md) | The deterministic, explainable scoring mechanics (ACH, discriminating power, two axes, decision rule, worked examples) |
| [08-validation-and-calibration.md](08-validation-and-calibration.md) | Headless validation: golden corpus, case types, metrics, calibration procedure, reproducibility |
| [09-methodology-stress-test.md](09-methodology-stress-test.md) | Conceptual stress test of the methodology: full-ATT&CK scalability, 8 worked scenarios, D-metric critique, failure modes, integrity audit, corrections, recommendation |
| [10-final-architecture-review.md](10-final-architecture-review.md) | Acceptance-gate review: decision-by-decision verdicts on both ADRs, critical unresolved issues, required modifications, and the implementation-readiness assessment |
| [11-attack-knowledge-versioning.md](11-attack-knowledge-versioning.md) | Phase-0 gate C0.1 (**ACCEPTED**; **upgraded to v19.2 on 2026-09-24**, §0.1): ATT&CK KB versioning — pinned immutable STIX 2.1 **Enterprise v19.0** bundle, vendored + SHA-256 at acquisition, reproducibility, deliberate upgrade/rollback, calibration impact, Terms-of-Use attribution |
| [12-deployment-and-endpoint-scope.md](12-deployment-and-endpoint-scope.md) | Phase-0 gate C0.2 (**ACCEPTED**): hybrid deployment (containerized platform stack on WSL2/Docker-compatible runtime + **native Windows collector**), Windows-first endpoint scope (Linux architecture-only), **telemetry-source agnosticism (not Sysmon-only) + the source→collector→normalization→Observation→Evidence→Engine layering**, synthetic/replay path, portability, resources, isolation |
| [13-phase-0-implementation-plan.md](13-phase-0-implementation-plan.md) | **Phase 0 plan (IN PROGRESS — G0.0/G0.1/G0.2 IMPLEMENTED/PASSED; G0.3 IMPLEMENTED, AWAITING REVIEW)**: gates G0.0–G0.12 with dependency order, the Elastic-free logic core, the first attribution-free vertical slice (synthetic → Elastic → Observation → Evidence → ATT&CK technique ref → provenance → API), environment matrix, and what must NOT be built yet |
| [14-c3.2-corpus-build.md](14-c3.2-corpus-build.md) | C3.2 calibration corpus build: seed slice, evidence-type rules, category validator, frozen v1 corpus, and the Stage-5 corpus→decision-quantity harness with its findings F5-1..F5-4 |
| [15-corpus-v2-design.md](15-corpus-v2-design.md) | **ACCEPTED**: corpus v2 design — root cause (detection maps only 5 common techniques), Sigma-import detection content (resolves Q4), real-Group emulation-plan labels, S1/S2/S3 sources, APT29 blind actor, fitting-readiness gate, task order T1–T9 |

## Architecture Decision Records

| ADR | Title | Status |
|---|---|---|
| [adr/0001-evidence-graph-core-architecture.md](adr/0001-evidence-graph-core-architecture.md) | Evidence-Graph Core architecture (Option B) | **ACCEPTED** (2026-09-11, D8 modified per M1) |
| [adr/0002-attribution-scoring-and-evidence-methodology.md](adr/0002-attribution-scoring-and-evidence-methodology.md) | Attribution scoring & evidence methodology | **ACCEPTED** (2026-09-11, D22 modified per M2) |
| [adr/0003-correlation-and-behavioral-chain-layer.md](adr/0003-correlation-and-behavioral-chain-layer.md) | Correlation and behavioral-chain layer (Phase 2) | **ACCEPTED** (2026-09-15, no decisions modified); **Amendment A ACCEPTED** (2026-09-25): remote-thread injection = structural `PROCESS_INTERACTION`, process access = contextual |
| [adr/0004-behavioral-sequence-reconstruction.md](adr/0004-behavioral-sequence-reconstruction.md) | Behavioral sequence reconstruction (Phase 2, gate G2.4) | **ACCEPTED** (2026-09-15, corrected twice during pre-acceptance review, no decisions modified at acceptance) |
| [adr/0005-attribution-engine-specification.md](adr/0005-attribution-engine-specification.md) | Attribution engine specification (Phase 3): ACH matrix, comparative analysis, exact partition search | **ACCEPTED** (2026-09-16) |
| [adr/0006-calibration-corpus-and-versioning.md](adr/0006-calibration-corpus-and-versioning.md) | Calibration corpus and versioning (Phase 3 prerequisite B1) | **ACCEPTED** (2026-09-17) |
| [adr/0007-detection-content-and-predicate-language.md](adr/0007-detection-content-and-predicate-language.md) | Detection content (pinned SigmaHQ generic rules via build-time importer) & predicate-language extension; full-universe scope principle and coverage report; resolves Q4 | **ACCEPTED** (2026-09-24) |
| [adr/0008-telemetry-source-formats.md](adr/0008-telemetry-source-formats.md) | Telemetry source formats: acceptance standard every format must pass, one-authoritative-source overlap policy, ECS-normalized adapter pattern, Wave-1 (Windows complete) / Wave-2 (network, Linux, cloud, macOS) order | **ACCEPTED** (2026-09-24) |
| [adr/0009-read-model-api-v1.md](adr/0009-read-model-api-v1.md) | Read-model API v1: investigations, attribution units, uncalibrated attribution analysis; live Elasticsearch verification | **ACCEPTED** (2026-09-29) |
| [adr/0010-linux-telemetry.md](adr/0010-linux-telemetry.md) | Linux telemetry: Sysmon for Linux, Linux Audit (auditd), OS product scopes | **ACCEPTED** (2026-10-01), implemented |
| [adr/0011-cloud-telemetry.md](adr/0011-cloud-telemetry.md) | Cloud and SaaS telemetry: Entra ID, Office 365, AWS CloudTrail, Azure Activity, Okta, GitHub, Kubernetes audit | **ACCEPTED** (2026-10-06), implemented (batches A–C) |
| [adr/0012-network-telemetry.md](adr/0012-network-telemetry.md) | Network telemetry: Zeek (JSON and TSV), the sensor product scope; network ↔ host link measured and not adopted | **ACCEPTED** (2026-10-06), implemented |
| [adr/0013-indicator-intelligence-layer.md](adr/0013-indicator-intelligence-layer.md) | Indicator (IOC) intelligence layer: pinned government advisories, contextual only | **ACCEPTED** D1–D2 (2026-10-09), implemented; scoring (D3) not adopted |
| [adr/0014-macos-telemetry.md](adr/0014-macos-telemetry.md) | macOS telemetry: Endpoint Security process events via osquery; enrich tier extended to macOS | **ACCEPTED** (2026-10-08), implemented |
| [adr/0015-elastic-prebuilt-rules.md](adr/0015-elastic-prebuilt-rules.md) | Elastic prebuilt detection rules as a second content source: exact EQL/KQL translation, pipeline-faithful derived ECS views verified against Elastic's fixtures; Sysmon, Windows Security, CloudTrail, M365, Entra, Okta, GitHub, Kubernetes (Amendment A); PowerShell (B); threshold and new-terms rules, with the measured ceiling of what remains (C); Azure activity-log export (D) | **ACCEPTED** (2026-10-09), implemented |
| [adr/0016-analyst-frontend.md](adr/0016-analyst-frontend.md) | The analyst frontend: a reader over the read-model API (React + TypeScript, fragment routing, served by the API server); four read-only reference routes; the uncalibrated rule enforced structurally | **ACCEPTED** (2026-10-11), implemented |
| [adr/0017-investigation-attribution-assessment.md](adr/0017-investigation-attribution-assessment.md) | Investigation-level attribution assessment: a stored verdict with reasons (nothing attributable / no actor can be singled out / advisory lead) that cannot name an actor on technique overlap; known-answer checks served with it | **ACCEPTED** (2026-10-11), implemented |
| [adr/0018-actor-specific-evidence.md](adr/0018-actor-specific-evidence.md) | Actor-specific evidence: Sigma rules that name a Group, used only where a per-rule review accepts the tag (14 of 52); Group-referenced Evidence; the one verdict that names a Group, as a lead; 0 firings on 1.13 M real observations | **ACCEPTED** (2026-10-11), implemented |
| [adr/0019-investigation-views-and-ran-versus-detected.md](adr/0019-investigation-views-and-ran-versus-detected.md) | Investigation views drawn from one activity route (ATT&CK matrix, Evidence over time by tactic) and ran versus detected: an emulation tool's report set beside the Evidence step by step, by fixed rules, never reading its command text | **ACCEPTED** (2026-10-11), implemented |
| [adr/0020-recording-upload.md](adr/0020-recording-upload.md) | Recording upload: one bounded, local-only input route; a job runs the command line's own intake check and investigation, one at a time, and publishes the result whole | **ACCEPTED** (2026-10-11), implemented |
| [adr/0021-behavioural-profile-match-and-response.md](adr/0021-behavioural-profile-match-and-response.md) | Behavioural overlap per Group (one stated formula; a similarity, not a confidence), clusters of Groups the evidence cannot separate, ATT&CK mitigations for what was observed, a Group catalogue, and the console reorganised around detection, attribution and response | **ACCEPTED** (2026-10-12), implemented |
| [adr/0022-attack-chain-observables-and-analyst-assistant.md](adr/0022-attack-chain-observables-and-analyst-assistant.md) | Attack chain by order of observation; observables (hashes, addresses, domains from detected events, never judged); an analyst assistant grounded in a digest of stored results, answered by a model run on this machine through Ollama (Amendment A); a front page that states the purpose | **ACCEPTED** (2026-10-12), implemented |
| [adr/0023-wazuh-alerts-as-input.md](adr/0023-wazuh-alerts-as-input.md) | Wazuh alerts as an input: the alert read as written, its rule's ATT&CK ids validated against the pinned knowledge base, tiers by level | **ACCEPTED** (2026-10-12), implemented |
| [adr/0024-kibana-dashboard.md](adr/0024-kibana-dashboard.md) | Flat derived indices and a generated, installable Kibana dashboard of detections and group matches | **ACCEPTED** (2026-10-12), implemented; rendered view confirmed by the owner |
| [adr/0025-declared-versus-established-techniques.md](adr/0025-declared-versus-established-techniques.md) | A rule's ATT&CK tags are declared; only what a match establishes (structurally, or by a recorded review) is compared with group profiles. Before/after results on five recordings | **ACCEPTED** (2026-10-12), implemented |
| [adr/0026-platform-rules-and-two-stage-sequences.md](adr/0026-platform-rules-and-two-stage-sequences.md) | The platform's own rules, for a measured gap no published rule covers: a two-stage sequence linking a browser-saved file to its execution; counted only when the name is deceptive | **ACCEPTED** (2026-10-13), implemented |
| [adr/0027-unseen-validation-otrf-atomic.md](adr/0027-unseen-validation-otrf-atomic.md) | An unseen test, pre-registered: 105 OTRF atomic recordings run once on a frozen build; first run 32 of 65 of the authors' techniques on 61 read, after the fixes it exposed 54 of 107 on 103 read, no actor named. The recordings are development data since | **RUN** (2026-10-19) |
| [adr/0028-live-mode.md](adr/0028-live-mode.md) | Live mode: followed log files or polled Elasticsearch data streams, each cycle a frozen, hashed snapshot investigated by the same pipeline, so every live result can be re-run | **ACCEPTED** (2026-10-19), implemented |
| [adr/0029-unseen-validation-splunk-windows.md](adr/0029-unseen-validation-splunk-windows.md) | A second unseen test, pre-registered before any content was read: 169 Splunk attack_data Windows Sysmon recordings, run on the registration commit (baseline) and a later frozen build (improved): 74 of 164 counted (45%; 49% of group-used labels) by both — the changes in between did not change recall on this data | **RUN** (2026-10-25) |
| [adr/0030-lab-emulation-pre-registration.md](adr/0030-lab-emulation-pre-registration.md) | Lab emulation pre-registration: a static read of the four pinned CTID plans for nameable Groups (APT29, OilRig, Sandworm Team, Turla) against the accepted actor-specific rules, fixing the predicted verdict for every planned run before any VM is built — APT29 named (its plan installs the `javamtsup` service), the other three not named (their plans reproduce no actor-specific artefact), both benign runs not named | **PRE-REGISTERED** (2026-10-30) |

## The one-paragraph summary

Elastic (free tier) is the telemetry/detection **data plane**; a dedicated engine owns the differentiator —
a **provenance-first evidence graph** fused with pinned ATT&CK knowledge, feeding deterministic correlation,
tactic-ordered attack-chain reconstruction, and **ACH-based attribution** that reports **likelihood and
confidence as two separate, calibrated axes** and can answer "insufficient evidence." No arbitrary point
scoring, no opaque/LLM step on the correctness path, and every conclusion traces back to raw events.

## Remaining work

- **Calibration** (ADR-0006): the corpus-v2 readiness gate is not met — it needs at least four calibration actors
  and hard negatives recorded in the owner's isolated lab (see `docs/operations/lab-recording-guide.md`). Until
  then attribution output is explicitly *uncalibrated* (no likelihood / confidence / rank fields, ADR-0009).
- **Frontend** comes last, on the owner's direction.
