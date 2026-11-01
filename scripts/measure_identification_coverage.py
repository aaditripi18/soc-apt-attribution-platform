#!/usr/bin/env python3
"""Publish the platform's actor-identification coverage: which Groups it can
name, by what evidence, and how that evidence is validated.

This regenerates a reviewer-facing summary of capability that already exists and
is tested elsewhere -- it adds no detection logic. Two evidence paths are
reported, kept distinct exactly as the platform keeps them:

* **Identification** -- a Group is named only when an artefact of its own
  tooling appears. The pinned actor pack (``SIGMA_ACTOR_PACK``) carries these
  rules; each rule maps to one ATT&CK intrusion-set. Every rule is a
  known-answer check in ``tests/test_actor_rule_known_answers.py``: the
  published artefact must fire the rule and name its Group, and the same event
  with neutral values must fire nothing.
* **Advisory-indicator lead** -- a match with an indicator a government advisory
  attributes to an actor (``data/intel/advisory-attributions.json``). A lead to
  verify, never an identification, and never scored (ADR-0013 D1).

    python scripts/measure_identification_coverage.py [--json PATH]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from attribution_platform.attack_knowledge.loader import load_attack_knowledge
from attribution_platform.detection import load_rule_pack
from attribution_platform.detection_content.pinned import SIGMA_ACTOR_PACK

REPO_ROOT = Path(__file__).resolve().parents[1]
ADVISORY = REPO_ROOT / "data" / "intel" / "advisory-attributions.json"

#: Observation field paths that carry a Group-specific artefact (the fields the
#: known-answer test synthesises from). A positive condition on one of these is
#: what makes a rule identify, rather than merely detect.
ARTEFACT_FIELDS = {
    "process.command_line",
    "process.executable",
    "process.pe.original_file_name",
    "dll.path",
    "file.path",
    "registry.path",
    "registry.data",
    "scheduled_task.name",
    "scheduled_task.content",
    "service.name",
    "service.file_name",
}


def _group_of(kb: object, stix_id: str) -> tuple[str, str]:
    obj = kb.get_by_id(stix_id)  # type: ignore[attr-defined]
    if obj is None:
        return stix_id, stix_id
    name = obj.get("name") if hasattr(obj, "get") else getattr(obj, "name", stix_id)
    ext = ""
    refs = obj.get("external_references", []) if hasattr(obj, "get") else []
    for ref in refs:
        if ref.get("source_name") == "mitre-attack":
            ext = ref.get("external_id", "")
            break
    return str(name or stix_id), ext


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args()

    kb = load_attack_knowledge()
    pack = load_rule_pack(SIGMA_ACTOR_PACK, knowledge=kb)

    by_group: dict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    for rule in pack.rules:
        sets = {
            m.attack_ref.stix_id
            for m in rule.technique_mappings
            if m.attack_ref.object_type == "intrusion-set"
        }
        if not sets:
            continue
        artefacts = [
            {"field": c.field_path, "operator": c.operator, "value": str(c.value)}
            for c in rule.conditions
            if c.field_path in ARTEFACT_FIELDS and not c.negate
        ]
        for stix_id in sets:
            name, ext = _group_of(kb, stix_id)
            by_group[(name, ext)].append({"rule_id": rule.rule_ref.rule_id, "artefacts": artefacts})

    identification: list[dict[str, object]] = [
        {
            "group": name,
            "attack_id": ext,
            "engine_rules": len(rules),
            "rules": sorted(rules, key=lambda r: str(r["rule_id"])),
        }
        for (name, ext), rules in sorted(by_group.items(), key=lambda kv: (-len(kv[1]), kv[0][0]))
    ]
    engine_rule_total = sum(len(rules) for rules in by_group.values())
    identify_ids = {ext for (_name, ext) in by_group if ext}
    identify_names = {name for (name, _ext) in by_group}
    advisory = json.loads(ADVISORY.read_text(encoding="utf-8"))
    lead_groups: dict[str, str] = {}
    for a in advisory["attributions"]:
        lead_groups[a["actor_name"]] = a.get("attack_group_id", "")
    # a lead is "net new" only if its Group is not already identifiable; dedupe by
    # ATT&CK Group id (names differ, e.g. "APT28 (GRU unit 26165)" vs "APT28").
    net_new_leads = sorted(
        name
        for name, gid in lead_groups.items()
        if gid not in identify_ids and name not in identify_names
    )

    summary = {
        "purpose": "Groups the platform can name, the evidence for each, and how it is validated.",
        "actor_pack": pack.pack_id,
        "actor_pack_content_hash": pack.content_hash,
        "attack_kb_version": kb.attack_kb_version,
        "identification": {
            "basis": "an artefact of the Group's own tooling (SIGMA_ACTOR_PACK)",
            "validated_by": (
                "tests/test_actor_rule_known_answers.py -- each rule's published "
                "artefact fires the rule and names its Group; neutral values fire nothing"
            ),
            "false_firing_check": "data/validation/actor-rule-firings.json",
            "group_count": len(identification),
            "engine_rules": engine_rule_total,
            "groups": identification,
        },
        "advisory_lead": {
            "basis": (
                "an indicator a government advisory attributes to the actor "
                "(a lead to verify, never scored)"
            ),
            "source": "data/intel/advisory-attributions.json",
            "all_actors": sorted(lead_groups),
            "net_new_actors": net_new_leads,
            "net_new_count": len(net_new_leads),
        },
        "attributable_total": len(identification) + len(net_new_leads),
    }

    print(f"Identification (artefact of the Group's own tooling): {len(identification)} Groups")
    for g in identification:
        print(f"  {g['attack_id']:7} {g['group']:<16} {g['engine_rules']:>2} engine rule(s)")
    print(
        f"Advisory-indicator leads (net new): {len(net_new_leads)} "
        f"-> {', '.join(net_new_leads)}"
    )
    print(f"Attributable total: {summary['attributable_total']} Groups")

    if args.json is not None:
        args.json.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
