"""Shared grouping/aggregation logic used by BOTH the terminal findings
table and the human-readable .txt report, so "what counts as a duplicate"
is defined in exactly one place instead of twice.

Operates on the plain finding dicts produced by reporter.build_report()
(not raw Anomaly objects), so both the terminal table and the file writers
work off the exact same data.
"""
from typing import Dict, List


def group_by_signature(findings: List[dict]) -> List[dict]:
    """Collapses raw hits that represent 'the same finding' - same module,
    HTTP method, target URL, fuzzed param(s), reason and confidence - into one group,
    keeping every distinct payload (with its own evidence/context) inside
    `items` so nothing is silently lost, just visually de-duplicated."""
    groups: Dict[tuple, dict] = {}
    order = []
    for f in findings:
        key = (f["module"], f["method"], f["url"],
               tuple(sorted(f["fuzzed_params"])), f["reason"], f["confidence"])
        if key not in groups:
            groups[key] = {
                "module": f["module"],
                "url": f["url"],
                "method": f["method"],
                "origin": f["origin"],
                "params": sorted(f["fuzzed_params"]),
                "reason": f["reason"],
                "confidence": f["confidence"],
                "items": [],
            }
            order.append(key)
        groups[key]["items"].append(f)
    return [groups[k] for k in order]


def group_by_payload(findings: List[dict]) -> List[dict]:
    """A DIFFERENT aggregation axis from group_by_signature: groups across
    the WHOLE scan by exact payload string, counting confirmed vs suspect
    hits for each one - feeds the payload-effectiveness ranking."""
    groups: Dict[str, dict] = {}
    order = []
    for f in findings:
        payload = f["payload"]
        if payload not in groups:
            groups[payload] = {"payload": payload, "module": f["module"],
                                 "confirmed": 0, "suspect": 0, "items": []}
            order.append(payload)
        groups[payload]["items"].append(f)
        if f["confidence"] == "confirmed":
            groups[payload]["confirmed"] += 1
        else:
            groups[payload]["suspect"] += 1
    ranked = [groups[k] for k in order]
    ranked.sort(key=lambda g: (-g["confirmed"], -g["suspect"]))
    return ranked


def group_by_target(findings: List[dict]) -> List[dict]:
    """Groups findings by target (url+method), for the Section 1/2 report
    layout - each target becomes one block containing its own per-param
    breakdown."""
    groups: Dict[tuple, dict] = {}
    order = []
    for f in findings:
        key = (f["url"], f["method"])
        if key not in groups:
            groups[key] = {"url": f["url"], "method": f["method"], "origin": f["origin"], "items": []}
            order.append(key)
        groups[key]["items"].append(f)
    return [groups[k] for k in order]
