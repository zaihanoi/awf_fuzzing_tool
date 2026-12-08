"""Phase 6: Reporting. Emits plain facts (module, confidence, evidence,
request details) - no remediation guidance is generated here or anywhere
else in the tool, per spec. v3.3: the .txt report is restructured into a
deduplicated, ranked, human-oriented layout (see write_txt) - .json stays
the flat, complete, one-entry-per-raw-hit format for scripting."""
import json
import time
from typing import List

from core.models import Anomaly
from utils.aggregator import group_by_signature, group_by_payload, group_by_target
from payloads.classifier import classify_payload

TOOL_VERSION = "3.6"

MAX_VECTOR_PAYLOADS_SHOWN = 12   # v3.4 (B3): cap per-vector-category list length
MAX_CARTESIAN_EXAMPLES = 3       # v3.4 (B3): confirmed multi-param groups show this many examples


def _is_composite(payload: str) -> bool:
    """A Cartesian-combo job's payload is a '|'-joined composite string
    (see core/combos.py's case-2 logic) - these pollute both the per-param
    payload listing and the cross-scan ranking table if enumerated/ranked
    like a normal standalone payload (v3.4, B3)."""
    return "|" in payload


def build_report(anomalies: List[Anomaly], meta: dict) -> dict:
    findings = []
    for a in anomalies:
        job = a.result.job
        findings.append({
            "module": a.module,
            "confidence": a.confidence,
            "reason": a.reason,
            "evidence": a.evidence,
            "raw_evidence": a.raw_evidence,
            "context": a.context,
            "url": job.target.url,
            "method": job.target.method.value,
            "origin": job.target.origin.value,
            "fuzzed_params": job.fuzzed_params,
            "payload": job.payload,
            "sent_params": job.param_values,
            "phase": job.phase,
            "http_status": a.result.status,
            "response_time_s": round(a.result.elapsed, 4),
        })
    return {
        "tool": "AWF - Async Web Fuzzer",
        "version": TOOL_VERSION,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "target": meta.get("target"),
        "modules": meta.get("modules"),
        "server_info": meta.get("server_info", {}),
        "stats": meta.get("stats", {}),
        "findings": findings,
        # Scan lifecycle status is explicit so a partial Ctrl+C report is not
        # mistaken for a clean, complete scan.  Defaults preserve the normal
        # report shape/semantics for uninterrupted runs.
        "interrupted": bool(meta.get("interrupted", False)),
        "incomplete": bool(meta.get("incomplete", False)),
        "cancel_reason": meta.get("cancel_reason"),
    }


def write_json(report: dict, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)


def _fmt_sent_params(sent_params: dict, fuzzed_params: list) -> str:
    fixed = {k: v for k, v in sent_params.items() if k not in fuzzed_params}
    if not fixed:
        return ""
    return ", ".join(f'{k}="{v}"' for k, v in fixed.items())


def write_txt(report: dict, path: str):
    """Human-readable scan report: a deduplicated summary, a cross-scan
    payload-effectiveness ranking, then confirmed/suspect findings grouped
    Target -> Parameter -> payload (with a response context snippet for
    confirmed hits)."""
    findings = report.get("findings", [])
    lines = []
    W = 80

    lines.append("=" * W)
    lines.append(f"AWF - Async Web Fuzzer v{report.get('version', TOOL_VERSION)} | Scan Report")
    lines.append(f"Generated : {report.get('generated_at')}")
    lines.append(f"Target    : {report.get('target')}")
    lines.append(f"Modules   : {', '.join(report.get('modules', []))}")
    if report.get("interrupted"):
        reason = report.get("cancel_reason") or "unknown"
        lines.append(f"Status    : INTERRUPTED (incomplete; reason: {reason})")
    else:
        lines.append("Status    : COMPLETE")
    server_info = report.get("server_info") or {}
    if server_info:
        lines.append(f"Server    : {' | '.join(f'{k}: {v}' for k, v in server_info.items())}")
    lines.append("=" * W)
    lines.append("")

    if not findings:
        lines.append("[SUMMARY]")
        lines.append("- No findings.")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return

    sig_groups = group_by_signature(findings)
    confirmed_groups = [g for g in sig_groups if g["confidence"] == "confirmed"]
    suspect_groups = [g for g in sig_groups if g["confidence"] == "suspect"]
    vulnerable_endpoints = {g["url"] for g in sig_groups}
    vulnerable_params = sorted({p for g in sig_groups for p in g["params"]})

    # ---- [SUMMARY] ----
    lines.append("[SUMMARY]")
    lines.append(f"- Unique Findings : {len(sig_groups)} (Confirmed: {len(confirmed_groups)} | "
                  f"Suspect: {len(suspect_groups)}) - deduplicated from {len(findings)} raw hits")
    lines.append(f"- Vulnerable Endpoints: {len(vulnerable_endpoints)} | "
                  f"Vulnerable Params: {len(vulnerable_params)} "
                  f"({', '.join(vulnerable_params)})" if vulnerable_params else
                  f"- Vulnerable Endpoints: {len(vulnerable_endpoints)} | Vulnerable Params: 0")
    lines.append("")

    # ---- [PAYLOAD EFFECTIVENESS RANKING] ----
    # v3.4 (B3): Cartesian-combo composite payloads ("|"-joined) are excluded
    # here - they're almost always unique-per-combo, so ranking them like a
    # normal repeated payload just floods the table with Suspect:1 noise and
    # dilutes the signal for payloads that were genuinely tested repeatedly.
    all_payload_groups = group_by_payload(findings)
    payload_groups = [g for g in all_payload_groups if not _is_composite(g["payload"])]
    excluded_composite = len(all_payload_groups) - len(payload_groups)

    lines.append("[PAYLOAD EFFECTIVENESS RANKING]")
    if excluded_composite:
        lines.append(f"(excluding {excluded_composite} Cartesian-combination composite payload(s) - "
                      f"see the per-parameter breakdown below instead)")
    header = f"{'Rank':<5}| {'Payload':<38}| {'Confirmed':<10}| {'Suspect':<8}| {'Primary Vector'}"
    lines.append(header)
    lines.append("-" * 5 + "+" + "-" * 39 + "+" + "-" * 11 + "+" + "-" * 9 + "+" + "-" * 20)
    for i, g in enumerate(payload_groups, 1):
        payload_disp = g["payload"] if len(g["payload"]) <= 36 else g["payload"][:33] + "..."
        vector = classify_payload(g["module"], g["payload"])
        lines.append(f"{i:<5}| {payload_disp:<38}| {g['confirmed']:<10}| {g['suspect']:<8}| {vector}")
    lines.append("")

    def _render_section(title: str, groups: List[dict], show_context: bool):
        lines.append("=" * W)
        lines.append(title)
        lines.append("=" * W)
        lines.append("")

        by_target = {}
        order = []
        for g in groups:
            key = (g["url"], g["method"])
            if key not in by_target:
                by_target[key] = {"origin": g["origin"], "params": {}}
                order.append(key)
            for item in g["items"]:
                by_target[key]["params"].setdefault(tuple(g["params"]), []).append((g, item))

        for n, key in enumerate(order, 1):
            url, method = key
            block = by_target[key]
            sample_item = next(iter(block["params"].values()))[0][1]
            baseline_str = _fmt_sent_params(sample_item["sent_params"], sample_item["fuzzed_params"])

            lines.append(f"[Target {n}] {method} {url} (HTTP {sample_item['http_status']} | {block['origin']})")
            if baseline_str:
                lines.append(f"Baseline Params: {baseline_str}")
            lines.append("")

            param_keys = sorted(block["params"].keys(), key=lambda t: ",".join(t))
            for pi, params in enumerate(param_keys):
                raw_entries = block["params"][params]
                # De-dup by exact payload text within this param - the same
                # payload can appear more than once here (e.g. matched in
                # both the static AND dynamic/mutation phase); show it once.
                seen_payloads = {}
                for g, item in raw_entries:
                    if item["payload"] not in seen_payloads:
                        seen_payloads[item["payload"]] = (g, item)
                entries = list(seen_payloads.values())

                param_label = ",".join(params) if params else "(none)"
                is_last_param = pi == len(param_keys) - 1
                branch = "└──" if is_last_param else "├──"
                cont = "    " if is_last_param else "│   "
                is_cartesian = len(params) > 1

                if is_cartesian:
                    # v3.4 (B3): a Cartesian-combo group's "payload" values
                    # are "|"-joined composites unique to each combination -
                    # enumerating them produces an unreadable wall of
                    # near-unique strings that tells a reader nothing a
                    # single-param breakdown hasn't already shown.
                    lines.append(f"  {branch} Parameters: {param_label} "
                                  f"(Cartesian product - {len(entries)} combination(s) tried, "
                                  f"same payload set as the single-param breakdown above)")
                    if show_context:
                        for gi, (g, item) in enumerate(entries[:MAX_CARTESIAN_EXAMPLES]):
                            is_last_item = (gi == len(entries) - 1
                                             or gi == MAX_CARTESIAN_EXAMPLES - 1)
                            item_branch = "└──" if is_last_item else "├──"
                            lines.append(f"  {cont}{item_branch} [{item['phase']}] {item['payload']}")
                            ctx = item.get("context") or item.get("evidence") or ""
                            if ctx:
                                item_cont = "    " if is_last_item else "│   "
                                lines.append(f"  {cont}{item_cont}    └── Context : {ctx}")
                        remaining = len(entries) - MAX_CARTESIAN_EXAMPLES
                        if remaining > 0:
                            lines.append(f"  {cont}└── (+{remaining} more Cartesian combination(s) "
                                          f"also confirmed, same reason - not shown individually)")
                    if not is_last_param:
                        lines.append("  │")
                    continue

                lines.append(f"  {branch} Parameter: {param_label} ({len(entries)} payload(s))")

                if show_context:
                    for gi, (g, item) in enumerate(entries):
                        is_last_item = gi == len(entries) - 1
                        item_branch = "└──" if is_last_item else "├──"
                        lines.append(f"  {cont}{item_branch} [{item['phase']}] {item['payload']}")
                        ctx = item.get("context") or item.get("evidence") or ""
                        if ctx:
                            item_cont = "    " if is_last_item else "│   "
                            lines.append(f"  {cont}{item_cont}    └── Context : {ctx}")
                else:
                    by_vector = {}
                    vec_order = []
                    for g, item in entries:
                        vec = classify_payload(g["module"], item["payload"])
                        if vec not in by_vector:
                            by_vector[vec] = []
                            vec_order.append(vec)
                        by_vector[vec].append(item["payload"])
                    for vec in vec_order:
                        unique_payloads = sorted(set(by_vector[vec]))
                        shown = unique_payloads[:MAX_VECTOR_PAYLOADS_SHOWN]
                        payloads_str = ", ".join(shown)
                        extra = len(unique_payloads) - len(shown)
                        if extra > 0:
                            payloads_str += f", ... (+{extra} more)"
                        lines.append(f"  {cont}    {vec:<20}: {payloads_str}")
                if not is_last_param:
                    lines.append("  │")
            lines.append("")

    if confirmed_groups:
        _render_section("SECTION 1: CONFIRMED FINDINGS (exact signature match / verified reflection)",
                         confirmed_groups, show_context=True)
    if suspect_groups:
        _render_section("SECTION 2: SUSPECT FINDINGS (weaker/heuristic signal - needs manual review)",
                         suspect_groups, show_context=False)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def resolve_output_path(output_arg):
    """v3.2: single-format output, chosen by the extension the user gave -
    NOT "always write both" like earlier versions. Returns (format, path):
      - None/omitted       -> ("txt", "output.txt")   [default]
      - "name.json"        -> ("json", "name.json")
      - "name.txt"         -> ("txt", "name.txt")
      - "name" (no ext)    -> ("txt", "name.txt")      [default to txt]
    """
    if not output_arg:
        return "txt", "output.txt"
    lower = output_arg.lower()
    if lower.endswith(".json"):
        return "json", output_arg
    if lower.endswith(".txt"):
        return "txt", output_arg
    return "txt", output_arg + ".txt"
