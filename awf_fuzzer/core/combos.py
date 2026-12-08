"""Generate the full parameter x payload job matrix for one TargetNode.

Rules implemented (per spec):
  1. Fuzz each fuzzable param ONE AT A TIME -> every other fuzzable param gets
     its own observed default value (or a benign filler "1" if unknown), and
     every FIXED param (submit buttons, hidden fields, csrf tokens, ...) is
     always sent with its required default value.
       e.g. for <input name=id> + <input type=submit name=Submit value=Submit>
            -> {Submit: "Submit", id: PAYLOAD}   (matches the exact example
               in the spec: "Submit=Submit&id=payload")

  2. If there is more than one fuzzable param, ALSO run the true Cartesian
     product of payloads across all fuzzable params simultaneously
     (param1=payload_i, param2=payload_j, ... for every combination),
     capped at MAX_COMBOS to keep runs tractable on forms with many fields.

  3. Fixed params are never fuzzed themselves; they are simply carried along
     with their default value in every job, as required.
"""
from itertools import product
from typing import Dict, List

from core.models import TargetNode, FuzzJob

BENIGN_FILLER = "1"
MAX_COMBOS = 500  # safety cap against combinatorial explosion on wide forms


def default_param_values(target: TargetNode) -> Dict[str, str]:
    """The 'clean' param values for a target - its own observed defaults
    (or a benign filler where none is known). Used both to build fuzz jobs
    and, standalone, to capture a clean baseline response (see baseline.py)."""
    values = {}
    for p in target.params:
        values[p.name] = p.default_value if p.default_value is not None else BENIGN_FILLER
    return values


# Backward-compatible alias (internal call sites below).
_base_values = default_param_values


def build_jobs(target: TargetNode, payloads: List[str], module: str, phase: str = "static") -> List[FuzzJob]:
    jobs: List[FuzzJob] = []
    fuzzable = target.fuzzable_params()
    base = _base_values(target)

    if not fuzzable or not payloads:
        return jobs

    # --- Case 1: one fuzzable param at a time -------------------------------
    for p in fuzzable:
        for payload in payloads:
            values = dict(base)
            values[p.name] = payload
            jobs.append(FuzzJob(
                target=target, param_values=values, fuzzed_params=[p.name],
                payload=payload, module=module, phase=phase,
            ))

    # --- Case 2: true Cartesian product across ALL fuzzable params at once --
    if len(fuzzable) > 1:
        count = 0
        for combo in product(payloads, repeat=len(fuzzable)):
            if count >= MAX_COMBOS:
                break
            values = dict(base)
            fuzzed_names = []
            for p, payload_for_p in zip(fuzzable, combo):
                values[p.name] = payload_for_p
                fuzzed_names.append(p.name)
            jobs.append(FuzzJob(
                target=target, param_values=values, fuzzed_params=fuzzed_names,
                payload="|".join(combo), module=module, phase=phase,
            ))
            count += 1

    return jobs
