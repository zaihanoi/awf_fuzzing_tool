"""Phase 3: Baseline Profiling.

Captures, per target:
  1. Timing baseline (average + stdev latency, global) - Phase 5 time-based
     SQLi checks, now also used by the static-phase check (v3.2).
  2. Per-target CONTENT-LENGTH baseline - lets analyzer recognize boolean-
     based SQLi (e.g. `' OR '1'='1'`, which returns MORE rows and a much
     longer response with ZERO database error text).
  3. Per-target HTTP STATUS baseline (v3.2) - lets analyzer recognize "this
     injected request returned 5xx, but the clean baseline request for the
     SAME target did NOT" as suspicious on its own, even when the error
     page's body is empty/has no "sql"/"error" text to grep for.
  4. Per-PARENT-PAGE content-length baseline (v3.2) - for POPUP_FORM targets
     discovered via a JS popup handler, captures the opening/parent page's
     own clean response length too, so Phase 5 can check whether fuzzing the
     popup had any observable side effect on the page that opened it.
"""
import asyncio
import statistics
from typing import Dict, List, Optional

from core.models import TargetNode, FuzzJob, FuzzResult, ParamOrigin
from core.engine import AsyncEngine
from core.combos import default_param_values


class BaselineManager:
    def __init__(self):
        self.avg: float = 0.2
        self.stdev: float = 0.05
        self.samples: int = 0
        self.target_lengths: Dict[str, int] = {}
        self.target_statuses: Dict[str, int] = {}
        self.target_bodies: Dict[str, str] = {}  # truncated clean body, for phrase comparison
        self.parent_page_lengths: Dict[str, int] = {}
        # v3.4 (C4): cross-validate boolean-based SQLi's TRUE and FALSE legs
        # before confirming, instead of trusting a single TRUE-condition hit.
        self.boolean_true_ratio: Dict[str, float] = {}     # target_key -> best TRUE-leg growth ratio seen
        self.boolean_false_normal: Dict[str, bool] = {}    # target_key -> did the FALSE leg stay near baseline?
        self.boolean_true_result: Dict[str, FuzzResult] = {}  # preserve the TRUE request for attribution
        self.boolean_confirmed: set = set()                # target_keys already cross-validated (avoid dup emits)

    def is_anomalous_delay(self, elapsed: float, factor: float = 3.0) -> bool:
        threshold = self.avg + max(self.stdev, 0.05) * factor
        # also require an absolute floor so a slow-but-normal server doesn't false-positive
        return elapsed > threshold and elapsed > self.avg + 2.0

    def boolean_anomaly_ratio(self, target_key: str, body_len: int):
        """Returns (is_anomalous, ratio) comparing body_len against this
        target's clean-response length. No baseline -> not anomalous."""
        base_len = self.target_lengths.get(target_key)
        if not base_len:
            return False, 1.0
        ratio = body_len / base_len
        anomalous = ratio >= 1.3 or (body_len - base_len) > 200
        return anomalous, ratio

    def size_drop_ratio(self, target_key: str, body_len: int):
        """Opposite direction of boolean_anomaly_ratio: a response that
        shrank a LOT (e.g. the app caught the SQL exception and rendered a
        near-blank error template, still HTTP 200) is just as suspicious as
        one that grew a lot."""
        base_len = self.target_lengths.get(target_key)
        if not base_len:
            return False, 1.0
        ratio = body_len / base_len
        anomalous = ratio <= 0.5 and (base_len - body_len) > 50
        return anomalous, ratio

    def record_boolean_true(self, target_key: str, ratio: float,
                            result: Optional[FuzzResult] = None):
        prev = self.boolean_true_ratio.get(target_key, 0.0)
        if ratio >= prev:
            self.boolean_true_ratio[target_key] = ratio
            if result is not None:
                self.boolean_true_result[target_key] = result

    def record_boolean_false(self, target_key: str, stayed_normal: bool):
        # Once we've seen a FALSE leg stay normal, keep that; don't let a
        # later noisy FALSE reading erase a previously-good cross-check.
        self.boolean_false_normal[target_key] = self.boolean_false_normal.get(target_key, False) or stayed_normal

    def boolean_cross_validated(self, target_key: str) -> bool:
        return target_key in self.boolean_true_ratio and self.boolean_false_normal.get(target_key, False)

    def is_new_server_error(self, target_key: str, status) -> bool:
        """True if `status` is 5xx AND this target's baseline (clean)
        request was NOT 5xx - i.e. the injected payload likely broke
        something, rather than this endpoint just always erroring."""
        if not status or status < 500:
            return False
        baseline_status = self.target_statuses.get(target_key)
        return not (baseline_status and baseline_status >= 500)


async def profile_baseline(engine: AsyncEngine, targets: List[TargetNode], samples: int = 10,
                           control=None) -> BaselineManager:
    bm = BaselineManager()
    if not targets:
        return bm

    async def _probe_target(target: TargetNode):
        # Use the target's real method and clean parameter set for every
        # baseline measurement. A GET of a POST form action is not a valid
        # latency baseline for the request that fuzzing will actually send.
        values = default_param_values(target)
        job = FuzzJob(target=target, param_values=values, fuzzed_params=[],
                       payload="", module="baseline", phase="baseline")
        result = await engine.send(job)
        return target, result

    # --- Timing baseline (uses the first target, but with its real method) ---
    probe = targets[0]
    timings = []
    for _ in range(samples):
        if control is not None and control.stop_requested:
            break
        _target, result = await _probe_target(probe)
        if result.error is None:
            timings.append(result.elapsed)

    if timings:
        bm.avg = statistics.mean(timings)
        bm.stdev = statistics.stdev(timings) if len(timings) > 1 else 0.05
        bm.samples = len(timings)

    # --- Per-target content-length + status baseline (one clean request each) ---
    # v3.5 perf fix: these probes are all independent of each other - the
    # old code awaited them ONE AT A TIME in a plain for-loop, which made
    # Phase 3 scale linearly with target count for no correctness reason
    # (unlike the timing-baseline loop above, which is intentionally
    # sequential - probing the SAME endpoint concurrently would skew the
    # very latency measurement it's trying to establish). Now gathered
    # concurrently, same as every other phase in the pipeline.
    parent_urls_to_probe = set()

    if control is not None and control.stop_requested:
        return bm
    probe_results = await asyncio.gather(*(_probe_target(t) for t in targets), return_exceptions=True)
    for item in probe_results:
        if isinstance(item, Exception):
            continue
        target, result = item
        if result.error is None:
            bm.target_lengths[target.key()] = len(result.body)
            bm.target_statuses[target.key()] = result.status
            bm.target_bodies[target.key()] = result.body[:3000]
        if target.origin == ParamOrigin.POPUP_FORM and target.parent_url:
            parent_urls_to_probe.add(target.parent_url)

    # --- Per-parent-page baseline (only for targets discovered via a popup) ---
    async def _probe_parent(url: str):
        result = await engine.raw_get(url)
        return url, result

    if parent_urls_to_probe and not (control is not None and control.stop_requested):
        parent_results = await asyncio.gather(
            *(_probe_parent(u) for u in parent_urls_to_probe), return_exceptions=True)
        for item in parent_results:
            if isinstance(item, Exception):
                continue
            url, result = item
            if result.error is None:
                bm.parent_page_lengths[url] = len(result.body)

    return bm
