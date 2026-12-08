"""v3.4-v3.6 (C5): rigorous time-based SQLi confirmation.

A single slow response to a SLEEP()-style payload is only a CANDIDATE
(see analyzer.py's "time_based_delay_candidate") - it could just as easily
be network jitter, a GC pause, or an unrelated slow query. This module
re-tests the SAME working injection syntax with >=5 DISTINCT delay values
and only confirms once the relationship between the requested delay (N)
and the observed response time is actually demonstrated (correlated),
instead of trusting one lucky/unlucky measurement.

v3.5/v3.6 fixes: the confirmation delays can exceed the engine's configured
--timeout (by design - waiting out the delay IS the test), which used to
make the larger delays time out and leave fewer than MIN_POINTS clean
readings - and ANY failure to reach full confirmation, including simply
not having gathered enough clean data, silently DROPPED the candidate
entirely rather than falling back to reporting it as unconfirmed. Now:
(1) confirmation requests use a per-request timeout large enough for the
largest delay tried, regardless of the global --timeout, and (2) a
"disproven" (enough points, no real correlation) candidate is dropped, but
an "inconclusive" one (too few clean points, e.g. due to unrelated
connectivity issues) falls back to a "suspect" finding instead of
vanishing. v3.6 also gives the initial candidate probes a delay-aware
timeout, so they can reach this confirmation stage in the first place.

v3.6 reliability behavior: a delay-aware timeout from an initial probe is
retained as a low-resource ``time_based_timeout_candidate`` suspect. It is
not immediately promoted to confirmed and is not followed by five more long
requests against an already saturated target; clean, non-timeout candidates
continue through the Pearson multi-point confirmation path.
"""
import re
from typing import List, Tuple

from core.models import FuzzJob, Anomaly
from pipeline.baseline import BaselineManager
from payloads.encoder import decode_url_layers, encode_like

MIN_POINTS = 5
CORRELATION_THRESHOLD = 0.85

_DELAY_FUNC_RE = re.compile(r"(SLEEP|PG_SLEEP|BENCHMARK)\(\s*\d+", re.IGNORECASE)
_WAITFOR_RE = re.compile(r"(WAITFOR\s+DELAY\s+'0:0:)\d+(')", re.IGNORECASE)

# Delay spread used for confirmation - deliberately independent of whatever
# N the original candidate used, and spread wide enough that random network
# jitter can't plausibly fake a monotonic trend across all 5 points.
_CONFIRM_DELAYS = [4, 7, 10, 13, 16]
# v3.5: per-request timeout for confirmation attempts - must comfortably
# exceed the LARGEST delay above, independent of the user's --timeout,
# since these requests are SUPPOSED to take a while.
_CONFIRM_TIMEOUT = max(_CONFIRM_DELAYS) + 8


def candidate_timeout_for_payloads(payloads: List[str], base_timeout: float) -> float:
    """Return a timeout that lets the initial candidate finish sleeping.

    Confirmation already has its own timeout, but the first dynamic probe
    must also be allowed to complete. Otherwise a generated SLEEP(N) larger
    than --timeout can never become a candidate and time-based SQLi is missed
    before confirmation starts.

    """
    largest_delay = 0
    for payload in payloads:
        decoded_payload = decode_url_layers(payload)
        for match in _DELAY_FUNC_RE.finditer(decoded_payload):
            number = re.search(r"\d+", match.group(0))
            if number:
                largest_delay = max(largest_delay, int(number.group(0)))
        for match in _WAITFOR_RE.finditer(decoded_payload):
            number = re.search(r"\d+'?$", match.group(0))
            if number:
                largest_delay = max(largest_delay, int(number.group(0).rstrip("'")))
    return max(float(base_timeout), float(largest_delay + 8))


def rescale_delay(payload: str, new_delay: int) -> str:
    """Swap whatever numeric delay a SLEEP()/PG_SLEEP()/BENCHMARK()/WAITFOR
    payload uses for `new_delay`, keeping everything else (the injection
    syntax/quote-breakout) identical."""
    decoded_payload = decode_url_layers(payload)
    out = _DELAY_FUNC_RE.sub(lambda m: f"{m.group(1)}({new_delay}", decoded_payload)
    out = _WAITFOR_RE.sub(lambda m: f"{m.group(1)}{new_delay}{m.group(2)}", out)
    return encode_like(payload, out)


def pearson_correlation(xs: List[float], ys: List[float]) -> float:
    """Pure-Python Pearson correlation coefficient - no numpy dependency."""
    n = len(xs)
    if n < 2:
        return 0.0
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    cov = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    var_x = sum((x - mean_x) ** 2 for x in xs)
    var_y = sum((y - mean_y) ** 2 for y in ys)
    if var_x == 0 or var_y == 0:
        return 0.0
    return cov / ((var_x ** 0.5) * (var_y ** 0.5))


def classify_time_based(delays: List[float], elapseds: List[float]) -> Tuple[str, float]:
    """Returns (outcome, r) where outcome is one of:
      - "confirmed"    : >=MIN_POINTS clean readings, strong correlation.
      - "disproven"    : >=MIN_POINTS clean readings, correlation too weak -
                          a genuine false positive (e.g. consistently-slow
                          server unrelated to the delay value).
      - "inconclusive" : fewer than MIN_POINTS clean readings were gathered
                          (e.g. some confirmation attempts errored/timed
                          out) - we simply couldn't test the hypothesis
                          properly, which is NOT the same as disproving it.
    """
    if len(delays) < MIN_POINTS:
        return "inconclusive", 0.0
    r = pearson_correlation(delays, elapseds)
    spread_ok = (max(elapseds) - min(elapseds)) >= (max(delays) - min(delays)) * 0.5
    if r >= CORRELATION_THRESHOLD and spread_ok:
        return "confirmed", r
    return "disproven", r


# Backward-compatible alias used by earlier tests.
def is_time_based_confirmed(delays: List[float], elapseds: List[float]):
    outcome, r = classify_time_based(delays, elapseds)
    return outcome == "confirmed", r


async def confirm_time_based_candidates(engine, candidates: List[Anomaly], baseline: BaselineManager,
                                          ui, verbose: bool = False, request_logger=None,
                                          control=None) -> List[Anomaly]:
    """For each candidate (one per distinct (target, payload) pair, already
    deduped by the caller), resend the SAME syntax at >=5 different delays
    (using a per-request timeout sized for the largest delay - v3.5) and
    classify the outcome as confirmed / disproven / inconclusive. Confirmed
    candidates are promoted to a "confirmed" `time_based_delay` finding;
    disproven ones are dropped (real false positives); inconclusive ones
    fall back to the original candidate as a "suspect" finding instead of
    vanishing (v3.5 fix)."""
    results: List[Anomaly] = []

    for candidate in candidates:
        if control is not None and control.stop_requested:
            break
        if candidate.reason == "time_based_timeout_candidate":
            # A timeout is the low-resource suspect tier.  Sending five more
            # long probes to an already saturated target would amplify the
            # outage and cannot produce clean Pearson points. Preserve the
            # suspect for reporting; successful, non-timeout candidates still
            # use the full multi-point confirmation below.
            results.append(Anomaly(
                result=candidate.result,
                module="sqli",
                reason="time_based_timeout_candidate",
                confidence="suspect",
                evidence=f"{candidate.evidence} - multi-point confirmation "
                         "deferred because the initial probe timed out; "
                         "manual low-rate verification recommended",
            ))
            continue
        job = candidate.result.job
        delays_tried: List[float] = []
        elapseds: List[float] = []
        error_count = 0

        for delay in _CONFIRM_DELAYS:
            if control is not None and control.stop_requested:
                break
            scaled_payload = rescale_delay(job.payload, delay)
            new_values = dict(job.param_values)
            for pname in job.fuzzed_params:
                new_values[pname] = scaled_payload
            confirm_job = FuzzJob(target=job.target, param_values=new_values,
                                    fuzzed_params=job.fuzzed_params, payload=scaled_payload,
                                    module="sqli", phase="dynamic")
            result = await engine.send(confirm_job, timeout_override=_CONFIRM_TIMEOUT)
            if request_logger is not None:
                request_logger.log(confirm_job, result)
            if result.error is not None:
                error_count += 1
                continue
            delays_tried.append(delay)
            elapseds.append(result.elapsed)
            if verbose:
                ui.log(f"sqli -> time-based confirm N={delay} elapsed={result.elapsed:.2f}s "
                       f"({job.target.url})")

        outcome, r = classify_time_based(delays_tried, elapseds)

        if outcome == "confirmed":
            points_str = ", ".join(f"N={d}->{e:.1f}s" for d, e in zip(delays_tried, elapseds))
            results.append(Anomaly(
                result=candidate.result, module="sqli", reason="time_based_delay",
                confidence="confirmed",
                evidence=f"delay correlates with response time across {len(delays_tried)} points "
                         f"(r={r:.2f}): {points_str}",
            ))
            ui.log(f"SQLI (time_based_delay) at {job.target.method.value} {job.target.url} "
                   f"param(s)={job.fuzzed_params} - correlation confirmed (r={r:.2f})", level="VULN")

        elif outcome == "inconclusive":
            # v3.5 fix: do NOT drop this - fall back to the original
            # candidate as "suspect" so it still shows up in the report.
            fallback_reason = ("time_based_timeout_candidate"
                               if candidate.reason == "time_based_timeout_candidate"
                               else "time_based_delay_candidate")
            results.append(Anomaly(
                result=candidate.result, module="sqli", reason=fallback_reason,
                confidence="suspect",
                evidence=f"{candidate.evidence} - full correlation confirmation INCOMPLETE "
                         f"({len(delays_tried)}/{MIN_POINTS} clean readings gathered, "
                         f"{error_count} confirmation attempt(s) errored/timed out) - "
                         f"manual verification recommended",
            ))
            if verbose:
                ui.log(f"sqli -> time-based candidate at {job.target.url} INCONCLUSIVE "
                       f"({len(delays_tried)}/{MIN_POINTS} points) - kept as suspect", level="WARN")

        elif verbose:
            ui.log(f"sqli -> time-based candidate at {job.target.url} did NOT correlate "
                   f"(r={r:.2f}) - disproven, dropped", level="WARN")

    return results
