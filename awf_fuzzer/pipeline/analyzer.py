"""Analyzer worker logic (runs inline per-result in this implementation, but
kept as pure functions so it can trivially be moved behind its own queue).

Only facts are reported here (status, reason, evidence) - no remediation
advice or exploitation guidance is generated or printed anywhere."""
import re
import base64
from typing import Optional

from core.models import FuzzResult, Anomaly, FuzzJob
from pipeline.baseline import BaselineManager
from payloads.encoder import decode_url_layers

# --- SQL error signatures -----------------------------------------------
SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",       # vendor-agnostic (MySQL/MariaDB/etc.)
    r"SQL syntax.*(MySQL|MariaDB|SQL Server)",
    r"Warning.*mysqli?_",
    r"valid MySQL result",
    r"MySqlClient\.",
    r"PostgreSQL.*ERROR",
    r"pg_query\(\)",
    r"Warning.*pg_",
    r"ORA-\d{5}",
    r"Microsoft OLE DB Provider for ODBC Drivers",
    r"SQLite/JDBCDriver",
    r"SQLite\.Exception",
    r"SQLite3::query",
    r"Unclosed quotation mark",
    r"quoted string not properly terminated",
    r"Microsoft SQL Native Client error",
    r"Unknown column '.*' in",
    r"SQLSTATE\[",
    r"com\.mysql\.jdbc",
    r"org\.postgresql\.util\.PSQLException",
]
_SQL_RE = re.compile("|".join(SQL_ERROR_PATTERNS), re.IGNORECASE)

GENERIC_ERROR_PATTERNS = [
    r"something went wrong",
    r"an unexpected error (has )?occurred",
    r"an error has occurred",
    r"internal server error",
    r"unable to process (your )?request",
    r"please try again later",
]
_GENERIC_ERROR_RE = re.compile("|".join(GENERIC_ERROR_PATTERNS), re.IGNORECASE)

LFI_SIGNATURES = [
    r"root:.*:0:0:",       # /etc/passwd content
    r"\[extensions\]",     # windows win.ini content
    r"\[boot loader\]",
    r"for 16-bit app support",
]
_LFI_RE = re.compile("|".join(LFI_SIGNATURES), re.IGNORECASE)

# v3.4 (E10): standard phpinfo() output markers - confirms actual code
# execution via data://, php://input, etc., not just file disclosure.
_RCE_MARKERS = ("PHP Version", "System =>")

# v3.4 (SQLi time-based detection): syntax markers that identify a payload
# as a deliberate time-based probe, so it can be routed to the dedicated
# correlation-based confirmation mechanism instead of the generic checks.
_TIME_BASED_RE = re.compile(r"SLEEP\s*\(|WAITFOR\s+DELAY|PG_SLEEP\s*\(|BENCHMARK\s*\(", re.IGNORECASE)

# v3.4 (C4): crude boolean-condition polarity detection from payload text.
_BOOL_FALSE_MARKERS = ("1'='2", '1"="2', "1=2", "'a'='b")
_BOOL_TRUE_MARKERS = ("1'='1", '1"="1', "1=1", "'a'='a")

_B64_FULL_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# v3.5 (item 2, user's idea): the base64 encoding of "root:x:0:0:root:/root:"
# (21 bytes - deliberately a multiple of 3, so the encoding is byte-aligned
# and therefore deterministic regardless of what follows in the file, e.g.
# "/bin/bash" vs "/bin/sh", or whatever the next line is). If THIS exact
# base64 string appears ANYWHERE in a raw response, that's unambiguous
# confirmation of /etc/passwd content having been base64-encoded into the
# response - no need to decode the whole body or require it to be pure
# base64 top to bottom, which was the old approach's main fragility.
_PASSWD_B64_SIGNATURE = base64.b64encode(b"root:x:0:0:root:/root").decode()


def is_time_based_payload(payload: str) -> bool:
    # Dynamic payloads include special-only and all-character URL-encoded
    # variants. Decode for classification so every representation reaches
    # the dedicated multi-point confirmation path.
    return bool(_TIME_BASED_RE.search(decode_url_layers(payload)))


def _boolean_polarity(payload: str) -> Optional[str]:
    low = payload.lower()
    if any(m in low for m in _BOOL_FALSE_MARKERS):
        return "false"
    if any(m in low for m in _BOOL_TRUE_MARKERS):
        return "true"
    return None


def _boolean_state_key(job: FuzzJob) -> str:
    """Scope TRUE/FALSE correlation to one target and one fuzzed parameter set.

    A form can have several injection points. A TRUE response from one field
    must never be paired with a FALSE response from another field merely
    because both requests share the same URL and parameter names.
    """
    params = tuple(sorted(job.fuzzed_params))
    return f"{job.target.key()}::boolean:{params!r}"


def _reflected_value(job: FuzzJob, body: str) -> Optional[str]:
    """Return the first fuzzed param's *actual sent value* that shows up
    unencoded in the response body (works for single and cartesian jobs)."""
    for pname in job.fuzzed_params:
        val = job.param_values.get(pname, "")
        if val and val in body:
            return val
    return None


def _first_match(pattern: "re.Pattern", text: str) -> str:
    m = pattern.search(text)
    return m.group(0) if m else ""


def _extract_context(body: str, needle: str, window: int = 50) -> str:
    """A text window immediately around `needle`'s first occurrence in
    `body`, for showing readers WHERE/HOW a payload landed - not just
    THAT it matched. Falls back to `needle` itself if not found."""
    if not needle:
        return ""
    idx = body.find(needle)
    if idx == -1:
        return needle
    start = max(0, idx - window)
    end = min(len(body), idx + len(needle) + window)
    snippet = " ".join(body[start:end].split())  # collapse newlines/whitespace to one line
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(body) else ""
    return f"{prefix}{snippet}{suffix}"


def _try_base64_decode_full(text: str) -> Optional[str]:
    """Only attempt a decode if the ENTIRE response body, with ALL
    whitespace removed (not just leading/trailing - v3.5: base64 output is
    often wrapped at a fixed column width with internal newlines, which
    carry no semantic meaning and were previously causing a real decode to
    be missed), is a clean base64 blob - which is what a real php://filter
    success returns (nothing else: no HTML, no warnings)."""
    candidate = re.sub(r"\s+", "", text)
    if len(candidate) < 20 or not _B64_FULL_RE.match(candidate):
        return None
    try:
        padded = candidate + "=" * (-len(candidate) % 4)
        return base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
    except Exception:
        return None


def _lfi_base64_anomaly(result: FuzzResult, job: FuzzJob, body: str) -> Optional[Anomaly]:
    """Shared by static AND dynamic analysis.

    v3.5 (item 2, user's idea): checks for the precomputed
    _PASSWD_B64_SIGNATURE directly as a RAW substring of the response FIRST
    - this works regardless of any HTML wrapping, surrounding whitespace,
    or other content around the base64 blob, since it's just a plain
    substring search, not a "decode the whole body" operation. This is
    more robust than (and now takes priority over) the full-body-decode
    path below, which still exists for the DIFFERENT goal of recognizing
    base64-encoded PHP/HTML SOURCE CODE (an unknown target file, so there's
    no fixed signature to search for - it genuinely must be decoded).
    """
    if "php://filter" not in job.payload or not body.strip():
        return None

    # v3.5 bugfix found during testing: searching for the signature in the
    # RAW body (with whitespace intact) misses it if the base64 happens to
    # be line-wrapped AND the wrap boundary falls in the middle of the
    # signature - a combination that defeated both this check and the
    # decode-fallback below when tested together. Strip all whitespace
    # before searching, same as the decode path already does.
    body_no_ws = re.sub(r"\s+", "", body)
    if _PASSWD_B64_SIGNATURE in body_no_ws:
        return Anomaly(result=result, module="lfi", reason="base64_wrapper_content_disclose",
                        confidence="confirmed",
                        evidence="base64-encoded /etc/passwd signature "
                                  "(root:x:0:0:root:/root...) found in response",
                        raw_evidence=body.strip()[:500],
                        context=_extract_context(body_no_ws, _PASSWD_B64_SIGNATURE))

    decoded = _try_base64_decode_full(body)
    if not decoded:
        return None
    if _LFI_RE.search(decoded):
        matched = _first_match(_LFI_RE, decoded)
        return Anomaly(result=result, module="lfi", reason="base64_wrapper_content_disclose",
                        confidence="confirmed", evidence=matched,
                        raw_evidence=body.strip()[:500], context=_extract_context(decoded, matched))
    if "<?php" in decoded or "<?=" in decoded or "<html" in decoded.lower() or "<!DOCTYPE" in decoded:
        return Anomaly(result=result, module="lfi", reason="base64_source_disclosure",
                        confidence="confirmed", evidence=decoded[:200],
                        raw_evidence=body.strip()[:500], context=decoded[:200])
    return None


def _lfi_rce_anomaly(result: FuzzResult, job: FuzzJob, body: str) -> Optional[Anomaly]:
    """v3.4 (E10): confirm actual code execution for data://, php://input
    and similar RCE-oriented payloads by recognizing phpinfo()'s standard
    output markers - the most severe outcome this module can find, and
    previously invisible to every existing detector."""
    is_rce_payload = ("data://" in job.payload or "php://input" in job.payload
                       or "expect://" in job.payload)
    if not is_rce_payload:
        return None
    if all(marker in body for marker in _RCE_MARKERS):
        idx = body.find("PHP Version")
        context = _extract_context(body, "PHP Version", window=80)
        return Anomaly(result=result, module="lfi", reason="rce_confirmed",
                        confidence="confirmed",
                        evidence="phpinfo() output detected (PHP Version / System => markers present)",
                        context=context)
    return None


def _sql_error_anomaly(result: FuzzResult, body: str, baseline: Optional[BaselineManager]) -> Optional[Anomaly]:
    """Exact signature match (confirmed) -> generic vague-phrase match
    (suspect) -> generic 5xx-on-injection fallback (suspect, status-only -
    no longer requires "sql"+"error" text in the body)."""
    if _SQL_RE.search(body):
        matched = _first_match(_SQL_RE, body)
        return Anomaly(result=result, module="sqli", reason="sql_error_message",
                        confidence="confirmed", evidence=matched,
                        context=_extract_context(body, matched))

    if _GENERIC_ERROR_RE.search(body):
        target_key = result.job.target.key()
        baseline_body = baseline.target_bodies.get(target_key, "") if baseline else ""
        if not _GENERIC_ERROR_RE.search(baseline_body):
            matched = _first_match(_GENERIC_ERROR_RE, body)
            return Anomaly(result=result, module="sqli", reason="generic_error_phrase",
                            confidence="suspect", evidence=matched,
                            context=_extract_context(body, matched))

    if baseline and baseline.is_new_server_error(result.job.target.key(), result.status):
        baseline_status = baseline.target_statuses.get(result.job.target.key())
        return Anomaly(result=result, module="sqli", reason="server_error_on_injection",
                        confidence="suspect",
                        evidence=f"HTTP {result.status} returned for an SQLi-fuzzed request "
                                 f"(clean baseline for this target: {baseline_status or 'n/a'})")

    return None


def _boolean_based_anomaly(result: FuzzResult, body: str, baseline: Optional[BaselineManager]) -> Optional[Anomaly]:
    """v3.4 (C4): cross-validates the TRUE-condition leg (e.g. `' OR
    '1'='1'`) against the FALSE-condition leg (e.g. `' AND '1'='2'`) before
    confirming - growth on TRUE alone is only "suspect" until a FALSE-leg
    result staying near baseline is ALSO observed for the same target
    (in either order - whichever leg completes the cross-check second is
    the one that emits the "confirmed" anomaly)."""
    if baseline is None:
        return None
    job = result.job
    target_key = job.target.key()
    state_key = _boolean_state_key(job)
    anomalous, ratio = baseline.boolean_anomaly_ratio(target_key, len(body))
    polarity = _boolean_polarity(job.payload)
    if polarity is None:
        return None  # only cross-validate payloads we can classify as TRUE/FALSE-style

    if polarity == "true" and anomalous:
        baseline.record_boolean_true(state_key, ratio, result)
    elif polarity == "false":
        baseline.record_boolean_false(state_key, not anomalous)

    if baseline.boolean_cross_validated(state_key) and state_key not in baseline.boolean_confirmed:
        baseline.boolean_confirmed.add(state_key)
        true_ratio = baseline.boolean_true_ratio.get(state_key, ratio)
        # If the FALSE leg completed the pair, report the TRUE request that
        # actually produced the growth. The old code attached the finding to
        # whichever concurrent worker happened to finish second.
        confirmed_result = baseline.boolean_true_result.get(state_key, result)
        return Anomaly(result=confirmed_result, module="sqli", reason="boolean_based_anomaly",
                        confidence="confirmed",
                        evidence=f"TRUE-condition response grew ~{true_ratio:.2f}x vs baseline while "
                                 f"FALSE-condition stayed near baseline - cross-validated")

    if polarity == "true" and anomalous:
        return Anomaly(result=result, module="sqli", reason="boolean_based_anomaly",
                        confidence="suspect",
                        evidence=f"response length {len(body)} vs clean baseline "
                                 f"{baseline.target_lengths.get(target_key)} (~{ratio:.2f}x) - "
                                 f"TRUE-condition growth only, FALSE-condition cross-check pending")
    return None


def _sql_size_drop_anomaly(result: FuzzResult, body: str, baseline: Optional[BaselineManager]) -> Optional[Anomaly]:
    if baseline is None:
        return None
    job = result.job
    if result.status != 200:
        return None
    anomalous, ratio = baseline.size_drop_ratio(job.target.key(), len(body))
    if not anomalous:
        return None
    return Anomaly(result=result, module="sqli", reason="anomalous_size_drop",
                    confidence="suspect",
                    evidence=f"response length {len(body)} vs clean baseline "
                             f"{baseline.target_lengths.get(job.target.key())} "
                             f"(~{ratio:.2f}x, still HTTP 200)")


def _generic_size_anomaly(result: FuzzResult, job: FuzzJob, body: str,
                           baseline: Optional[BaselineManager]) -> Optional[Anomaly]:
    if baseline is None:
        return None
    base_len = baseline.target_lengths.get(job.target.key())
    if not base_len:
        return None
    delta = abs(len(body) - base_len)
    payload_len = max(len(job.payload), 1)
    if delta < payload_len * 3:
        return None
    ratio = len(body) / base_len
    if not (ratio >= 1.3 or ratio <= 0.5 or delta > 300):
        return None
    return Anomaly(result=result, module=job.module, reason="anomalous_response_size",
                    confidence="suspect",
                    evidence=f"response length {len(body)} vs clean baseline {base_len} "
                             f"(~{ratio:.2f}x, payload length {len(job.payload)})")


def analyze_static(result: FuzzResult, baseline: Optional[BaselineManager] = None) -> Optional[Anomaly]:
    job: FuzzJob = result.job
    if result.error or job is None:
        return None
    body = result.body or ""

    if job.module == "sqli":
        anomaly = _sql_error_anomaly(result, body, baseline)
        if anomaly:
            return anomaly
        anomaly = _boolean_based_anomaly(result, body, baseline)
        if anomaly:
            return anomaly
        anomaly = _sql_size_drop_anomaly(result, body, baseline)
        if anomaly:
            return anomaly
        # v3.4 (A1): the old "unexpected_delay_static" check (any static
        # payload + any observed delay = suspect) was removed entirely -
        # it fired on payloads that were never time-based by design and
        # was dominated by network/concurrency noise. Time-based detection
        # now lives ONLY in the dedicated, rigorous mechanism (see
        # is_time_based_payload() + the Phase-5 correlation confirmation
        # step in awf.py), which only ever applies to genuine SLEEP()/
        # WAITFOR-style payloads.

    if job.module == "xss":
        reflected = _reflected_value(job, body)
        if reflected:
            return Anomaly(result=result, module="xss", reason="unencoded_reflection",
                            confidence="suspect", evidence=reflected,
                            context=_extract_context(body, reflected))
        anomaly = _generic_size_anomaly(result, job, body, baseline)
        if anomaly:
            return anomaly

    if job.module == "lfi":
        if _LFI_RE.search(body):
            matched = _first_match(_LFI_RE, body)
            return Anomaly(result=result, module="lfi", reason="file_content_disclosed",
                            confidence="confirmed", evidence=matched,
                            context=_extract_context(body, matched))
        anomaly = _lfi_rce_anomaly(result, job, body)
        if anomaly:
            return anomaly
        anomaly = _lfi_base64_anomaly(result, job, body)
        if anomaly:
            return anomaly
        anomaly = _generic_size_anomaly(result, job, body, baseline)
        if anomaly:
            return anomaly

    return None


def analyze_time_based_timeout(result: FuzzResult,
                               baseline: Optional[BaselineManager],
                               timeout_budget: Optional[float]) -> Optional[Anomaly]:
    """Keep a delay-aware timeout as a *suspect* time-based signal.

    A timeout is not proof: it can be caused by a saturated worker pool,
    proxy, network, or database.  It is nevertheless different from an
    arbitrary transport error when the request carried a recognized
    time-based payload, the target had a healthy baseline, and the elapsed
    time reached the delay-aware deadline.  The dedicated multi-point
    confirmer decides whether it can be promoted to ``confirmed``.
    """
    job = result.job
    if (job is None or job.module != "sqli" or job.phase != "dynamic"
            or result.error != "timeout" or not timeout_budget
            or not is_time_based_payload(job.payload)):
        return None

    # aiohttp's timeout is a deadline, so tolerate small scheduling/clock
    # differences but reject a connect failure that happened well before the
    # expected delay window.
    deadline_floor = max(float(timeout_budget) * 0.90, 0.5)
    if result.elapsed < deadline_floor:
        return None

    target_key = job.target.key()
    baseline_status = baseline.target_statuses.get(target_key) if baseline else None
    healthy_baseline = bool(baseline and (
        (baseline_status is not None and baseline_status < 500)
        or (baseline_status is None and baseline.samples > 0)
    ))
    if not healthy_baseline:
        return None

    return Anomaly(
        result=result,
        module="sqli",
        reason="time_based_timeout_candidate",
        confidence="suspect",
        evidence=(f"time-based payload reached the delay-aware timeout "
                  f"({result.elapsed:.2f}s/{float(timeout_budget):.2f}s); "
                  "server saturation or a delayed SQL execution is possible, "
                  "awaiting controlled multi-point confirmation"),
    )


def analyze_dynamic(result: FuzzResult, baseline: Optional[BaselineManager] = None) -> Optional[Anomaly]:
    job: FuzzJob = result.job
    if result.error or job is None:
        return None
    body = result.body or ""

    if job.module == "sqli":
        if (result.error is None and baseline and is_time_based_payload(job.payload)
                and baseline.is_anomalous_delay(result.elapsed)):
            # v3.4 (C5): a single slow response to a SLEEP()-style payload
            # is only a CANDIDATE now - never immediately "confirmed". The
            # dedicated correlation step in awf.py (>=5 distinct delay
            # values, checking the relationship between N and elapsed time)
            # decides whether this gets promoted to confirmed.
            return Anomaly(result=result, module="sqli", reason="time_based_delay_candidate",
                            confidence="suspect",
                            evidence=f"response took {result.elapsed:.2f}s vs baseline {baseline.avg:.2f}s "
                                     f"- awaiting multi-point delay correlation confirmation")
        anomaly = _sql_error_anomaly(result, body, baseline)
        if anomaly:
            return anomaly
        anomaly = _boolean_based_anomaly(result, body, baseline)
        if anomaly:
            return anomaly
        anomaly = _sql_size_drop_anomaly(result, body, baseline)
        if anomaly:
            return anomaly

    elif job.module == "xss":
        reflected = _reflected_value(job, body)
        if reflected:
            return Anomaly(result=result, module="xss", reason="unencoded_reflection",
                            confidence="confirmed", evidence=reflected,
                            context=_extract_context(body, reflected))
        anomaly = _generic_size_anomaly(result, job, body, baseline)
        if anomaly:
            return anomaly

    elif job.module == "lfi":
        if result.error is None:
            anomaly = _lfi_rce_anomaly(result, job, body)
            if anomaly:
                return anomaly
            anomaly = _lfi_base64_anomaly(result, job, body)
            if anomaly:
                return anomaly
        if _LFI_RE.search(body):
            matched = _first_match(_LFI_RE, body)
            return Anomaly(result=result, module="lfi", reason="file_content_disclosed",
                            confidence="confirmed", evidence=matched,
                            context=_extract_context(body, matched))
        anomaly = _generic_size_anomaly(result, job, body, baseline)
        if anomaly:
            return anomaly

    return None
