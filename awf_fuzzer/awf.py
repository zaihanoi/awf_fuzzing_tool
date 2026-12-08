#!/usr/bin/env python3
"""AWF - Async Web Fuzzer (v3.6)

A spider-first, feedback-driven, fully asynchronous black-box fuzzer for
SQL Injection, XSS and File Inclusion. Built end-to-end on aiohttp.

v3.4 added: a fully RECURSIVE dynamic-generation architecture (every target
gets at least one broad dynamic pass even with a clean static phase; any
payload - static or dynamic - that shows a new suspect signal seeds
further mutation, bounded by a depth cap and dedup), multi-point
correlation confirmation for time-based SQLi, TRUE/FALSE cross-validated
boolean-based SQLi, Stored XSS detection, LFI RCE confirmation, a
/etc/passwd-aware base64 wrapper check, a universal URL-encoding layer,
and a Cartesian-findings readability fix.

v3.6 is the final reliability and correctness pass over v3.5.2:
request logs now truncate per run instead of accumulating forever; the
base64 /etc/passwd check now searches for a precomputed signature
directly in the raw response (works regardless of HTML wrapping or
line-wrapped base64, no longer needs the whole body to decode cleanly) and
is "confirmed" rather than "suspect"; the LFI wrapper and "....//" and
mutation paths now preserve their traversal "shell" instead of reverting
to plain "../" when varying depth, and the wrapper itself now sweeps
multiple depths; time-based confirmation requests use a dedicated timeout
sized for the delay being tested (previously could silently fail against
the default --timeout) and an inconclusive (not disproven) result now
falls back to a "suspect" finding instead of vanishing; and the whole
pipeline is now defended in depth against any single internal exception
discarding an entire run's already-found findings. It additionally bounds
initial feedback seeds, uses method-correct baselines, scopes boolean
cross-validation per fuzzed parameter set, preserves form identity and
intentional URL encoding, fuzzes query parameters embedded in form actions,
applies all four URL-encoding modes to dynamic/mutated payloads, gives time
probes a delay-aware timeout, and keeps dynamic progress pair-based while
jobs run through a bounded queue.

The reliability layer also treats the first Ctrl+C as a cooperative cancel:
new jobs stop entering the bounded queue, active/queued work is drained, and
the ordinary Summary/report/request-log path runs with an explicit
``interrupted``/``incomplete`` status.  A second Ctrl+C restores the default
SIGINT action (exit 130).  Broad mutation canonicalizes the logical payload
before mutation and reports its internal job percentage separately from the
target+module pair bar.  Request logs label GET query values and POST query /
body values separately.

For authorized security testing / CTF / lab environments only.
"""
import argparse
import asyncio
import os
import signal
import sys
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from core.models import TargetNode, HttpMethod, ParamOrigin, FuzzJob, FuzzResult, Anomaly
from core.control import ScanControl
from core.progress import format_internal_progress
from core.engine import AsyncEngine
from core.ui import UI
from core.combos import build_jobs
from pipeline.crawler import crawl, node_from_query, node_from_form
from pipeline.baseline import profile_baseline
from pipeline.analyzer import (analyze_static, analyze_dynamic,
                               analyze_time_based_timeout, is_time_based_payload)
from pipeline.time_based import confirm_time_based_candidates, candidate_timeout_for_payloads
from payloads.generator import (load_static_payloads, generate_dynamic_sqli,
                                  generate_dynamic_xss, generate_dynamic_lfi)
from payloads.mutator import mutate_sqli, mutate_xss, mutate_lfi, infer_xss_context
from payloads.encoder import canonicalize_payloads, decode_url_layers
from utils.reporter import build_report, write_json, write_txt, resolve_output_path
from utils.request_log import RequestLogger
from utils.fingerprint import extract_server_fingerprint
from utils.aggregator import group_by_signature


DEFAULT_EXCLUDED_EXT = {".jpg", ".jpeg", ".png", ".gif", ".css", ".js", ".svg", ".ico",
                         ".woff", ".woff2", ".ttf", ".mp4", ".pdf", ".zip"}

VALID_MODULES = {"sqli", "xss", "lfi"}
MAX_RECURSION_DEPTH = 3
# Independently found while testing: without a per-round cap, a detector
# that matches broadly (e.g. many syntactically-valid mutation variants all
# legitimately triggering boolean-based growth against a very permissive
# target) can carry an unbounded number of new seeds into the next
# recursion round, each spawning up to ~40 more mutations - genuine
# combinatorial blowup, not just a test-harness artifact. Cap how many
# distinct new seeds proceed to the next round regardless of how many were
# found.
MAX_SEEDS_PER_ROUND = 5
# A saturated target can make many encoding variants time out together. Keep
# the report useful and stop adding load after a small, deterministic budget;
# one timeout candidate is enough to preserve the low-resource signal.
MAX_TIMEOUT_CANDIDATES_PER_PAIR = 3


def _select_dynamic_seeds(anomalies, limit: int = MAX_SEEDS_PER_ROUND):
    """Select a bounded, deterministic seed set for a mutation round.

    Mutation is still feedback-driven and uses the exact payload that caused
    the signal. The cap is applied to the initial static round as well as to
    later dynamic rounds, and duplicate payloads do not consume the budget.
    Jobs generated from a selected payload still cover every fuzzable
    parameter through build_jobs().
    """
    ordered = sorted(
        anomalies,
        key=lambda a: (
            0 if a.confidence == "confirmed" else 1,
            a.result.job.payload,
        ),
    )
    selected = []
    seen = set()
    for anomaly in ordered:
        payload = anomaly.result.job.payload
        if payload in seen:
            continue
        seen.add(payload)
        selected.append((payload, anomaly.result.body))
        if len(selected) >= limit:
            break
    return selected


def validate_args(args):
    """Validate numeric runtime controls before constructing semaphores."""
    if args.depth < 0:
        raise ValueError(f"--depth must be >= 0 (got {args.depth}).")
    if args.max_depth < 1:
        raise ValueError(f"--max-depth must be >= 1 (got {args.max_depth}).")
    if args.threads < 1:
        raise ValueError(f"--threads must be >= 1 (got {args.threads}).")
    if args.timeout <= 0:
        raise ValueError(f"--timeout must be > 0 (got {args.timeout}).")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="awf.py",
        description=(
            "AWF (Async Web Fuzzer) v3.6 - a spider-first, feedback-driven, fully\n"
            "asynchronous black-box web vulnerability fuzzer for SQL Injection,\n"
            "XSS and File Inclusion.\n\n"
            "Pipeline: user-target intake -> spidering -> baseline profiling ->\n"
            "static fuzzing -> RECURSIVE dynamic fuzzing (every target gets at\n"
            "least one broad dynamic pass; any payload showing a new suspect\n"
            "signal - static or dynamic - seeds further mutation, up to a depth\n"
            "cap) -> JSON or human-readable TXT report.\n\n"
            "The user-supplied -u target (its own query params and any form found\n"
            "on that exact page) is ALWAYS fuzzed first, before any crawled page."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python awf.py -u http://target.com/ -m sqli,xss -t 50 --depth 2 -o report.json\n"
            "  python awf.py -u \"http://target.com/item.php?id=1\" -m all\n"
            "  python awf.py -u http://target.com/login.php -m sqli,xss --exclude .png,.jpg\n"
            "  python awf.py -u http://target.com/ -m all --proxy http://127.0.0.1:8080 -v\n"
            "  python awf.py -u http://127.0.0.1:8080/ -m all --force-ipv4 --log-file requests.log\n"
        ),
    )

    basic = parser.add_argument_group("Basic")
    basic.add_argument("-u", "--url", required=True, metavar="URL",
                        help="Target root URL to fuzz (required). May include query "
                             "parameters, e.g. 'http://target.com/item.php?id=1' - "
                             "these are fuzzed FIRST, before any crawled endpoint.")
    basic.add_argument("-m", "--modules", required=True, metavar="MODULES",
                        help="Comma-separated modules to run: sqli,xss,lfi  or 'all'.")

    crawler_grp = parser.add_argument_group("Crawler configuration")
    crawler_grp.add_argument("--depth", type=int, default=2, metavar="N",
                              help="Spidering depth from the target URL (default: 2, "
                                   "if the flag is omitted). Must be >= 0; 0 means "
                                   "'don't follow any links, only fuzz the -u target "
                                   "itself and query params already on it'.")
    crawler_grp.add_argument("--exclude", default="", metavar="EXT,EXT,...",
                              help="Extra comma-separated file extensions to skip while "
                                   "crawling, on top of the built-in static-asset list "
                                   "(.jpg,.png,.css,.js,...), e.g. --exclude .pdf,.docx")

    engine_grp = parser.add_argument_group("Fuzzing engine configuration")
    engine_grp.add_argument("-t", "--threads", type=int, default=50, metavar="N",
                             help="Number of concurrent async workers (default: 50).")
    engine_grp.add_argument("--timeout", type=int, default=10, metavar="SECONDS",
                             help="Max seconds to wait for a single HTTP response "
                                  "(default: 10).")
    engine_grp.add_argument("--max-depth", type=int, default=MAX_RECURSION_DEPTH, metavar="N",
                             help=f"Max recursive mutation rounds per target+module "
                                  f"before giving up even if new suspects keep appearing "
                                  f"(default: {MAX_RECURSION_DEPTH}). Safety cap against a "
                                  f"noisy/pathological target.")

    adv_grp = parser.add_argument_group("Advanced")
    adv_grp.add_argument("--cookie", default=None, metavar="\"k=v; k2=v2\"",
                          help="Cookie header sent with every request (e.g. for "
                               "authenticated fuzzing).")
    adv_grp.add_argument("--header", action="append", default=[], metavar="\"Name: Value\"",
                          help="Extra HTTP header sent with every request. Repeatable.")
    adv_grp.add_argument("--proxy", default=None, metavar="http://127.0.0.1:8080",
                          help="Route all traffic through an HTTP proxy (e.g. Burp Suite).")
    adv_grp.add_argument("--insecure", action="store_true",
                          help="Disable TLS certificate verification.")
    adv_grp.add_argument("--force-ipv4", action="store_true",
                          help="Force IPv4 when connecting. Fixes a common silent-"
                               "failure case where a hostname like 'localhost' "
                               "resolves to an IPv6 address the target isn't "
                               "listening on, causing every request to fail its "
                               "connection (shows up as 0 findings with no errors "
                               "visible unless -v is used). Recommended for local "
                               "lab targets such as 'localhost' or '127.0.0.1'.")

    out_grp = parser.add_argument_group("Output")
    out_grp.add_argument("-o", "--output", default=None, metavar="FILE",
                          help="Where to write the findings report. Supports two "
                               "formats, chosen by the extension you give: '-o "
                               "report.json' writes ONLY report.json (machine-"
                               "readable); '-o report.txt' writes ONLY report.txt "
                               "(human-readable, indented bullet list) - never both "
                               "at once. If -o is omitted entirely, defaults to "
                               "writing 'output.txt'.")
    out_grp.add_argument("--log-file", default=None, metavar="requests.log",
                          help="Write an ffuf-style line for EVERY request attempted "
                               "(not just anomalies) to this file: position/payload "
                               "plus [Status, Size, Words, Lines, Duration]. Useful for "
                               "reviewing the full run, since the live log panel only "
                               "keeps the most recent lines. Defaults to "
                               "'<output-stem>_requests.log' if -o is given, else "
                               "'awf_requests.log'.")
    out_grp.add_argument("-v", "--verbose", action="store_true",
                          help="Log every request/response outcome, not just anomalies.")

    return parser


def parse_modules(raw: str):
    raw = raw.strip().lower()
    if raw == "all":
        return ["sqli", "xss", "lfi"]
    mods = [m.strip() for m in raw.split(",") if m.strip()]
    bad = [m for m in mods if m not in VALID_MODULES]
    if bad or not mods:
        raise ValueError(f"Invalid module(s): {bad or raw}. Choose from sqli,xss,lfi or 'all'.")
    return mods


def build_headers(cookie, header_list):
    headers = {"User-Agent": "AWF/3.6 (Async Web Fuzzer)"}
    for h in header_list:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    if cookie:
        headers["Cookie"] = cookie
    return headers


async def build_user_targets(engine: AsyncEngine, url: str, log):
    """Turn the user-supplied URL itself into the highest-priority target(s):
    its own query params AND any <form> living on that exact page. Also
    passively captures a server fingerprint (Server/X-Powered-By/... headers)
    from this same request - zero extra requests needed (v3.3)."""
    targets = []
    seen_keys = set()
    server_info = {}

    if "?" in url:
        node = node_from_query(url)
        node.origin = ParamOrigin.USER_INPUT
        node.priority = 0
        if node.params:
            targets.append(node)
            seen_keys.add(node.key())

    result = await engine.raw_get(url)
    if not result.error:
        server_info = extract_server_fingerprint(result.headers)
    if not result.error and result.body:
        try:
            soup = BeautifulSoup(result.body, "html.parser")
        except Exception:
            # v3.5: match crawl()'s existing guard around BeautifulSoup -
            # pathologically malformed HTML on the VERY FIRST page fetched
            # must not crash the whole run before fuzzing even begins.
            soup = None
        if soup is not None:
            for form in soup.find_all("form"):
                node = node_from_form(form, url)
                node.origin = ParamOrigin.USER_FORM
                node.priority = 0
                if node.params and node.key() not in seen_keys:
                    targets.append(node)
                    seen_keys.add(node.key())

    log(f"User-supplied target yielded {len(targets)} priority target(s).")
    return targets, seen_keys, server_info


async def _run_jobs(engine, jobs, ui: UI, task_name: str, analyzer_fn, baseline=None,
                     verbose=False, request_logger: RequestLogger = None,
                     timeout_override=None, progress: bool = True,
                     control: ScanControl = None, worker_limit: int = None,
                     time_probe: bool = False):
    """Run a phase through a bounded producer-consumer job queue.

    The queue keeps large Cartesian batches from becoming one coroutine per
    request. ``progress=False`` is used by nested dynamic rounds so the phase
    progress bar remains pair-based instead of reaching 100% for an internal
    batch while recursion is still running.
    """
    if not jobs:
        return [], 0, {}

    anomalies = []
    done = 0
    suspects = 0
    errors = 0
    error_samples = {}
    timeout_failures = 0
    stop_producing = False

    async def _process_job(job: FuzzJob):
        nonlocal done, suspects, errors, timeout_failures, stop_producing
        try:
            result = await engine.send(job, timeout_override=timeout_override)
            if request_logger is not None:
                request_logger.log(job, result)
            if result.error:
                errors += 1
                error_samples[result.error] = error_samples.get(result.error, 0) + 1
                if time_probe and result.error == "timeout":
                    timeout_failures += 1
                    # Leave already active/queued workers to finish safely,
                    # but do not keep feeding a resource-starved target.
                    if timeout_failures >= MAX_TIMEOUT_CANDIDATES_PER_PAIR:
                        stop_producing = True
                # A delay-aware timeout from a recognized dynamic time-based
                # payload is not proof, but it is valuable suspect evidence
                # for low-resource targets whose worker/DB pool is exhausted.
                # Keep it in the anomaly stream so the controlled confirmer
                # can decide instead of silently classifying it as ordinary
                # transport noise.
                timeout_anomaly = analyze_time_based_timeout(
                    result, baseline, timeout_override
                )
                if timeout_anomaly is not None:
                    suspects += 1
                    anomalies.append(timeout_anomaly)
                    ui.log(f"{timeout_anomaly.module.upper()} ({timeout_anomaly.reason}) at "
                           f"{job.target.method.value} {job.target.url} "
                           f"param(s)={job.fuzzed_params}", level="VULN")
                if verbose:
                    ui.log(f"{job.module} -> {job.target.url} {job.fuzzed_params} ERROR: {result.error}",
                           level="WARN")
                return
            # v3.5: analyzer_fn is wrapped too - a bug/edge-case exception in
            # one job's analysis must never be allowed to take down every
            # OTHER job's already-gathered findings along with it.
            anomaly = analyzer_fn(result, baseline)
            if anomaly:
                suspects += 1
                anomalies.append(anomaly)
                ui.log(f"{anomaly.module.upper()} ({anomaly.reason}) at {job.target.method.value} "
                       f"{job.target.url} param(s)={job.fuzzed_params}", level="VULN")
            elif verbose:
                ui.log(f"{job.module} -> {job.target.url} {job.fuzzed_params} status={result.status}")
        except Exception as exc:
            errors += 1
            error_samples[f"internal error: {exc}"] = error_samples.get(f"internal error: {exc}", 0) + 1
            ui.log(f"INTERNAL ERROR analyzing {job.module} job at {job.target.url}: {exc}", level="WARN")
        finally:
            done += 1
            if done % 25 == 0 or done == len(jobs):
                if progress:
                    ui.update_task(task_name, completed=done, total=len(jobs),
                                   extra=f"({done}/{len(jobs)} jobs) | Suspects: {suspects} | Errors: {errors}")
                else:
                    # Nested dynamic rounds intentionally keep the Rich task's
                    # total at target+module pairs.  Expose their own job
                    # counter and percentage so a large broad round never
                    # appears frozen at 0%.
                    ui.update_task(task_name, extra=format_internal_progress(
                        done, len(jobs), suspects, errors))

    configured_workers = getattr(engine, "concurrency", 1)
    if worker_limit is not None:
        configured_workers = min(configured_workers, max(1, int(worker_limit)))
    worker_count = max(1, min(configured_workers, len(jobs)))
    queue = asyncio.Queue(maxsize=max(worker_count * 2, 1))

    async def _producer():
        for job in jobs:
            if ((control is not None and control.stop_requested)
                    or stop_producing):
                break
            await queue.put(job)
        for _ in range(worker_count):
            await queue.put(None)

    async def _consumer():
        while True:
            job = await queue.get()
            try:
                if job is None:
                    return
                await _process_job(job)
            finally:
                queue.task_done()

    await asyncio.gather(_producer(), *(_consumer() for _ in range(worker_count)))

    # On a cooperative interruption the producer may intentionally enqueue
    # fewer than ``len(jobs)`` items, so no worker reaches the normal
    # ``done == len(jobs)`` condition.  Publish the partial count explicitly
    # instead of leaving the progress task visually frozen.
    if done and done != len(jobs):
        if progress:
            ui.update_task(task_name, completed=done, total=len(jobs),
                           extra=f"({done}/{len(jobs)} jobs) | Suspects: {suspects} | Errors: {errors}")
        else:
            ui.update_task(task_name, extra=format_internal_progress(
                done, len(jobs), suspects, errors))

    if errors:
        error_rate = errors / len(jobs)
        level = "WARN" if error_rate < 0.5 else "VULN"
        ui.log(f"{errors}/{len(jobs)} {task_name} requests FAILED (transport/connection errors) - "
               f"results for this phase may be incomplete.", level=level)
        for msg, count in sorted(error_samples.items(), key=lambda kv: -kv[1])[:3]:
            ui.log(f"  example ({count}x): {msg}", level=level)
        if error_rate > 0.9:
            ui.log("Nearly all requests failed to connect. If the target host is "
                   "'localhost', try the literal IP (e.g. 127.0.0.1) instead - "
                   "DNS resolving 'localhost' to an IPv6 address ([::1]) that the "
                   "server isn't listening on is a common cause of 100% silent failures.",
                   level="WARN")

    return anomalies, errors, error_samples


def _mutate_for_module(module: str, seed_payload: str, seed_body: str) -> list:
    # Feedback can point at any of the four wire encodings.  Mutators operate
    # on the logical syntax; feeding an encoded seed back into them would
    # mutate percent escapes as text and then expand those variants again.
    logical_seed = decode_url_layers(seed_payload)
    if module == "sqli":
        return mutate_sqli(logical_seed)
    elif module == "xss":
        context_hint = infer_xss_context(seed_body or "", logical_seed)
        return mutate_xss(logical_seed, context_hint)
    else:  # lfi
        return mutate_lfi(logical_seed)


async def run_recursive_dynamic(engine, target, module: str, static_anomalies_for_pair,
                                  static_payload_list, generic_dynamic_payloads, ui: UI,
                                  baseline, verbose, request_logger, max_depth: int,
                                  static_raw_payload_list=None, control: ScanControl = None):
    """v3.4 (G12): full recursive dynamic testing for ONE (target, module)
    pair - this REPLACES the v3.3 gate of "only run ANY dynamic testing on
    targets that already have a static anomaly".

    Round 0 (static) is the caller's `static_anomalies_for_pair`. If that's
    empty, Round 1 (broad, no-seed) mutates EVERY static payload for this
    module PLUS the generic context-aware generator, and only gives up
    entirely if that ALSO finds nothing. Whenever a non-empty seed set
    exists (from Round 0 or Round 1), a recursive refinement loop mutates
    each still-"suspect" seed again, feeding any NEW suspect it finds into
    the next round, until a round finds nothing new, a seed reaches
    "confirmed", or `max_depth` is hit. Time-based delay candidates are
    excluded from this loop entirely - they're collected separately for the
    dedicated multi-point correlation confirmation in pipeline/time_based.py.

    Returns (anomalies, total_errors, time_based_candidates).
    """
    all_anomalies = []
    total_errors = 0
    time_based_candidates = []
    used_payloads = set()

    def _split_time_based(anomalies):
        real, candidates = [], []
        timeout_candidates = 0
        for a in anomalies:
            if a.reason == "time_based_timeout_candidate":
                if timeout_candidates >= MAX_TIMEOUT_CANDIDATES_PER_PAIR:
                    continue
                timeout_candidates += 1
                candidates.append(a)
            elif a.reason == "time_based_delay_candidate":
                candidates.append(a)
            else:
                real.append(a)
        return real, candidates

    # v3.5 fix (found via testing): time-based SQLi is a DISTINCT
    # confirmation technique that doesn't depend on static having found
    # something ELSE first (error/boolean-based) - a target can be blind
    # to those but still vulnerable to time-based injection. Before this
    # fix, the SLEEP()-style payloads only ever ran as part of the "no
    # static seed" broad round below, so ANY target with so much as one
    # unrelated static hit would never get time-based-tested at all. Run
    # it here, always, independent of the branching below.
    if module == "sqli":
        time_based_payloads = [p for p in generic_dynamic_payloads if is_time_based_payload(p)]
        if time_based_payloads:
            tb_jobs = build_jobs(target, time_based_payloads, module, phase="dynamic")
            if tb_jobs:
                tb_timeout = candidate_timeout_for_payloads(
                    time_based_payloads, getattr(engine, "timeout_seconds", 10)
                )
                tb_anomalies, tb_errors, _ = await _run_jobs(
                    engine, tb_jobs, ui, "dynamic", analyze_dynamic,
                    baseline=baseline, verbose=verbose, request_logger=request_logger,
                    timeout_override=tb_timeout, progress=False,
                    control=control, worker_limit=2, time_probe=True,
                )
                total_errors += tb_errors
                tb_real, tb_candidates = _split_time_based(tb_anomalies)
                all_anomalies.extend(tb_real)
                time_based_candidates.extend(tb_candidates)
                if control is not None and control.stop_requested:
                    return all_anomalies, total_errors, time_based_candidates
        # Don't test the time-based payloads AGAIN inside the broad round
        # below - already covered above regardless of which branch runs.
        generic_dynamic_payloads = [p for p in generic_dynamic_payloads
                                     if not is_time_based_payload(p)]

    if control is not None and control.stop_requested:
        return all_anomalies, total_errors, time_based_candidates

    if static_anomalies_for_pair:
        seeds = _select_dynamic_seeds(static_anomalies_for_pair)
        used_payloads.update(p for p, _ in seeds)
    else:
        # Round 1: broad, no-seed case.
        broad_payloads = []
        # Static payloads used by the normal phase already contain raw,
        # single-encoded and double-encoded variants.  Canonicalize back to
        # one logical seed before mutation; the mutator then expands its
        # output to the four encoding modes exactly once.  The raw list is
        # loaded directly when available, with the helper as a safe fallback
        # for callers that only provide an expanded list.
        broad_seed_payloads = canonicalize_payloads(
            static_raw_payload_list if static_raw_payload_list is not None
            else static_payload_list
        )
        for p in broad_seed_payloads:
            broad_payloads.extend(_mutate_for_module(module, p, ""))
        broad_payloads.extend(generic_dynamic_payloads)
        broad_payloads = list(dict.fromkeys(broad_payloads))
        used_payloads.update(broad_payloads)

        jobs = build_jobs(target, broad_payloads, module, phase="dynamic")
        if jobs:
            ui.update_task("dynamic", extra=f"(broad round: {module} @ {target.url[:40]})")
            anomalies, errors, _ = await _run_jobs(
                engine, jobs, ui, "dynamic", analyze_dynamic,
                baseline=baseline, verbose=verbose, request_logger=request_logger,
                progress=False, control=control,
            )
            total_errors += errors
            real, candidates = _split_time_based(anomalies)
            time_based_candidates.extend(candidates)
            all_anomalies.extend(real)
            seeds = _select_dynamic_seeds(real)
        else:
            seeds = []

        if control is not None and control.stop_requested:
            return all_anomalies, total_errors, time_based_candidates
        if not seeds:
            return all_anomalies, total_errors, time_based_candidates

    depth = 1
    while seeds and depth <= max_depth and not (control is not None and control.stop_requested):
        round_payloads = []
        for seed_payload, seed_body in seeds:
            mutated = _mutate_for_module(module, seed_payload, seed_body)
            mutated = [p for p in mutated if p not in used_payloads]
            round_payloads.extend(mutated)
        round_payloads = list(dict.fromkeys(round_payloads))
        if not round_payloads:
            break
        used_payloads.update(round_payloads)

        jobs = build_jobs(target, round_payloads, module, phase="dynamic")
        if not jobs:
            break
        ui.update_task("dynamic", extra=f"(recursion depth {depth}: {module} @ {target.url[:40]})")
        anomalies, errors, _ = await _run_jobs(
            engine, jobs, ui, "dynamic", analyze_dynamic,
            baseline=baseline, verbose=verbose, request_logger=request_logger,
            progress=False, control=control,
        )
        total_errors += errors
        real, candidates = _split_time_based(anomalies)
        time_based_candidates.extend(candidates)
        all_anomalies.extend(real)

        if control is not None and control.stop_requested:
            break

        new_seed_anomalies = [a for a in real if a.confidence != "confirmed"]
        seeds = _select_dynamic_seeds(new_seed_anomalies)
        depth += 1

    return all_anomalies, total_errors, time_based_candidates


async def check_popup_parent_effects(engine, suspect_targets, seeds_by_target_module,
                                      baseline, ui: UI, request_logger=None):
    """v3.2: for a TargetNode discovered via a JS popup handler
    (onclick="popUp('x.php')"), check whether fuzzing it had any observable
    side effect on the PARENT page that opened it."""
    anomalies = []
    checked_parents = set()

    for target in suspect_targets:
        if target.origin != ParamOrigin.POPUP_FORM or not target.parent_url:
            continue
        parent_url = target.parent_url
        if parent_url in checked_parents:
            continue
        checked_parents.add(parent_url)

        base_len = baseline.parent_page_lengths.get(parent_url)
        if not base_len:
            continue

        result = await engine.raw_get(parent_url)
        if result.error:
            continue

        body_len = len(result.body)
        ratio = body_len / base_len
        delta = abs(body_len - base_len)

        modules_involved = sorted({m for (tk, m) in seeds_by_target_module if tk == target.key()})
        module_tag = modules_involved[0] if modules_involved else "sqli"
        fake_job = FuzzJob(target=target, param_values={}, fuzzed_params=[],
                            payload=f"(parent-page side-effect check: {parent_url})",
                            module=module_tag, phase="dynamic")
        fr = FuzzResult(job=fake_job, status=result.status, elapsed=result.elapsed, body=result.body)
        if request_logger is not None:
            request_logger.log(fake_job, fr)

        if not (ratio >= 1.3 or ratio <= 0.7 or delta > 200):
            continue

        anomalies.append(Anomaly(
            result=fr, module=module_tag, reason="popup_affects_parent_page", confidence="suspect",
            evidence=f"parent page {parent_url} length changed: {body_len} vs clean baseline "
                     f"{base_len} (~{ratio:.2f}x) after fuzzing popup target {target.url} "
                     f"(modules involved: {','.join(modules_involved) or 'unknown'})",
        ))
        ui.log(f"POPUP side-effect: fuzzing {target.url} appears to have changed parent page "
               f"{parent_url}", level="VULN")

    return anomalies


async def check_stored_xss(engine, xss_anomalies, ui: UI, request_logger=None,
                           control: ScanControl = None):
    """v3.4 (D6): for a target where an XSS payload reflected, issue ONE
    separate follow-up GET to the same URL (not the original POST's own
    response) and check whether the payload is STILL present there -
    distinguishing persisted/stored XSS from reflected-only. Reuses the
    same re-fetch-and-compare pattern as check_popup_parent_effects."""
    results = []
    checked_keys = set()

    for anomaly in xss_anomalies:
        if control is not None and control.stop_requested:
            break
        if anomaly.reason != "unencoded_reflection":
            continue
        job = anomaly.result.job
        payload_value = None
        for p in job.fuzzed_params:
            val = job.param_values.get(p)
            if val and val in (anomaly.result.body or ""):
                payload_value = val
                break
        if not payload_value:
            continue
        key = (job.target.url, payload_value)
        if key in checked_keys:
            continue
        checked_keys.add(key)

        fetch_result = await engine.raw_get(job.target.url)
        probe_job = FuzzJob(target=job.target, param_values={}, fuzzed_params=[],
                             payload=f"(stored-xss revisit check: {job.target.url})",
                             module="xss", phase="dynamic")
        if request_logger is not None:
            request_logger.log(probe_job, fetch_result)
        if fetch_result.error:
            continue

        if payload_value in (fetch_result.body or ""):
            fr = FuzzResult(job=probe_job, status=fetch_result.status,
                             elapsed=fetch_result.elapsed, body=fetch_result.body)
            results.append(Anomaly(
                result=fr, module="xss", reason="stored_xss_confirmed", confidence="confirmed",
                evidence=f"payload still present on a SEPARATE follow-up GET to {job.target.url} "
                         f"- persisted, not just reflected in the original response",
            ))
            ui.log(f"XSS (stored_xss_confirmed) at {job.target.url} - payload persists on revisit",
                   level="VULN")

    return results


async def main_async(args):
    modules = parse_modules(args.modules)
    excluded_ext = set(DEFAULT_EXCLUDED_EXT)
    if args.exclude:
        for e in args.exclude.split(","):
            e = e.strip().lower()
            if not e:
                continue
            excluded_ext.add(e if e.startswith(".") else f".{e}")

    headers = build_headers(args.cookie, args.header)
    ui = UI(target=args.url, threads=args.threads, modules=modules)
    control = ScanControl()

    # Keep SIGINT inside the event loop so the first Ctrl+C can finish the
    # bounded queue and reach the normal reporting path.  A second press
    # restores the default action and exits with the conventional 130 status.
    loop = asyncio.get_running_loop()

    def _on_sigint():
        if control.request_interrupt():
            ui.log("Ctrl+C received: stopping new jobs; draining active work and saving findings.",
                   level="WARN")
        else:
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGINT)

    signal_handler_installed = False
    try:
        loop.add_signal_handler(signal.SIGINT, _on_sigint)
        signal_handler_installed = True
    except (NotImplementedError, RuntimeError):
        # The normal KeyboardInterrupt fallback in main() remains available
        # on event loops/platforms that cannot register signal callbacks.
        pass

    log_file_path = args.log_file
    if not log_file_path:
        _fmt, out_path = resolve_output_path(args.output)
        stem = out_path[:-5] if out_path.endswith(".json") else (
            out_path[:-4] if out_path.endswith(".txt") else out_path)
        log_file_path = f"{stem}_requests.log"
    try:
        request_logger = RequestLogger(log_file_path)
    except OSError as exc:
        print(f"WARNING: could not open log file '{log_file_path}' ({exc}) - "
              f"continuing without a persistent request log.")
        request_logger = None

    stats = {}
    all_anomalies = []
    server_info = {}

    crash_warning = None
    try:
        with ui:
            async with AsyncEngine(concurrency=args.threads, timeout=args.timeout, proxy=args.proxy,
                                     headers=headers, verify_ssl=not args.insecure,
                                     force_ipv4=args.force_ipv4) as engine:

                # ---- Phase 1 (partial) + Phase 2: user target first, then spider ----
                ui.update_task("crawl", completed=0, total=1, extra="(resolving user target...)")
                user_targets, seen_keys, server_info = await build_user_targets(engine, args.url, ui.log)

                crawled_targets = await crawl(engine, args.url, args.depth, excluded_ext, log=ui.log)
                crawled_targets = [t for t in crawled_targets if t.key() not in seen_keys]

                all_targets = user_targets + crawled_targets
                ui.update_task(
                    "crawl", completed=1, total=1,
                    extra=f"(Found {len(all_targets)} targets: {len(user_targets)} priority + "
                          f"{len(crawled_targets)} crawled)")
                stats["targets_found"] = len(all_targets)
                stats["priority_targets"] = len(user_targets)
                stats["crawled_targets"] = len(crawled_targets)

                if not all_targets:
                    ui.log("No fuzzable parameters found on the target or its crawled surface.", level="WARN")

                # ---- Phase 3: Baseline profiling (timing + per-target length/status) ----
                ui.update_task("baseline", completed=0, total=1, extra="(measuring latency...)")
                probe_targets = all_targets or [TargetNode(url=args.url, method=HttpMethod.GET)]
                baseline = await profile_baseline(engine, probe_targets)
                ui.update_task("baseline", completed=1, total=1,
                                extra=f"(Avg: {baseline.avg:.2f}s, stdev: {baseline.stdev:.2f}s)")

                # ---- Phase 4: Static fuzzing ----
                static_payloads = load_static_payloads(modules, encode=True)
                # Keep the raw logical corpus alongside the expanded static
                # corpus.  Broad mutation must operate on this raw set so an
                # already URL-encoded variant is never mutated again.
                static_raw_payloads = load_static_payloads(modules, encode=False)
                static_jobs = []
                for target in all_targets:
                    for module in modules:
                        static_jobs.extend(build_jobs(target, static_payloads.get(module, []),
                                                        module, phase="static"))
                if static_jobs:
                    ui.update_task("static", completed=0, total=len(static_jobs),
                                    extra=f"(0/{len(static_jobs)} jobs)")
                else:
                    ui.update_task("static", completed=1, total=1, extra="(no jobs)")
                static_anomalies, static_errors, _ = await _run_jobs(
                    engine, static_jobs, ui, "static", analyze_static,
                    baseline=baseline, verbose=args.verbose, request_logger=request_logger,
                    control=control,
                )
                all_anomalies.extend(static_anomalies)

                # ---- Phase 5: RECURSIVE dynamic generation (v3.4, G12) ----
                # Every (target, module) pair gets at least a broad dynamic
                # pass, even with zero static anomalies - see
                # run_recursive_dynamic()'s docstring for the full algorithm.
                static_by_pair = {}
                for a in static_anomalies:
                    k = (a.result.job.target.key(), a.module)
                    static_by_pair.setdefault(k, []).append(a)

                generic_dynamic = {}
                if "sqli" in modules:
                    generic_dynamic["sqli"] = generate_dynamic_sqli(baseline.avg)
                if "xss" in modules:
                    generic_dynamic["xss"] = generate_dynamic_xss()
                if "lfi" in modules:
                    generic_dynamic["lfi"] = generate_dynamic_lfi()

                recursive_tasks = []
                task_keys = []
                if not control.stop_requested:
                    for target in all_targets:
                        for module in modules:
                            pair_key = (target.key(), module)
                            recursive_tasks.append(run_recursive_dynamic(
                                engine, target, module, static_by_pair.get(pair_key, []),
                                static_payloads.get(module, []), generic_dynamic.get(module, []),
                                ui, baseline, args.verbose, request_logger, args.max_depth,
                                static_raw_payload_list=static_raw_payloads.get(module, []),
                                control=control,
                            ))
                            task_keys.append(pair_key)

                dynamic_errors = 0
                dynamic_anomalies = []
                all_time_based_candidates = []
                if recursive_tasks:
                    ui.update_task("dynamic", completed=0, total=len(recursive_tasks),
                                    extra=f"(0/{len(recursive_tasks)} target+module pairs)")
                    # v3.5: return_exceptions=True - a bug in ANY ONE
                    # (target, module) pair's recursive task must never be
                    # allowed to crash the whole gather() and discard every
                    # OTHER pair's already-found findings (the exact failure
                    # class behind "a vuln was detected but vanished from
                    # the final report").
                    pair_results = await asyncio.gather(*recursive_tasks, return_exceptions=True)
                    for i, pair_result in enumerate(pair_results):
                        if isinstance(pair_result, Exception):
                            ui.log(f"INTERNAL ERROR in dynamic testing for {task_keys[i]}: "
                                   f"{pair_result} - that pair's results may be incomplete, "
                                   f"but the rest of the scan continues normally.", level="WARN")
                            continue
                        anomalies, errors, candidates = pair_result
                        dynamic_anomalies.extend(anomalies)
                        dynamic_errors += errors
                        all_time_based_candidates.extend(candidates)
                        if (i + 1) % 5 == 0 or (i + 1) == len(pair_results):
                            ui.update_task("dynamic", completed=i + 1, total=len(pair_results),
                                            extra=f"({i + 1}/{len(pair_results)} pairs done) | "
                                                  f"Suspects: {len(dynamic_anomalies)}")
                else:
                    ui.update_task("dynamic", completed=1, total=1, extra="(no targets/modules to test)")
                all_anomalies.extend(dynamic_anomalies)

                # ---- Phase 5-TB: time-based correlation confirmation (v3.4/v3.5, C5) ----
                dedup_candidates = {}
                for c in all_time_based_candidates:
                    key = (c.result.job.target.key(),
                           tuple(sorted(c.result.job.fuzzed_params)),
                           c.result.job.payload)
                    dedup_candidates.setdefault(key, c)
                time_based_results = []
                if dedup_candidates and not control.stop_requested:
                    ui.update_task("dynamic", extra=f"(confirming {len(dedup_candidates)} time-based candidate(s))")
                    ui.log(f"Confirming {len(dedup_candidates)} time-based SQLi candidate(s) via "
                           f"multi-point delay correlation...")
                    try:
                        time_based_results = await confirm_time_based_candidates(
                            engine, list(dedup_candidates.values()), baseline, ui,
                            verbose=args.verbose, request_logger=request_logger,
                            control=control,
                        )
                    except Exception as exc:
                        ui.log(f"INTERNAL ERROR during time-based confirmation: {exc} - "
                               f"continuing without it.", level="WARN")
                    ui.update_task("dynamic", extra="(time-based confirmation complete)")
                all_anomalies.extend(time_based_results)
                # v3.5: the returned list is now a MIX of "confirmed" (passed
                # correlation) and "suspect" (inconclusive fallback, kept
                # instead of silently dropped) - split for accurate stats.
                time_based_confirmed = [a for a in time_based_results if a.confidence == "confirmed"]
                time_based_inconclusive = [a for a in time_based_results if a.confidence == "suspect"]

                # ---- Phase 5-popup: popup-parent-page side effects (v3.2) ----
                seeds_by_target_module = {}
                for a in all_anomalies:
                    k = (a.result.job.target.key(), a.module)
                    seeds_by_target_module.setdefault(k, []).append((a.result.job.payload, a.result.body))
                suspect_target_keys = {tk for (tk, _m) in seeds_by_target_module}
                suspect_targets = [t for t in all_targets if t.key() in suspect_target_keys]

                popup_anomalies = []
                if suspect_targets and not control.stop_requested:
                    try:
                        popup_anomalies = await check_popup_parent_effects(
                            engine, suspect_targets, seeds_by_target_module, baseline, ui,
                            request_logger=request_logger, control=control,
                        )
                    except Exception as exc:
                        # v3.5: this runs AFTER all of Phase 5's recursive
                        # findings have already been gathered - a crash here
                        # must not be allowed to discard everything found so
                        # far, this late in the run.
                        ui.log(f"INTERNAL ERROR during popup-parent check: {exc} - "
                               f"continuing without it.", level="WARN")
                all_anomalies.extend(popup_anomalies)

                # ---- Phase 5-stored: Stored XSS via page revisit (v3.4, D6) ----
                stored_xss_anomalies = []
                if "xss" in modules:
                    xss_reflections = [a for a in all_anomalies if a.module == "xss"
                                        and a.reason == "unencoded_reflection"]
                    if xss_reflections and not control.stop_requested:
                        try:
                            stored_xss_anomalies = await check_stored_xss(
                                engine, xss_reflections, ui, request_logger=request_logger,
                                control=control,
                            )
                        except Exception as exc:
                            ui.log(f"INTERNAL ERROR during stored-XSS check: {exc} - "
                                   f"continuing without it.", level="WARN")
                all_anomalies.extend(stored_xss_anomalies)

                stats["static_findings"] = len(static_anomalies)
                stats["dynamic_findings"] = len(dynamic_anomalies)
                stats["time_based_confirmed"] = len(time_based_confirmed)
                stats["time_based_inconclusive"] = len(time_based_inconclusive)
                stats["popup_findings"] = len(popup_anomalies)
                stats["stored_xss_findings"] = len(stored_xss_anomalies)
                stats["total_findings"] = len(all_anomalies)
                stats["static_errors"] = static_errors
                stats["dynamic_errors"] = dynamic_errors
    except asyncio.CancelledError:
        # Some event-loop/platform combinations translate the first SIGINT
        # into task cancellation before the signal callback can run.  Treat
        # that path as the same cooperative interruption so findings already
        # collected still reach the reporting block.
        if not control.stop_requested:
            control.request_interrupt()
        crash_warning = "task cancelled"
    except Exception as exc:
        # v3.5: the last line of defense. Every individually risky step
        # above already has its own try/except, but this catches anything
        # truly unanticipated (e.g. in crawling or baseline profiling,
        # which run before any of those per-step guards). Whatever is
        # already in all_anomalies/stats at the point of failure is STILL
        # reported below - a crash here used to mean NO summary, NO report
        # file, and every already-confirmed finding silently lost.
        crash_warning = str(exc)
    finally:
        if signal_handler_installed:
            try:
                loop.remove_signal_handler(signal.SIGINT)
            except Exception:
                pass
        if request_logger is not None:
            request_logger.close()

    if crash_warning:
        print(f"\nWARNING: the run was interrupted by an unexpected internal error: "
              f"{crash_warning}\nReporting whatever was found before the interruption below.")
    if control.interrupted:
        print("WARNING: scan interrupted by user; report is marked incomplete and "
              "contains findings collected before Ctrl+C.")

    # ---- Phase 6: Reporting (after Live UI closes, so it stays in scrollback) ----
    print("\n=== AWF Summary ===")
    print(f"Target: {args.url}")
    if control.interrupted:
        print("Status: INTERRUPTED (incomplete, reason: user_interrupt)")
    print(f"Targets discovered: {stats.get('targets_found', 0)} "
          f"(priority: {stats.get('priority_targets', 0)}, crawled: {stats.get('crawled_targets', 0)})")
    print(f"Total findings: {len(all_anomalies)} "
          f"(static: {stats.get('static_findings', 0)}, "
          f"dynamic/recursive: {stats.get('dynamic_findings', 0)}, "
          f"time-based confirmed: {stats.get('time_based_confirmed', 0)} "
          f"(+{stats.get('time_based_inconclusive', 0)} inconclusive, kept as suspect), "
          f"popup-parent-effect: {stats.get('popup_findings', 0)}, "
          f"stored-xss: {stats.get('stored_xss_findings', 0)})")
    total_errors = stats.get("static_errors", 0) + stats.get("dynamic_errors", 0)
    if total_errors:
        print(f"WARNING: {total_errors} request(s) failed with a transport/connection "
              f"error during this run - findings may be INCOMPLETE. Re-run with -v to "
              f"see the exact error, or check connectivity/proxy/cookie settings.")
    if request_logger is not None:
        print(f"Full request log: {log_file_path}")
    else:
        print("Full request log: NOT written (see warning above).")

    report = build_report(all_anomalies, {"target": args.url, "modules": modules,
                                            "stats": stats, "server_info": server_info,
                                            "interrupted": control.interrupted,
                                            "incomplete": control.interrupted or bool(crash_warning),
                                            "cancel_reason": control.cancel_reason})

    if report["findings"]:
        from rich.console import Console
        from rich.table import Table
        console = Console()
        table = Table(title=f"Findings ({len(report['findings'])} raw hits)")
        for col in ("Module", "Confidence", "Method", "URL", "Param(s)", "Reason", "Count"):
            table.add_column(col)
        for g in group_by_signature(report["findings"]):
            table.add_row(g["module"], g["confidence"], g["method"], g["url"],
                          ",".join(g["params"]), g["reason"], str(len(g["items"])))
        console.print(table)

    fmt, out_path = resolve_output_path(args.output)
    try:
        if fmt == "json":
            write_json(report, out_path)
        else:
            write_txt(report, out_path)
        print(f"\nReport written to: {out_path}")
    except OSError as exc:
        # v3.5: everything found was ALREADY shown in the terminal table
        # above - a failed file write (permissions, disk full, bad path)
        # should report itself clearly, not look like the whole run crashed.
        print(f"\nWARNING: could not write report to '{out_path}' ({exc}). "
              f"The findings above are still accurate - only saving to a "
              f"file failed.")


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    parsed = urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        parser.error("URL must be a full http(s) URL, e.g. http://target.com/")

    try:
        parse_modules(args.modules)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        validate_args(args)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)


if __name__ == "__main__":
    main()
