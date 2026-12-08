# AWF - Async Web Fuzzer (v3.6 - final)

A spider-first, feedback-driven, fully asynchronous black-box fuzzer for
SQL Injection, XSS and File Inclusion, built end-to-end on `aiohttp`.

## What's new in v3.6 (final correctness pass)

- Bounds the initial feedback seed set as well as later recursive rounds,
  preventing a broad static signal from multiplying into thousands of jobs.
- Uses the target's real HTTP method and clean parameters for timing baselines.
- Scopes boolean TRUE/FALSE correlation to the exact fuzzed parameter set and
  reports the TRUE leg that produced the growth.
- Preserves form-action query strings and fixed parameter identity during
  discovery and deduplication, and fuzzes each action-query parameter as its
  own input point while keeping POST form fields in the request body.
- Applies all four URL-encoding modes (single/double, special-only/all
  characters) to every generic dynamic and feedback-mutation payload.
- SQLi time-based and feedback mutations include numeric-string context
  breakouts (`1'`, `1"`, `1')`, `1")`) in addition to quote-only forms. This
  avoids the empty-string short-circuit common in DVWA-style `id='$id'`
  queries while preserving the original context families.
- Keeps intentional `%XX` payload encoding intact on the wire for GET and
  form POST requests.
- Gives initial time-based probes a delay-aware timeout, validates worker and
  timeout arguments, and deduplicates confirmations per parameter set.
- A delay-aware timeout from a recognized time-based payload is retained as a
  `suspect` candidate instead of being discarded as a generic transport
  error. Time probes use a small worker budget and stop feeding a saturated
  target after a bounded timeout budget; successful candidates still use the
  full multi-point confirmation, while timeout candidates remain suspect.
- Runs phase jobs through a bounded queue and keeps the dynamic progress bar
  pair-based until all recursive work is complete; nested rounds now expose
  their own `internal jobs done/total (%)` counter instead of appearing stuck
  at 0%.
- Broad mutation canonicalizes raw/single-encoded/double-encoded spellings
  before mutating, then expands each logical mutation to the four wire modes
  exactly once. Feedback seeds are canonicalized before recursive mutation as
  well.
- The first Ctrl+C is graceful: producers stop queueing new jobs, active and
  already queued jobs finish safely, findings are preserved, the request log
  is closed, and the normal Summary/report path runs. JSON reports include
  `interrupted`, `incomplete`, and `cancel_reason: "user_interrupt"`; a
  second Ctrl+C exits forcefully with status 130.
- Request logs distinguish `GET ... QUERY`, `POST ... QUERY`, and
  `POST ... BODY`, including forms whose action contains query parameters.

## What's new in v3.5 (final patch)
This pass focused on reliability/correctness rather than new detection
capabilities - a thorough review turned up several real bugs beyond the
5 the user reported, two of them serious enough to silently erase correct
findings from the report in realistic scans.

- **Request log now truncates per run** (`"w"` instead of `"a"`) - each
  scan's log contains only that scan's requests.
- **LFI base64 /etc/passwd is now reliably "confirmed", not "suspect"**:
  instead of requiring the whole response to decode cleanly as base64
  (fragile against HTML wrapping or line-wrapped output), the analyzer now
  searches directly for a precomputed, byte-aligned base64 signature of
  `root:x:0:0:root:/root:` anywhere in the response - works regardless of
  surrounding HTML, line-wrapping, or /bin/bash vs. /bin/sh.
- **LFI wrapper and obfuscation "shells" are now preserved during
  mutation**: varying traversal depth used to always revert to plain
  `../`, discarding a working `php://filter/...resource=` prefix or a
  `....//` obfuscation style entirely. The wrapper's `/etc/passwd` target
  now also sweeps depths 1-10 (was a single fixed depth).
- **Time-based SQLi confirmation now uses its own per-request timeout**
  (sized for the largest delay tested, independent of `--timeout`) and no
  longer silently drops a candidate when confirmation can't fully complete
  - it falls back to a "suspect" finding instead of vanishing.
- **Time-based SQLi is now always tested**, independent of whether static
  already found something else (error/boolean-based) on the same target -
  a real regression from v3.4's recursive architecture, found during this
  review: time-based payloads had become unreachable for any target with
  even one unrelated static hit.
- **Defense in depth against losing findings to an internal error**:
  every worker, every per-target-module recursive task, the time-based
  confirmation step, the popup-parent check, and the stored-XSS check are
  now individually guarded, and the whole pipeline has an outer safety net
  - an unexpected exception anywhere now degrades to "report whatever was
  found" instead of silently discarding an entire run's results (including
  already-confirmed findings) with nothing but a bare crash.
- Fixed a Rich markup-injection risk: log messages embedding raw payloads/
  URLs/param lists (which routinely contain literal `[`/`]`) are now
  escaped before rendering.
- Baseline profiling now probes targets concurrently instead of one at a
  time (pure performance fix, same correctness).

## What's new in v3.4
- **Recursive dynamic generation (architecture change).** Every target now
  gets at least one broad dynamic pass even with a completely clean static
  phase (mutating every static payload for that module + the generic
  context-aware generators); if that also finds nothing, the tool gives up
  on that target+module. Whenever ANY payload - static or dynamic - shows a
  new suspect+ signal, it becomes a seed for another mutation round, up to
  `--max-depth` rounds (default 3) or until a round finds nothing new /
  reaches "confirmed". A per-round cap (`MAX_SEEDS_PER_ROUND=5`) prevents
  combinatorial blow-up if many mutation variants all turn out effective.
  This meaningfully increases total request volume on scans with many
  clean targets - by design.
- **Rigorous time-based SQLi confirmation.** A single slow SLEEP() response
  is now only a *candidate* - the tool resends the same working syntax at
  >=5 distinct delay values and only confirms once the relationship between
  the requested delay and the observed response time is actually
  demonstrated (Pearson correlation + a minimum observed spread), instead
  of trusting one lucky/unlucky reading.
- **Boolean-based SQLi now cross-validates TRUE and FALSE legs** (`' OR
  '1'='1'` growing the response AND `' AND '1'='2'` staying near baseline)
  before marking it "confirmed" - a TRUE hit alone is only "suspect" until
  the FALSE leg is also observed staying normal.
- **Stored XSS detection**: after a reflected XSS hit, one separate
  follow-up GET to the same URL checks whether the payload persists there,
  distinguishing stored/persisted XSS from reflected-only.
- **LFI**: a new `rce_confirmed` detector recognizes phpinfo() output
  markers for `data://`/`php://input` payloads (actual code execution, the
  most severe LFI outcome); the base64 wrapper check now also recognizes
  /etc/passwd-style content (`base64_wrapper_content_disclose`), not just
  PHP source; static traversal depths extended to 7-10, plus a
  percent-encoded absolute-path example and a "non-existent directory"
  long-chain sanitization-bypass payload.
- **Universal URL-encoding transform layer** (`payloads/encoder.py`):
  single- and double-encoded variants (special-chars-only and all-chars
  modes) are added to every module's static set and to every payload produced
  by the dynamic and feedback-mutation generators. Encoded time-based SQLi
  vectors are decoded for classification and re-encoded with their original
  profile during multi-point confirmation.
- Removed the noisy `unexpected_delay_static` check entirely (static-phase
  payloads were never time-based by design; the new rigorous mechanism
  above replaces it).
- `.txt` report: Cartesian/multi-param findings are now condensed instead
  of enumerating hundreds of near-unique composite payload strings;
  per-vector payload lists are capped; composite payloads are excluded
  from `[PAYLOAD EFFECTIVENESS RANKING]`.
- Two 1-2 polyglot XSS payloads added to the static set.

## What's new in v3.3
- **Removed `--oob` entirely.** It never actually worked: the embedded
  domain was a hardcoded, non-unique string nobody owned, and
  `poll_interactions()` was never called anywhere - it could only mislead
  someone into thinking blind XSS/LFI via OOB had been verified when
  nothing was. No replacement added in this version.
- **Terminal findings table is now deduplicated**: grouped by (module,
  confidence, url, param(s), reason) with a Count column, instead of
  printing one visually-identical row per raw hit.
- **`.txt` report fully restructured** (`.json` is unchanged - still the
  flat, complete, one-entry-per-raw-hit format for scripting): a `[SUMMARY]`
  with dedup counts, a `[PAYLOAD EFFECTIVENESS RANKING]` table (ranked by
  confirmed/suspect hits per unique payload string, across the whole scan),
  and `SECTION 1: CONFIRMED` / `SECTION 2: SUSPECT`, each organized
  Target -> Parameter -> payload, with a response context snippet for
  confirmed hits.
- New payload "Primary Vector" classifier (`payloads/classifier.py`) per
  module - e.g. XSS: Tag + Event / Attr Breakout / HTML5 Auto-Event / URI
  Scheme; SQLi: Error-based / Boolean-based / Time-based / UNION-based; LFI:
  Path Traversal / Wrapper-based / Null-byte.
- Passive server fingerprinting (`Server`, `X-Powered-By`, ... response
  headers) shown in the report header - zero extra requests, pulled from a
  request already being made.
- Hardening: request-log lines are now sanitized against embedded
  newlines/CRs that could otherwise corrupt the one-line-per-request format.

## What's new in v3.2
- SQLi: a bare 5xx on an injected request is now flagged `suspect` even with
  an empty/no "sql"+"error" body - compared against each target's own clean
  baseline STATUS so an endpoint that always 5xxs doesn't false-positive.
- SQLi: the time-based delay check now also runs during the STATIC phase
  (previously dynamic-only), so an incidentally slow static payload (not
  just a deliberate `SLEEP()`) gets caught too.
- SQLi: generic vague app-level error phrases ("something went wrong", "an
  unexpected error occurred", ...) and an abnormal response-size DROP despite
  still returning HTTP 200 are now both flagged `suspect` (and, like any
  other static anomaly, their payload automatically feeds the Phase 5
  mutation engine for confirmation).
- XSS/LFI: a new module-agnostic "anomalous response size" `suspect` signal,
  normalized against the payload's own length so a page that simply echoes
  a long payload back doesn't false-positive.
- LFI: fixed a real gap where a `php://filter` payload that succeeded during
  the STATIC phase was never actually checked for base64 source disclosure
  (that logic only ran in the dynamic analyzer before).
- Crawler: pages only reachable via a JS popup handler
  (`onclick="popUp('x.php')"`, `window.open(...)`) are now discovered,
  fetched, and fuzzed like any other page - and if fuzzing the popup
  appears to change the PARENT page that opened it, that's flagged too
  (`popup_affects_parent_page`).
- `--depth` is now validated (must be >= 0) with a clear error instead of
  silently misbehaving.
- `-o`/`--output`: now single-format, chosen by the extension you give
  (`.json` XOR `.txt`, never both); defaults to `output.txt` if `-o` is
  omitted entirely.
- Hardening: a bad `--log-file` path now prints a warning and continues
  without a persistent log, instead of crashing the whole run.

## What's new in v3.1
- `--force-ipv4` + visible transport-error counts (fixes the classic
  "localhost resolves to IPv6, every request silently fails" trap).
- Boolean-based SQLi detection (content-length differential vs. a per-target
  baseline) - catches payloads like `' OR '1'='1'` that return extra rows
  with no database error text at all.
- SQL error matching is vendor-agnostic (MySQL/MariaDB/PostgreSQL/SQLite/
  Oracle/MSSQL/...) plus a generic 5xx+"sql"+"error" fallback signal.
- `php://filter` LFI findings now only fire on a full, clean base64 body
  with a real decoded source-code marker (no more garbage false positives
  from error pages) - and findings report BOTH the raw base64 and the
  decoded text.
- URL fragments (`#...`) are stripped from form/query-derived target URLs.
- Phase 5 now mutates the EXACT static payload that already worked for a
  target (prefix/suffix variants for SQLi, context-aware breakout for XSS,
  depth/encoding variants for LFI) before falling back to the older
  generic context-aware generators.
- Every request (not just anomalies) is logged ffuf-style to a persistent
  `*_requests.log` file.
- Reports are now written as BOTH `<name>.json` and a human-readable,
  indented `<name>.txt`.

> For use only against systems you own or are explicitly authorized to test
> (lab environments, CTFs, authorized pentest engagements).

## Install

```bash
cd awf_fuzzer
pip install -r requirements.txt
```

Regression tests for the final patch use only Python's standard library:

```bash
PYTHONPATH=. python3 -m unittest discover -s ../tests -v
```

## Quick start

```bash
python awf.py -u http://target.com/ -m sqli,xss -t 50 --depth 2 -o report.json
```

Full CLI reference:

```bash
python awf.py --help
```

## Pipeline

1. **Initialization** - parse CLI flags, load static payloads.
2. **User target intake + Spidering** - the URL you pass with `-u` (its own
   query params, and any form on that exact page) is always built into
   priority-0 targets and fuzzed **first**. The crawler then spiders outward
   (BFS, same-origin, configurable `--depth`) to discover more forms and
   query-string injection points (e.g. `?language=en.php` links), which
   become priority-1 targets.
3. **Baseline Profiling** - 10 clean requests establish average latency /
   stdev, used later for time-based SQLi detection thresholds.
4. **Static Fuzzing** - every target x every fuzzable parameter combination
   (single-param, then full Cartesian product across params) x the static
   payload set for each enabled module.
5. **Dynamic Fuzzing** - every target/module pair receives a bounded broad
   dynamic pass. Targets with static or dynamic signals then receive feedback-
   driven mutation rounds tailored to the anomaly type (time-based SQLi
   `SLEEP()`/`WAITFOR`, `php://filter` base64 LFI wrappers, etc.), subject to
   `--max-depth` and the per-round seed cap.
6. **Reporting** - writes `report.json` (if `-o` given) with the anomalies
   found: module, confidence, URL, method, fuzzed parameter(s), payload,
   evidence. No remediation guidance is generated - only findings/evidence.

## Parameter combination logic

For every target (URL query string, or a form):

- Fixed parameters (submit buttons, hidden fields, CSRF tokens) are always
  sent with their required/default value and are **never** themselves fuzzed.
- Each fuzzable parameter is fuzzed **individually** while every other
  fuzzable parameter keeps its observed default value (or a benign filler).
- If a target has more than one fuzzable parameter, the tool **also** runs
  the full Cartesian product of payloads across all of them simultaneously
  (capped to avoid combinatorial blow-up on very wide forms).

Example - a form with `<input name=id>` and
`<input type=submit name=Submit value=Submit>` produces requests like
`id=<payload>&Submit=Submit`, exactly matching the "fixed value + fuzzed
value" case described in the design spec.
