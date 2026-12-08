# AWF Fuzzer v3.6

AWF (Async Web Fuzzer) is a Python research tool for studying black-box web vulnerability detection. It supports SQL injection (SQLi), cross-site scripting (XSS), and local file inclusion (LFI). Version 3.6 combines asynchronous HTTP requests, baseline measurements, feedback-driven testing, and structured evidence for review.

AWF was developed and evaluated in a controlled lab. Use it only on systems you own or have explicit permission to test.

## How it works

1. **Initialize** the selected modules and load their test inputs.
2. **Discover** input points in HTML forms and URL query parameters.
3. **Profile** baseline responses for comparison with later observations.
4. **Run static tests** using a predefined set of inputs.
5. **Run dynamic tests** using response feedback and bounded mutation rounds.
6. **Report** findings, confidence levels, and supporting evidence.

The HTTP engine uses `asyncio` and `aiohttp`. Beautiful Soup parses HTML, and Rich provides terminal progress and summaries.

## Detection scope

| Module | Evidence considered | Interpretation |
| --- | --- | --- |
| SQL injection | Database error signatures, differences between responses, and timing observations | Server errors and timeouts can have unrelated causes. Timing confirmation requires multiple observations. |
| Cross-site scripting | Input reflected in a response or still present on a follow-up visit | Reflection or persistence alone does not establish JavaScript execution in a browser. |
| Local file inclusion | Recognizable file contents or response signatures | Detection depends on the evidence visible in the HTTP response. |

## Local setup

From the repository root, create a Python 3 virtual environment and install the dependencies. The final command displays the local CLI reference.

```bash
cd awf_fuzzer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python awf.py --help
```

## Reports

- **TXT** presents grouped findings for manual review.
- **JSON** preserves individual findings for analysis, including confidence, request context, and response evidence. AWF selects one report format per run based on the output file extension.
- **Request log** records test-job outcomes, including HTTP status or transport error and elapsed time. Its totals exclude ordinary discovery and baseline traffic.

Treat `suspect` findings as leads for additional review. The meaning of `confirmed` depends on the evidence checked by each module.

## Limitations

AWF collects input points from HTTP responses without running a browser. It can miss behavior that depends on client-side JavaScript, complex session state, or multi-step workflows. Network variation and server load can affect timing-based observations. A run with no findings does not establish that an application is secure.

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`awf_fuzzer/awf.py`](awf_fuzzer/awf.py) | CLI and workflow orchestration |
| [`awf_fuzzer/core/`](awf_fuzzer/core/) | HTTP engine, data models, and progress reporting |
| [`awf_fuzzer/pipeline/`](awf_fuzzer/pipeline/) | Discovery, baseline profiling, and response analysis |
| [`awf_fuzzer/payloads/`](awf_fuzzer/payloads/) | Test inputs and transformations |
| [`awf_fuzzer/utils/`](awf_fuzzer/utils/) | Report writing, grouping, and request logging |

## Reporting issues

Include the AWF version, Python version, operating system, and a minimal description of the behavior. Remove session cookies, credentials, and sensitive response content before sharing reports or logs.
