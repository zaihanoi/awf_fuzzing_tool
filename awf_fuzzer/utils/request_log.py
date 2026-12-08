"""Persistent, ffuf-style request log.

The live Rich UI panel is a bounded, redrawn-in-place viewport - it can
only ever show the last handful of lines, so there is no way to scroll
back through every payload/position tried during a run from the terminal
alone. This writes EVERY job attempted (not just anomalies) to a plain
text file, one line per request, independent of the UI:

    id=' OR '1'='1 (page)        [Status: 200, Size: 4821, Words: 612, Lines: 118, Duration: 47ms]
"""
from typing import Optional

from core.models import FuzzJob, FuzzResult


class RequestLogger:
    def __init__(self, path: str):
        self.path = path
        # v3.5: was "a" (append) - meant every run's log accumulated on top
        # of every previous run's at the same path. "w" (truncate) ensures
        # each scan's log file contains ONLY that scan's requests.
        self._fh = open(path, "w", encoding="utf-8")

    def log(self, job: FuzzJob, result: FuzzResult):
        label = self._label(job)
        if result.error:
            line = f"{label}    [Status: ERR, Error: {result.error}, Duration: {result.elapsed * 1000:.0f}ms]"
        else:
            body = result.body or ""
            size = len(body)
            words = len(body.split())
            lines = body.count("\n") + 1 if body else 0
            line = (f"{label}    [Status: {result.status}, Size: {size}, Words: {words}, "
                     f"Lines: {lines}, Duration: {result.elapsed * 1000:.0f}ms]")
        self._fh.write(line + "\n")
        self._fh.flush()

    def close(self):
        try:
            self._fh.close()
        except Exception:
            pass

    @staticmethod
    def _sanitize(text: str) -> str:
        # A payload containing a literal newline/CR would otherwise split
        # one log entry across multiple lines, corrupting the ffuf-style
        # one-line-per-request format.
        return text.replace("\r", "\\r").replace("\n", "\\n")

    @staticmethod
    def _label(job: FuzzJob) -> str:
        if job.param_values:
            query_names = job.target.query_param_names()
            query = "&".join(f"{k}={v}" for k, v in job.param_values.items()
                             if k in query_names)
            body = "&".join(f"{k}={v}" for k, v in job.param_values.items()
                            if k not in query_names)
            # Keep URL/query/body locations unambiguous.  In particular, a
            # POST form action may contain its own query controls in addition
            # to ordinary body controls.
            if job.target.method.value == "GET":
                sent = query or "&".join(f"{k}={v}" for k, v in job.param_values.items())
                label = f"[{job.module}/{job.phase}] GET {job.target.url} QUERY {sent}"
            else:
                locations = []
                if query:
                    locations.append(f"QUERY {query}")
                if body:
                    locations.append(f"BODY {body}")
                label = f"[{job.module}/{job.phase}] POST {job.target.url} " + " ".join(locations)
        else:
            # no param_values (e.g. a baseline probe or the popup parent-page
            # side-effect check) - fall back to the job's payload/description
            label = f"[{job.module}/{job.phase}] {job.target.method.value} {job.target.url} {job.payload}"
        return RequestLogger._sanitize(label)
