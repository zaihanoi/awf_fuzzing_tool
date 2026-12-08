"""Async HTTP engine - aiohttp is used EXCLUSIVELY, end to end, for every
network operation in the tool: crawling, baseline profiling, and fuzzing."""
import asyncio
import socket
import time
from typing import Optional, Dict, Iterable, Tuple
from urllib.parse import quote, urlsplit, urlunsplit, parse_qsl

import aiohttp

from core.models import FuzzJob, FuzzResult, HttpMethod


def _wire_quote(value) -> str:
    """Quote one parameter value while preserving intentional %XX escapes.

    Payload encoding is part of the fuzzing input. Passing an already encoded
    value through aiohttp's ``params`` or form-dict encoder would encode the
    percent sign again (%27 -> %2527), silently changing the requested vector.
    """
    return quote("" if value is None else str(value), safe="%")


def _wire_pair_items(items: Iterable[Tuple[str, str]]) -> str:
    return "&".join(
        f"{quote(str(name), safe='')}={_wire_quote(value)}"
        for name, value in items
    )


def _wire_pairs(params: Dict[str, str]) -> str:
    return _wire_pair_items(params.items())


def build_query_url(url: str, params: Optional[Dict[str, str]] = None,
                    replace_keys: Optional[Iterable[str]] = None) -> str:
    """Append or replace query parameters without re-encoding payload escapes.

    ``replace_keys`` is used for form-action query parameters.  Their original
    values remain in ``TargetNode.url`` for identity/reporting, while each job
    replaces them with the fuzz/default value exactly once on the wire.
    Existing callers that omit ``replace_keys`` retain the v3.6 append behavior.
    """
    replace = set(replace_keys or ())
    if not params and not replace:
        return url
    parts = urlsplit(url)
    if replace:
        existing = [pair for pair in parse_qsl(parts.query, keep_blank_values=True)
                    if pair[0] not in replace]
        query_items = existing + list((params or {}).items())
        query = _wire_pair_items(query_items)
    else:
        extra = _wire_pairs(params or {})
        query = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def encode_form_body(params: Dict[str, str]) -> str:
    """Build an application/x-www-form-urlencoded body preserving payload escapes."""
    return _wire_pairs(params)


def split_job_values(job: FuzzJob) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Split one job into URL-query and form-body values.

    The public report model intentionally keeps one ``param_values`` mapping;
    location metadata on ``TargetNode`` is used only at the transport boundary
    so existing JSON/TXT/log schemas remain unchanged.
    """
    query_names = job.target.query_param_names()
    query_values = {name: value for name, value in job.param_values.items()
                    if name in query_names}
    body_values = {name: value for name, value in job.param_values.items()
                   if name not in query_names}
    return query_values, body_values


class AsyncEngine:
    def __init__(self, concurrency: int = 50, timeout: int = 10, proxy: Optional[str] = None,
                 headers: Optional[Dict[str, str]] = None, verify_ssl: bool = False,
                 force_ipv4: bool = False):
        if concurrency < 1:
            raise ValueError(f"concurrency must be >= 1 (got {concurrency})")
        if timeout <= 0:
            raise ValueError(f"timeout must be > 0 (got {timeout})")
        self.concurrency = concurrency
        self.timeout_seconds = timeout
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.proxy = proxy
        self.headers = headers or {"User-Agent": "AWF/3.6 (Async Web Fuzzer)"}
        self.verify_ssl = verify_ssl
        self.force_ipv4 = force_ipv4
        self._session: Optional[aiohttp.ClientSession] = None
        self._sem: Optional[asyncio.Semaphore] = None

    async def __aenter__(self):
        # NOTE: resolving a hostname like "localhost" can prefer an IPv6
        # address ([::1]) that the target server isn't actually listening on,
        # causing every single request to fail its connection silently (no
        # HTTP error, no anomaly - just a transport error). --force-ipv4 (and
        # defaulting the connector to IPv4) sidesteps that common pitfall.
        family = socket.AF_INET if self.force_ipv4 else 0
        connector = aiohttp.TCPConnector(limit=self.concurrency, ssl=self.verify_ssl, family=family)
        self._session = aiohttp.ClientSession(timeout=self.timeout, headers=self.headers,
                                                connector=connector)
        self._sem = asyncio.Semaphore(self.concurrency)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self._session is not None:
            await self._session.close()
            await asyncio.sleep(0.1)  # let aiohttp close underlying connections cleanly

    async def raw_get(self, url: str, params: Optional[Dict[str, str]] = None) -> FuzzResult:
        """Low-level GET used outside the fuzz-job pipeline (crawling, baseline probing)."""
        start = time.monotonic()
        try:
            async with self._sem:
                request_url = build_query_url(url, params)
                async with self._session.get(request_url, proxy=self.proxy,
                                               allow_redirects=True) as resp:
                    body = await resp.text(errors="ignore")
                    return FuzzResult(job=None, status=resp.status,
                                       elapsed=time.monotonic() - start, body=body,
                                       headers=dict(resp.headers))
        except Exception as exc:
            return FuzzResult(job=None, status=None, elapsed=time.monotonic() - start,
                               body="", error=str(exc))

    async def send(self, job: FuzzJob, timeout_override: Optional[float] = None) -> FuzzResult:
        """Send one fuzzing job (GET or POST only, as required).

        v3.5: `timeout_override` lets a caller request a LARGER per-request
        timeout than the session default, specifically for time-based
        SQLi confirmation - those requests are EXPECTED to take a while
        (that's the whole point), so using the normal --timeout there would
        make them fail before the server even finishes sleeping, regardless
        of whether the target is genuinely vulnerable. Omitted/None ->
        behaves exactly as before (session default applies).
        """
        start = time.monotonic()
        extra = {}
        if timeout_override is not None:
            extra["timeout"] = aiohttp.ClientTimeout(total=timeout_override)
        try:
            async with self._sem:
                if job.target.method == HttpMethod.GET:
                    request_url = build_query_url(
                        job.target.url, job.param_values,
                        replace_keys=job.target.query_param_names(),
                    )
                    async with self._session.get(request_url,
                                                   proxy=self.proxy, allow_redirects=True,
                                                   **extra) as resp:
                        body = await resp.text(errors="ignore")
                        return FuzzResult(job=job, status=resp.status,
                                           elapsed=time.monotonic() - start, body=body,
                                           headers=dict(resp.headers))
                else:
                    # Send a pre-encoded body so a payload such as %27 remains
                    # %27 on the wire. Respect an explicitly supplied content
                    # type, while retaining the form behavior of v3.5.2 by
                    # default.
                    has_content_type = any(k.lower() == "content-type" for k in self.headers)
                    request_headers = None if has_content_type else {
                        "Content-Type": "application/x-www-form-urlencoded"
                    }
                    query_values, body_values = split_job_values(job)
                    request_url = build_query_url(
                        job.target.url, query_values,
                        replace_keys=job.target.query_param_names(),
                    )
                    async with self._session.post(request_url,
                                                    data=encode_form_body(body_values),
                                                    proxy=self.proxy, allow_redirects=True,
                                                    headers=request_headers,
                                                    **extra) as resp:
                        body = await resp.text(errors="ignore")
                        return FuzzResult(job=job, status=resp.status,
                                           elapsed=time.monotonic() - start, body=body,
                                           headers=dict(resp.headers))
        except asyncio.TimeoutError:
            return FuzzResult(job=job, status=None, elapsed=time.monotonic() - start,
                               body="", error="timeout")
        except Exception as exc:
            return FuzzResult(job=job, status=None, elapsed=time.monotonic() - start,
                               body="", error=str(exc))
