"""Core data models for AWF (Async Web Fuzzer) v3."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, List


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"


class ParamOrigin(str, Enum):
    USER_INPUT = "user_input"      # query params directly on the -u target (highest priority)
    USER_FORM = "user_form"        # a form found on the exact -u target page
    CRAWLED_URL = "crawled_url"    # query params discovered on a crawled <a href>
    CRAWLED_FORM = "crawled_form"  # a form discovered on a crawled page
    POPUP_FORM = "popup_form"      # a form found on a page opened via a JS popup
                                    # handler (onclick="popUp('x.php')" etc.) rather
                                    # than a real <a href> or <form>.


@dataclass
class ParamSpec:
    name: str
    default_value: Optional[str] = None
    fixed: bool = False
    location: str = "form"  # "form" for body controls, "query" for URL controls
    # fixed=True  -> always sent with default_value, NEVER fuzzed
    #                (submit buttons, hidden fields, CSRF tokens, etc.)
    # fixed=False -> a genuine injection point; fuzzed with payloads


@dataclass
class TargetNode:
    url: str                       # base URL / form action (action query preserved)
    method: HttpMethod
    params: List[ParamSpec] = field(default_factory=list)
    origin: ParamOrigin = ParamOrigin.CRAWLED_URL
    priority: int = 1              # 0 = user-supplied target (fuzzed first), 1 = crawled
    parent_url: Optional[str] = None  # set for POPUP_FORM targets: the page that
                                       # opened this popup - used to also check
                                       # whether fuzzing the popup affects IT.

    def fuzzable_params(self) -> List[ParamSpec]:
        return [p for p in self.params if not p.fixed]

    def fixed_params(self) -> List[ParamSpec]:
        return [p for p in self.params if p.fixed]

    def query_param_names(self) -> set:
        """Return action/query parameter names that belong in the URL.

        Form controls and action-query parameters share the same job value
        map for reporting/backward compatibility.  The HTTP engine uses this
        location metadata to keep POST query values out of the form body.
        """
        return {p.name for p in self.params if p.location == "query"}

    def key(self) -> str:
        # A target is not identified by parameter *names* alone. Two forms
        # can post to the same action with different fixed values (most
        # importantly different CSRF tokens or mode selectors). Collapsing
        # those forms produces the wrong clean baseline and silently drops an
        # attack surface during discovery. Keep fuzzable defaults out of the
        # identity so equivalent query targets with different sample values
        # still deduplicate, but retain fixedness and fixed values because
        # they change the request semantics.
        param_identity = tuple(sorted(
            (p.name, p.location, p.fixed, p.default_value if p.fixed else None)
            for p in self.params
        ))
        return f"{self.method.value}:{self.url}:{param_identity!r}"


@dataclass
class FuzzJob:
    target: TargetNode
    param_values: Dict[str, str]   # name -> value actually sent on the wire
    fuzzed_params: List[str]       # which param name(s) carry a real payload in this job
    payload: str                   # the payload (or "p1|p2|..." for cartesian combos)
    module: str                    # "sqli" | "xss" | "lfi"
    phase: str = "static"          # "static" | "dynamic"


@dataclass
class FuzzResult:
    job: Optional[FuzzJob]
    status: Optional[int]
    elapsed: float
    body: str
    error: Optional[str] = None
    headers: Optional[Dict[str, str]] = None


@dataclass
class Anomaly:
    result: FuzzResult
    module: str
    reason: str
    confidence: str = "suspect"    # "suspect" | "confirmed"
    evidence: str = ""
    raw_evidence: str = ""         # e.g. the raw base64 blob behind a decoded LFI finding
    context: str = ""              # text window around the match in the response body
