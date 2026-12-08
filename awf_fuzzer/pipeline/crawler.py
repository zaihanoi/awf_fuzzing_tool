"""Phase 2: Spider & Discovery.

Crawls from the target URL using aiohttp + BeautifulSoup, extracting:
  - every <form> (action, method, inputs) as a fuzzable TargetNode
  - every existing query-string parameter found on <a href="..."> links as
    its OWN fuzzable TargetNode (e.g. index.php?language=en.php IS an
    attack surface, not just params typed into a form)
Stays in-scope (same netloc) and skips a configurable set of static-asset
extensions. Uses a visited-set to avoid infinite loops.
"""
import re
from typing import Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit, parse_qs, parse_qsl

from bs4 import BeautifulSoup

from core.models import TargetNode, ParamSpec, HttpMethod, ParamOrigin
from core.engine import AsyncEngine

# Matches JS popup-opener calls like:
#   onclick="javascript:popUp('session-input.php');return false;"
#   onclick="popUp('foo.php')"
#   onclick="window.open('bar.php?x=1')"
# so pages only reachable via a JS popup (never a real <a href> or <form
# action>) still get crawled and fuzzed, instead of being silently missed.
_POPUP_RE = re.compile(r"""(?:popup|window\.open)\s*\(\s*['"]([^'"]+)['"]""", re.IGNORECASE)


def find_popup_links(soup: BeautifulSoup, page_url: str) -> List[str]:
    """Scan every tag's onclick (and href="javascript:...") for a popup-style
    JS call and resolve the URL argument against page_url. Returns absolute
    URLs - callers still apply their own scope/extension filtering."""
    found = []
    for tag in soup.find_all(onclick=True):
        m = _POPUP_RE.search(tag.get("onclick") or "")
        if m:
            found.append(urljoin(page_url, m.group(1)))
    for tag in soup.find_all(href=True):
        href = tag.get("href") or ""
        if href.lower().startswith("javascript:"):
            m = _POPUP_RE.search(href)
            if m:
                found.append(urljoin(page_url, m.group(1)))
    return found


def _same_scope(url: str, root_netloc: str) -> bool:
    try:
        netloc = urlparse(url).netloc
        return netloc in ("", root_netloc)
    except Exception:
        return False


def _has_excluded_ext(url: str, excluded: Set[str]) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in excluded)


def node_from_query(url: str) -> TargetNode:
    """Treat an existing '?param=value' on a crawled/user link as a fuzz target."""
    parsed = urlparse(url)
    # Strip BOTH query and fragment - a URL fragment is never sent to the
    # server and must never leak into a TargetNode.url that later gets a
    # live query string appended to it.
    base = parsed._replace(query="", fragment="").geturl()
    qs = parse_qs(parsed.query, keep_blank_values=True)
    params = [ParamSpec(name=k, default_value=(v[0] if v else ""), fixed=False,
                        location="query")
              for k, v in qs.items()]
    return TargetNode(url=base, method=HttpMethod.GET, params=params,
                       origin=ParamOrigin.CRAWLED_URL, priority=1)


def _classify_input(tag) -> ParamSpec:
    name = tag.get("name")
    itype = (tag.get("type") or "text").lower()
    value = tag.get("value")

    if itype in ("submit", "button", "hidden", "image"):
        # Fixed: required/default value, never fuzzed (buttons, CSRF tokens, ...)
        return ParamSpec(name=name, default_value=(value if value is not None else name), fixed=True)

    if tag.name == "select":
        option = tag.find("option", selected=True) or tag.find("option")
        default = option.get("value", option.text.strip()) if option else ""
        return ParamSpec(name=name, default_value=default, fixed=False)

    if itype in ("checkbox", "radio"):
        return ParamSpec(name=name, default_value=(value or "on"), fixed=False)

    if tag.name == "textarea":
        # <textarea> stores its submitted default in text content, not in a
        # value attribute. Using the benign filler for every textarea changes
        # the clean request and can invalidate application-side checks.
        textarea_default = tag.text if tag.text else None
        return ParamSpec(name=name, default_value=textarea_default, fixed=False)

    return ParamSpec(name=name, default_value=(value if value is not None else None), fixed=False)


def node_from_form(form_tag, page_url: str) -> TargetNode:
    action = form_tag.get("action") or page_url
    # Keep a query string on the form action. It is part of the browser's
    # request target (for example, /submit.php?mode=register), not a form
    # field that can safely be discarded. Strip only the fragment because it
    # is never sent over HTTP.
    resolved_action = urlsplit(urljoin(page_url, action))
    full_action = urlunsplit((resolved_action.scheme, resolved_action.netloc,
                              resolved_action.path, resolved_action.query, ""))
    method_str = (form_tag.get("method") or "GET").upper()
    method = HttpMethod.POST if method_str == "POST" else HttpMethod.GET

    params: List[ParamSpec] = []
    seen = set()

    # Action-query values are real browser input points. Keep the original
    # query in TargetNode.url for identity/reporting, but also model each
    # value so build_jobs() fuzzes it independently and the HTTP engine can
    # place it in the URL rather than a POST body.
    for name, value in parse_qsl(resolved_action.query, keep_blank_values=True):
        if not name or name in seen:
            continue
        seen.add(name)
        params.append(ParamSpec(name=name, default_value=value, fixed=False,
                                location="query"))

    for inp in form_tag.find_all(["input", "textarea", "select"]):
        # Disabled controls are not successful form controls and are never
        # submitted by a browser. Fuzzing them creates requests the target
        # could not receive through the real form.
        if inp.has_attr("disabled"):
            continue
        name = inp.get("name")
        if not name or name in seen:
            continue
        seen.add(name)
        params.append(_classify_input(inp))

    return TargetNode(url=full_action, method=method, params=params,
                       origin=ParamOrigin.CRAWLED_FORM, priority=1)


async def crawl(engine: AsyncEngine, start_url: str, depth: int, excluded_ext: Set[str],
                 log=lambda msg: None, control=None) -> List[TargetNode]:
    root_netloc = urlparse(start_url).netloc
    visited: Set[str] = set()
    to_visit: List[Tuple[str, int]] = [(start_url, 0)]
    targets: List[TargetNode] = []
    seen_keys: Set[str] = set()
    # Tracks which discovered URLs came from a JS popup handler (vs. a real
    # <a href>/<form>), and which page opened them - so the forms found on
    # a popup page get tagged POPUP_FORM with their parent_url set, letting
    # Phase 5 later also check whether fuzzing the popup affects the parent.
    popup_parent: Dict[str, str] = {}

    def _add(node: TargetNode, *, popup_of: str = None):
        if not node.params:
            return
        if popup_of:
            node.origin = ParamOrigin.POPUP_FORM
            node.parent_url = popup_of
        key = node.key()
        if key in seen_keys:
            return
        seen_keys.add(key)
        targets.append(node)

    while to_visit:
        if control is not None and control.stop_requested:
            break
        url, d = to_visit.pop(0)
        if url in visited:
            continue
        visited.add(url)
        popup_parent_of_this_page = popup_parent.get(url)

        if "?" in url:
            _add(node_from_query(url), popup_of=popup_parent_of_this_page)

        if _has_excluded_ext(url, excluded_ext):
            continue
        if d >= depth:
            continue

        result = await engine.raw_get(url)
        if result.error or not result.body:
            continue

        try:
            soup = BeautifulSoup(result.body, "html.parser")
        except Exception:
            continue

        for form in soup.find_all("form"):
            _add(node_from_form(form, url), popup_of=popup_parent_of_this_page)

        for a in soup.find_all("a", href=True):
            href = urljoin(url, a["href"]).split("#")[0]
            if not href or not _same_scope(href, root_netloc):
                continue
            if _has_excluded_ext(href, excluded_ext):
                # still register any query params on it, just don't fetch it
                if "?" in href:
                    _add(node_from_query(href))
                continue
            if href not in visited:
                to_visit.append((href, d + 1))

        # Pages only reachable via onclick="popUp('x.php')" style JS, never
        # a real <a href> - would otherwise be invisible to the crawler.
        for popup_url in find_popup_links(soup, url):
            if not _same_scope(popup_url, root_netloc):
                continue
            if _has_excluded_ext(popup_url, excluded_ext):
                continue
            popup_parent.setdefault(popup_url, url)
            if popup_url not in visited:
                to_visit.append((popup_url, d + 1))

        log(f"Crawled {url} (depth {d}) - {len(targets)} target(s) so far")

    return targets
