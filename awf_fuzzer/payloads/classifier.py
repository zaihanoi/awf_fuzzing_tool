"""Classifies a payload string into a human-meaningful "vector" category
per module, purely from its syntax/shape - used for the report's
"Primary Vector" column. This is a factual categorization of what KIND of
payload it is, not a judgment about whether it worked or how exploitable
it is."""


def classify_xss(payload: str) -> str:
    low = payload.lower().strip()
    if low.startswith('"') or low.startswith("'"):
        return "Attr Breakout"
    if "autofocus" in low or "ontoggle" in low or "<details" in low:
        return "HTML5 Auto-Event"
    if low.startswith("javascript:"):
        return "URI Scheme"
    if "<script" in low:
        return "Script Tag"
    if "<svg" in low or "<img" in low or "onerror=" in low or "onload=" in low or "<body" in low:
        return "Tag + Event"
    return "Other"


def classify_sqli(payload: str) -> str:
    low = payload.lower().strip()
    if "sleep(" in low or "waitfor" in low or "pg_sleep" in low or "benchmark(" in low:
        return "Time-based"
    if "union select" in low or "union  select" in low:
        return "UNION-based"
    if low in ("'", '"', "''", '""', "`", ";", "--", "/*"):
        return "Error-based (probe)"
    if " or " in f" {low} " or " and " in f" {low} ":
        return "Boolean-based"
    return "Error-based"


def classify_lfi(payload: str) -> str:
    low = payload.lower().strip()
    if "php://filter" in low or "data://" in low or "expect://" in low or "php://input" in low:
        return "Wrapper-based"
    if "%00" in low:
        return "Null-byte"
    if "../" in low or "..\\" in low or "....//" in low or "%2e%2e" in low:
        return "Path Traversal"
    return "Other"


def classify_payload(module: str, payload: str) -> str:
    if module == "xss":
        return classify_xss(payload)
    if module == "sqli":
        return classify_sqli(payload)
    if module == "lfi":
        return classify_lfi(payload)
    return "Other"
