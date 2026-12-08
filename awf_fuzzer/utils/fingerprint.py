"""Passive server fingerprinting from already-captured HTTP response
headers (Server, X-Powered-By, ...) - zero extra requests, since every
FuzzResult already carries the response headers from a request we were
making anyway."""
from typing import Dict, Optional

FINGERPRINT_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
    "Via", "X-Generator", "X-Drupal-Cache",
]


def extract_server_fingerprint(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Case-insensitively pulls any of FINGERPRINT_HEADERS present in
    `headers` and returns them with their canonical display name."""
    if not headers:
        return {}
    lower_map = {k.lower(): v for k, v in headers.items()}
    found = {}
    for name in FINGERPRINT_HEADERS:
        value = lower_map.get(name.lower())
        if value:
            found[name] = value
    return found
