"""One shared, polite Wayback Machine CDX download per domain and per scan.

The CDX API is slow on cold queries (tens of seconds before the first byte) and throttles clients that hammer it.
So: a single request reused by every module, read as a stream so a timeout keeps what already arrived, and
retries that honour Retry-After on 429 / 5xx.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import requests

CDX = "https://web.archive.org/cdx/search/cdx"
USER_AGENT = "Mozilla/5.0 (compatible; DNSpector/2.6; +https://github.com/noobosaurus-r3x/DNSpector)"
RETRY_STATUS = {429, 500, 502, 503, 504}

_cache: dict[str, dict[str, Any]] = {}
_locks: dict[str, threading.Lock] = {}
_registry_lock = threading.Lock()


def _lock_for(domain: str) -> threading.Lock:
    with _registry_lock:
        return _locks.setdefault(domain, threading.Lock())


def fetch(domain: str, deadline: float = 75.0, limit: int = 30000, session: requests.Session | None = None,
          first_byte_timeout: float = 60.0) -> dict[str, Any]:
    """Rows of [original URL, status code, MIME type]. Never raises; concurrent callers share one download."""
    with _lock_for(domain):
        if domain in _cache:
            return _cache[domain]
        result = _download(domain, deadline, limit, session or requests.Session(), first_byte_timeout)
        _cache[domain] = result
        return result


def clear_cache() -> None:
    _cache.clear()


def _download(domain: str, deadline: float, limit: int, session: requests.Session, first_byte_timeout: float) -> dict[str, Any]:
    params = {"url": f"*.{domain}/*", "output": "text", "fl": "original,statuscode,mimetype",
              "collapse": "urlkey", "limit": str(limit)}
    start = time.monotonic()
    rows: list[list[str]] = []
    error: str | None = None
    attempts = 0
    while attempts < 3:
        attempts += 1
        remaining = deadline - (time.monotonic() - start)
        if remaining <= 1:
            break
        try:
            with session.get(CDX, params=params, headers={"User-Agent": USER_AGENT}, stream=True,
                             timeout=(10, min(first_byte_timeout, remaining))) as response:
                if response.status_code in RETRY_STATUS:
                    retry_after = response.headers.get("Retry-After", "")
                    wait = min(float(retry_after), 30.0) if retry_after.isdigit() else 5.0 * attempts
                    error = f"HTTP {response.status_code}"
                    if time.monotonic() - start + wait < deadline:
                        time.sleep(wait)
                        continue
                    break
                response.raise_for_status()
                rows = []
                for line in response.iter_lines(decode_unicode=True):
                    if line:
                        parts = line.split(" ")
                        rows.append((parts + ["", ""])[:3])
                    if time.monotonic() - start > deadline:
                        return {"rows": rows, "complete": False, "error": f"stopped after {deadline:.0f}s (partial results)",
                                "seconds": round(time.monotonic() - start, 1), "attempts": attempts}
                return {"rows": rows, "complete": True, "error": None, "seconds": round(time.monotonic() - start, 1), "attempts": attempts}
        except requests.Timeout:
            error = "timed out waiting for the Wayback Machine"
            if rows:  # the stream stalled after sending data: keep it
                return {"rows": rows, "complete": False, "error": error + " (partial results)",
                        "seconds": round(time.monotonic() - start, 1), "attempts": attempts}
        except requests.RequestException as exc:
            error = f"{exc.__class__.__name__}: {str(exc)[:80]}"
            time.sleep(min(5.0 * attempts, max(0.0, deadline - (time.monotonic() - start))))
    return {"rows": rows, "complete": False, "error": error or "no answer", "seconds": round(time.monotonic() - start, 1),
            "attempts": attempts}
