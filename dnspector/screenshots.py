"""Screenshots of web services: Playwright when available, headless Chromium command line as a fallback.

Playwright blocks every sub-request to private, loopback or link-local addresses, so a hostile page cannot make the
browser reach your own network. The command-line fallback cannot filter sub-requests and says so in the result.
Images are written outside the repository (default ~/.local/share/dnspector/screenshots) with private permissions.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 DNSpector/2.8"
VIEWPORT = {"width": 1280, "height": 800}
CHROMIUM_NAMES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome")
CHROMIUM_FLAGS = ["--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", "--disable-background-networking",
                  "--disable-sync", "--disable-component-update", "--disable-default-apps", "--mute-audio",
                  "--ignore-certificate-errors", f"--window-size={VIEWPORT['width']},{VIEWPORT['height']}"]


def default_dir(domain: str) -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path(base) / "dnspector" / "screenshots" / domain / stamp


def _private_dir(path: Path) -> Path:
    """Create ``path`` and restrict only the folders DNSpector creates itself (never a parent the user owns)."""
    missing = [p for p in [path, *path.parents] if not p.exists()]
    path.mkdir(parents=True, exist_ok=True)
    for part in missing:
        try:
            os.chmod(part, 0o700)
        except OSError:
            pass
    return path


def safe_name(host: str) -> str:
    return re.sub(r"[^a-z0-9.-]", "_", host.lower())[:120]


class AddressGuard:
    """Decides whether a URL points to a non-public address (resolved once per hostname)."""

    def __init__(self) -> None:
        self.cache: dict[str, bool] = {}

    def blocked(self, url: str) -> bool:
        host = (urlsplit(url).hostname or "").lower()
        if not host or urlsplit(url).scheme in ("data", "blob", "about"):
            return False
        if host in self.cache:
            return self.cache[host]
        try:
            ips = [ipaddress.ip_address(host)]
        except ValueError:
            try:
                ips = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in socket.getaddrinfo(host, None)]
            except (socket.gaierror, UnicodeError, ValueError):
                ips = []
        verdict = any(not ip.is_global for ip in ips) or host == "localhost" or host.endswith(".localhost")
        self.cache[host] = verdict
        return verdict


def thumbnail(source: Path, target: Path, width: int = 800) -> Path | None:
    """Small JPEG for the HTML report (needs Pillow; returns None without it)."""
    try:
        from PIL import Image  # type: ignore
    except ImportError:
        return None
    try:
        with Image.open(source) as image:
            image = image.convert("RGB")
            image.thumbnail((width, int(width * VIEWPORT["height"] / VIEWPORT["width"])))
            image.save(target, "JPEG", quality=70, optimize=True)
        return target
    except OSError:
        return None


# ---- Playwright backend ---------------------------------------------------------------------
def playwright_available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
    except ImportError:
        return False
    return True


async def _text_renders(browser: Any) -> bool:
    """Some distributions ship fonts the bundled Chromium cannot load: every capture would then be text-less."""
    page = await browser.new_page()
    try:
        await page.set_content("<span id=probe style='font:16px sans-serif'>DNSpector font check</span>")
        width = await page.evaluate("document.getElementById('probe').getBoundingClientRect().width")
    finally:
        await page.close()
    return width > 0


async def _launch_with_text(p: Any, error_type: type) -> tuple[Any, dict[str, str]]:
    """Playwright's Chromium first; the system Chromium/Chrome (still driven by Playwright) if it renders no text."""
    args = ["--no-first-run", "--disable-background-networking"]
    system = chromium_binary()
    browser = None
    try:
        browser = await p.chromium.launch(headless=True, args=args)
        if await _text_renders(browser):
            return browser, {"browser": "Playwright Chromium"}
    except error_type:
        browser = None
    name = "Playwright Chromium"
    if system:
        fallback = await p.chromium.launch(headless=True, args=args, executable_path=system)
        if await _text_renders(fallback):
            if browser:
                await browser.close()
            return fallback, {"browser": "system Chromium",
                              "note": "Playwright's own Chromium rendered no text (missing fonts), the system browser was used instead"}
        if browser is None:
            browser, name = fallback, "system Chromium"
        else:
            await fallback.close()
    if browser is None:
        raise RuntimeError("no Chromium could be started by Playwright")
    return browser, {"browser": name,
                     "warning": "the browser renders no text (fonts missing): captures will lack text; install fonts such as fonts-liberation"}


async def _playwright_run(targets: list[dict[str, str]], out: Path, timeout: float, concurrency: int,
                          meta: dict[str, Any]) -> list[dict[str, Any]]:
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import async_playwright

    guard = AddressGuard()
    loop = asyncio.get_running_loop()
    results: list[dict[str, Any]] = []
    async with async_playwright() as p:
        browser, notes = await _launch_with_text(p, PlaywrightError)
        meta.update(notes)
        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def shoot(target: dict[str, str]) -> dict[str, Any]:
            row: dict[str, Any] = {"host": target["host"], "url": target["url"], "blocked_requests": 0}
            async with semaphore:
                context = await browser.new_context(ignore_https_errors=True, viewport=VIEWPORT, user_agent=USER_AGENT,
                                                    service_workers="block", accept_downloads=False)

                async def route(r: Any) -> None:
                    if await loop.run_in_executor(None, guard.blocked, r.request.url):
                        row["blocked_requests"] += 1
                        await r.abort("blockedbyclient")
                    else:
                        await r.continue_()

                await context.route("**/*", route)
                page = await context.new_page()
                path = out / f"{safe_name(target['host'])}.jpg"
                try:
                    response = await page.goto(target["url"], wait_until="domcontentloaded", timeout=timeout * 1000)
                    row["status"] = response.status if response else None
                    for state in ("load", "networkidle"):  # best effort: slow assets must not block the capture
                        try:
                            await page.wait_for_load_state(state, timeout=3000)
                        except PlaywrightError:
                            break
                except PlaywrightError as exc:
                    row["error"] = str(exc).splitlines()[0][:160]
                try:
                    if "error" not in row or "Timeout" in row["error"]:
                        await page.screenshot(path=str(path), type="jpeg", quality=70, timeout=5000)
                        row.update({"final_url": page.url, "title": (await page.title())[:150], "file": str(path)})
                        if "error" in row:
                            row["partial"] = True
                except PlaywrightError as exc:
                    row.setdefault("error", str(exc).splitlines()[0][:160])
                finally:
                    await context.close()
            return row

        results = list(await asyncio.gather(*(shoot(t) for t in targets)))
        await browser.close()
    return results


# ---- command-line Chromium backend ----------------------------------------------------------
def chromium_binary() -> str | None:
    return next((shutil.which(n) for n in CHROMIUM_NAMES if shutil.which(n)), None)


def _cli_one(binary: str, target: dict[str, str], out: Path, timeout: float) -> dict[str, Any]:
    row: dict[str, Any] = {"host": target["host"], "url": target["url"]}
    path = out / f"{safe_name(target['host'])}.png"
    with tempfile.TemporaryDirectory(prefix="dnspector-chromium-") as profile:
        command = [binary, *CHROMIUM_FLAGS, f"--user-data-dir={profile}", f"--user-agent={USER_AGENT}",
                   f"--virtual-time-budget={int(timeout * 1000)}", f"--screenshot={path}", target["url"]]
        try:
            subprocess.run(command, capture_output=True, timeout=timeout + 20, check=False)
        except (subprocess.TimeoutExpired, OSError) as exc:
            row["error"] = exc.__class__.__name__
            return row
    if path.exists() and path.stat().st_size > 0:
        row["file"] = str(path)
        row["note"] = "command-line capture: error pages look like normal pages"
    else:
        row["error"] = "no screenshot produced"
    return row


CDN_ERRORS = set(range(520, 531)) | {502, 503, 504}


def _priority(row: dict[str, Any]) -> int:
    status = row.get("status") or 0
    if row.get("interesting"):
        return 0
    if 200 <= status < 300:
        return 1
    if status in (401, 403):
        return 2
    if 300 <= status < 400:
        return 3
    if status in CDN_ERRORS:
        return 6
    return 4 if status < 500 else 5


def select_targets(http_rows: list[dict[str, Any]], domain: str, limit: int = 0) -> tuple[list[dict[str, Any]], int]:
    """One capture per distinct page: hosts showing the same status and title (Cloudflare Access logins, CDN error
    pages, parked pages...) are grouped behind one representative. Real content first, CDN errors last."""
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for row in http_rows:
        if "status" not in row or not row.get("chain"):
            continue
        title = (row.get("title") or "").strip().lower()
        key = (row["status"], title) if title else (row["status"], f"untitled:{row.get('server', '')}:{row.get('content_length', 0) // 512}")
        groups.setdefault(key, []).append(row)
    ordered = []
    for members in groups.values():
        members.sort(key=lambda r: (r["host"] != domain, r["host"] != f"www.{domain}", len(r["host"]), r["host"]))
        lead = members[0]
        ordered.append(({"host": lead["host"], "url": lead["chain"][0]["url"], "status": lead["status"], "title": lead.get("title", ""),
                         "similar": [m["host"] for m in members[1:]]}, min(_priority(m) for m in members), len(members)))
    # Pages shared by 3+ hosts are generic (SSO walls, parked or error pages): they come after unique pages.
    ordered.sort(key=lambda item: (item[1] + (1 if item[2] >= 3 else 0), item[2], item[0]["host"]))
    targets = [t for t, _, _ in ordered]
    if limit <= 0:  # 0 = every distinct page
        return targets, 0
    return targets[:limit], max(0, len(targets) - limit)


def capture(targets: list[dict[str, str]], domain: str, out_dir: str | None = None, timeout: float = 15.0,
            concurrency: int = 4, backend: str = "auto") -> dict[str, Any]:
    """``targets``: [{"host": ..., "url": ...}]. Never raises: problems are reported in the result."""
    out = _private_dir(Path(out_dir).expanduser() if out_dir else default_dir(domain))
    result: dict[str, Any] = {"dir": str(out), "shots": []}
    if not targets:
        result["backend"] = "none"
        return result
    use_playwright = backend in ("auto", "playwright") and playwright_available()
    if use_playwright:
        result["backend"] = "playwright"
        result["private_requests"] = "blocked"
        try:
            notes: dict[str, Any] = {}
            result["shots"] = asyncio.run(_playwright_run(targets, out, timeout, concurrency, notes))
            result.update(notes)
        except Exception as exc:  # Playwright installed but its browser is missing or broken
            result["playwright_error"] = str(exc).splitlines()[0][:200]
            use_playwright = False
    if not use_playwright:
        binary = chromium_binary()
        if not binary:
            result["backend"] = "none"
            result["error"] = "neither Playwright nor a Chromium/Chrome binary is available"
            return result
        result["backend"] = "chromium-cli"
        result["private_requests"] = "not filtered (command-line Chromium cannot block sub-requests)"
        with ThreadPoolExecutor(max_workers=max(1, min(concurrency, 4))) as pool:
            result["shots"] = list(pool.map(lambda t: _cli_one(binary, t, out, timeout), targets))
    by_host = {t["host"]: t for t in targets}
    for shot in result["shots"]:
        target = by_host.get(shot["host"], {})
        shot["similar"] = target.get("similar", [])
        for key in ("status", "title"):  # the command-line backend cannot read them: reuse the web probe's
            if not shot.get(key) and target.get(key):
                shot[key] = target[key]
        if shot.get("file"):
            os.chmod(shot["file"], 0o600)
            thumb = thumbnail(Path(shot["file"]), out / f"{safe_name(shot['host'])}.thumb.jpg")
            if thumb:
                os.chmod(thumb, 0o600)
                shot["thumb"] = str(thumb)
    return result
