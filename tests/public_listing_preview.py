#!/usr/bin/env python3
"""Exercise the actual local Rust example and produce a deliberately incomplete ZIP."""
import argparse
import json
from pathlib import Path
import re
import select
import struct
import subprocess
import urllib.error
import urllib.request
import zipfile

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
PAGES = {
    "/privacy": ("Privacy policy", "隐私政策"),
    "/terms": ("Terms of service", "服务条款"),
    "/support": ("Help and support", "帮助与支持"),
}
MARKERS = {"en": "DRAFT · NOT PUBLISHED", "zh-CN": "草稿 · 尚未生效"}


def verify_production_exclusion():
    # This preview is an example binary, not a production feature flag.
    paths = ("src/bin/server.rs", "src/lib.rs", "src/relay.rs", "src/named_server.rs")
    for name in paths:
        text = (ROOT / name).read_text()
        assert "public_listing_preview" not in text, name
        assert "public-listing-draft" not in text, name
    html = (ROOT / "web/index.html").read_text()
    assert "public-listing-draft" not in html
    assert all(f'href="{path}' not in html for path in PAGES)
    for name in ("src/relay.rs", "src/oauth_issuer.rs", "src/named_server.rs"):
        source = (ROOT / name).read_text()
        for path in PAGES:
            assert not re.search(r'\.route\(\s*"' + path + r'"', source), (name, path)


def run_http(origin):
    def get(path, headers=None):
        req = urllib.request.Request(origin + path, headers=headers or {})
        try:
            return urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            return exc

    for path in PAGES:
        for lang, marker in MARKERS.items():
            with get(f"{path}?lang={lang}") as res:
                assert res.status == 200, path
                assert res.headers["Content-Language"] == lang
                assert res.headers["Cache-Control"] == "no-store"
                assert "noindex" in res.headers["X-Robots-Tag"]
                assert "frame-ancestors 'none'" in res.headers["Content-Security-Policy"]
                assert "Set-Cookie" not in res.headers
                body = res.read().decode()
                assert f'<html lang="{lang}">' in body and marker in body
                assert 'name="robots"' in body
        with get(path, {"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}) as res:
            assert res.headers["Content-Language"] == "zh-CN"
    for path, status in (
        ("/mcp", 404),
        ("/admin/session", 404),
        ("/assets/no-such-file", 404),
        ("/privacy?lang=unknown", 400),
        ("/terms?lang=%3Cscript%3E", 400),
    ):
        with get(path) as res:
            assert res.status == status, (path, res.status)
    print("HTTP: six anonymous locale routes, locale negotiation, no-cache/noindex, denied arbitrary paths")


def run_browser(origin, output):
    count = 0
    with sync_playwright() as playwright:
        for engine in ("chromium", "webkit"):
            browser = getattr(playwright, engine).launch()
            try:
                for width, height, color in [
                    (1440, 900, "light"),
                    (390, 844, "light"),
                    (320, 650, "dark"),
                    (844, 390, "dark"),
                ]:
                    context = browser.new_context(
                        viewport={"width": width, "height": height},
                        color_scheme=color,
                        locale="en-US",
                        reduced_motion="reduce",
                        has_touch=width <= 844,
                    )
                    page = context.new_page()
                    errors, other_requests = [], []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.on(
                        "request",
                        lambda req: other_requests.append(req.url)
                        if not req.url.startswith(origin + "/")
                        else None,
                    )
                    for path, titles in PAGES.items():
                        for lang_index, (lang, marker) in enumerate(MARKERS.items()):
                            response = page.goto(origin + path + "?lang=" + lang)
                            assert response and response.status == 200
                            assert page.locator("html").get_attribute("lang") == lang
                            assert page.get_by_role("heading", level=1).inner_text() == titles[lang_index]
                            assert page.get_by_text(marker, exact=True).is_visible()
                            assert page.locator(".site-nav a[aria-current=page]").count() == 1
                            assert page.locator(".language-nav a[aria-current=true]").count() == 1
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                            assert page.locator("article section").count() >= 4
                            assert page.evaluate(
                                "getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()"
                            ) == ("#f6f7f9" if color == "light" else "#11151c")
                            if width in (1440, 390):
                                page.screenshot(path=str(output / f"{engine}-{width}-{path[1:]}-{lang}.png"))
                            count += 1
                    page.goto(origin + "/privacy?lang=en")
                    page.get_by_role("link", name="简体中文", exact=True).click()
                    assert page.get_by_role("heading", level=1).inner_text() == "隐私政策"
                    page.get_by_role("link", name="服务条款", exact=True).click()
                    assert page.get_by_role("heading", level=1).inner_text() == "服务条款"
                    page.get_by_role("link", name="English", exact=True).click()
                    assert page.get_by_role("heading", level=1).inner_text() == "Terms of service"
                    assert not errors, errors
                    assert not other_requests, other_requests
                    context.close()
                if engine == "chromium":
                    # Exact existing SVG rendered via the same local preview
                    # route into a transparent, square listing icon.
                    context = browser.new_context(viewport={"width": 512, "height": 512})
                    page = context.new_page()
                    page.goto(origin + "/assets/commander-icon.svg")
                    page.locator("svg").screenshot(
                        path=str(output / "icon.png"), omit_background=True
                    )
                    context.close()
            finally:
                browser.close()
    print(f"Browser: {count} page/language/viewport/theme combinations passed (Chromium + WebKit)")


def draft_package(output):
    source = ROOT / "docs/public-listing"
    plugin = json.loads((source / "draft-plugin.json").read_text())
    mcp = json.loads((source / "draft-mcp.json").read_text())
    interface = plugin["extensions"]["com.openai"]["interface"]
    review = plugin["extensions"]["com.openai"]["review"]
    auth = mcp["mcpServers"]["ai-commander"]["extensions"]["com.openai"]["auth"]
    assert interface["displayName"] == "AI Commander"
    assert len(interface["shortDescription"]) <= 30
    assert len(interface["longDescription"]) <= 4000
    assert interface["category"] == "Developer Tools"
    assert len(review["test_cases"]["positive"]) == 5
    assert len(review["test_cases"]["negative"]) == 3
    assert all(len(x) <= 128 for x in interface["defaultPrompt"])
    # Missing values are intentional; do not replace placeholders with
    # guessed personal information or unverifiable URL declarations.
    assert "author" not in plugin and "developerName" not in interface
    assert not any(k in interface for k in (
        "websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL"
    ))
    assert "demo_recording_url" not in review
    assert "commerce" not in review
    assert "countries" not in plugin["extensions"]["com.openai"]["publication"]
    assert "apps" not in plugin
    assert "apps" not in plugin["extensions"]["com.openai"]
    assert auth["type"] == "oauth" and auth["client"]["mode"] == "dcr"
    assert "headers" not in mcp["mcpServers"]["ai-commander"]
    assert auth["authorizationUrl"] == "https://ai-commander.hcsi.cc/authorize"
    assert auth["tokenUrl"] == "https://ai-commander.hcsi.cc/token"
    assert auth["registrationUrl"] == "https://ai-commander.hcsi.cc/register"
    icon = (output / "icon.png").read_bytes()
    assert icon.startswith(b"\x89PNG\r\n\x1a\n")
    assert struct.unpack(">II", icon[16:24]) == (512, 512)
    assert len(icon) <= 5 * 1024 * 1024
    destination = output / "ai-commander-public-DRAFT-not-ready.zip"
    with zipfile.ZipFile(destination, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("plugin.json", (source / "draft-plugin.json").read_bytes())
        archive.writestr("mcp.json", (source / "draft-mcp.json").read_bytes())
        archive.writestr("assets/icon.png", icon)
    with zipfile.ZipFile(destination) as archive:
        assert set(archive.namelist()) == {"plugin.json", "mcp.json", "assets/icon.png"}
        assert archive.testzip() is None
        assert json.loads(archive.read("plugin.json")) == plugin
        assert json.loads(archive.read("mcp.json")) == mcp
    print("DRAFT ZIP: metadata/icon/archive checked; unresolved submission fields intentionally absent")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    verify_production_exclusion()
    args.out.mkdir(parents=True, exist_ok=True)
    bad = subprocess.run(
        [str(args.binary.resolve()), "0.0.0.0:0"],
        capture_output=True,
        timeout=8,
    )
    assert bad.returncode != 0, "preview must not bind an external listener"
    proc = subprocess.Popen(
        [str(args.binary.resolve()), "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        assert select.select([proc.stdout], [], [], 12)[0], "preview start timeout"
        line = proc.stdout.readline().strip()
        match = re.fullmatch(r"Public listing draft preview: (http://127\.0\.0\.1:[0-9]+)", line)
        assert match, line
        origin = match.group(1)
        run_http(origin)
        run_browser(origin, args.out)
        draft_package(args.out)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    main()
