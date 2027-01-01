"""Real-browser product preview, independent of the existing dashboard.

Only checked-in public assets are served; no user information or outside
services are requested. The Rust route test separately validates real HTTP.
"""
from pathlib import Path
import re
import sys

from dashboard_browser_runtime import launch
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://product.test"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
FILES = {
    "/product": ("web/product/index.html", "text/html"),
    "/product/site.css": ("web/product/site.css", "text/css"),
    "/product/site.js": ("web/product/site.js", "text/javascript"),
    "/assets/commander-icon.svg": ("assets/ai-commander.svg", "image/svg+xml"),
}
OUT = Path("product-website-preview")
OUT.mkdir(exist_ok=True)
# A monochrome interface plus a single authored violet accent; the original
# brand SVG is intentionally preserved. No independent green/status or icon tint.
palette_css = (ROOT / "web/product/site.css").read_text(encoding="utf-8")
for literal in re.findall(r"#[0-9a-fA-F]{8}\b|#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{4}\b|#[0-9a-fA-F]{3}\b", palette_css):
    token = literal[1:].lower()
    if len(token) in (3, 4):
        token = "".join(c * 2 for c in token)
    assert token[:6] == "6957a4" or token[:2] == token[2:4] == token[4:6], literal



def fixture(page, requests):
    def route(r):
        assert r.request.url.startswith(ORIGIN + "/"), r.request.url
        path = r.request.url[len(ORIGIN):]
        requests.append(path)
        name, mime = FILES[path]
        r.fulfill(content_type=mime, body=(ROOT / name).read_bytes(),
                  headers={"Content-Security-Policy": CSP, "Cache-Control": "no-store"})
    page.route("**/*", route)


def check_layout(page):
    result = page.evaluate("""() => {
      const viewport = document.documentElement.clientWidth;
      const bad = [...document.querySelectorAll('header a,button,main h1,main h2,main p,main article,.terminal-demo,.hero-support,.nav,.endpoint code')]
        .filter(e => e.getClientRects().length)
        .filter(e => { const r=e.getBoundingClientRect(); return r.left < -1 || r.right > viewport+1; })
        .map(e=>e.id||e.className||e.tagName);
      return { viewport, scroll: document.documentElement.scrollWidth, bad };
    }""")
    assert result["scroll"] == result["viewport"] and not result["bad"], result


engine = sys.argv[1]
assert engine in ("chromium", "webkit")
with sync_playwright() as p:
    browser = launch(getattr(p, engine))
    for width, height in ((1440, 920), (390, 844), (320, 667)):
        for language in ("zh-CN", "en"):
            options = {"locale": language, "viewport": {"width": width, "height": height},
                       "reduced_motion": "reduce", "device_scale_factor": 1}
            if width < 400:
                options.update({"has_touch": True, "is_mobile": True})
            context = browser.new_context(**options)
            page = context.new_page()
            errors, requests = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            fixture(page, requests)
            page.goto(ORIGIN + "/product")
            page.evaluate("document.fonts.ready")
            assert page.locator("html").get_attribute("lang") == language
            assert page.locator('a.button-primary[href="/"]').count() == 1
            assert page.locator('a.console-link[href="/"]').count() == 1
            assert page.locator("a[href='https://github.com/hctty27/ai-commander']").count() == 1
            assert page.locator('a[href*="52068519086/job/160998854537"]').count() == 1
            assert page.locator(".terminal-demo").count() == 1
            assert page.locator(".operation").is_visible() == (width > 760)
            assert page.locator(".terminal-demo").is_visible() == (width > 760)
            assert "systemctl is-active nginx" in page.locator(".terminal-body").inner_text()
            assert page.locator(".terminal-result strong").inner_text() == "active"
            assert page.locator("main section").count() == 1
            assert page.locator(".showcase,.tool-call,.device-selector,.nav-links,#how,#capabilities,#compatibility,#compare").count() == 0
            assert page.evaluate("getComputedStyle(document.querySelector('.terminal-result')).animationName") == "none"
            check_layout(page)
            viewport = page.evaluate("({ viewport: innerHeight, scroll: document.documentElement.scrollHeight })")
            assert viewport["scroll"] <= viewport["viewport"] + 1, (width, height, language, viewport)
            support = page.locator(".hero-support").bounding_box()
            assert support["y"] + support["height"] <= height + 1
            assert page.evaluate("getComputedStyle(document.body).overflowY") != "hidden"
            name = f"{engine}-{width}-{language}"
            page.screenshot(path=OUT / f"{name}-full.png", full_page=True, animations="disabled")
            page.screenshot(path=OUT / f"{name}-hero.png", animations="disabled")
            page.locator("#language").click()
            alternate = "en" if language == "zh-CN" else "zh-CN"
            assert page.locator("html").get_attribute("lang") == alternate
            check_layout(page)
            viewport = page.evaluate("({ viewport: innerHeight, scroll: document.documentElement.scrollHeight })")
            assert viewport["scroll"] <= viewport["viewport"] + 1, (width, height, alternate, viewport)
            page.reload()
            assert page.locator("html").get_attribute("lang") == alternate
            assert not errors, errors
            assert set(requests).issubset(FILES), requests
            # Very short viewport must naturally scroll rather than clipping content.
            page.set_viewport_size({"width": width, "height": 240})
            assert page.evaluate("document.documentElement.scrollHeight") > 240
            page.locator(".hero-support").scroll_into_view_if_needed()
            assert page.locator(".hero-support").is_visible()
            context.close()
            print(name, "PASS")
    browser.close()
