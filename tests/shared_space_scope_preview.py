"""Synthetic shared-space interaction prototype only; no live server or real share grant."""
import pathlib
import sys
from playwright.sync_api import sync_playwright

root = pathlib.Path(__file__).resolve().parents[1]
engine = sys.argv[1]
output = root / "shared-space-scope-screenshots"
output.mkdir(exist_ok=True)
with sync_playwright() as playwright:
    browser = getattr(playwright, engine).launch()
    for width in (1440, 390):
        page = browser.new_page(viewport={"width": width, "height": 844})
        page.goto((root / "docs/shared-space-scope-preview.html").as_uri())
        assert page.locator("#member-tree [data-device=win]").count() == 0
        assert "中台 01" in page.locator("#summary").inner_text()
        assert "中台 02" not in page.locator("#summary").inner_text()
        assert page.locator("#member-tree [data-group=office]").count() == 0
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
        page.screenshot(path=str(output / f"{engine}-{width}-initial.png"), full_page=True)
        page.locator("#new-device").click()
        assert "中台 03 · 等待授权" in page.locator("#summary").inner_text()
        assert page.locator("#member-tree [data-device=future]").count() == 1
        page.locator("#pool-tree [data-device=r1] button").click()
        assert page.locator("#member-tree [data-device=r1]").count() == 0
        assert "中台 01" not in page.locator("#summary").inner_text()
        page.locator("#member-tree [data-device=r2] button").click()
        assert "中台 02" in page.locator("#summary").inner_text()
        page.locator("#member-tree [data-device=r2] button").click()
        assert "中台 02" not in page.locator("#summary").inner_text()
        page.screenshot(path=str(output / f"{engine}-{width}-future-pending.png"), full_page=True)
        page.close()
    browser.close()
print(f"{engine}: synthetic two-layer selection, exclusions, future pending and viewport checks passed")
