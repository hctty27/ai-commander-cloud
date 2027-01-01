"""Real browser, all five console sections and coherent controls with synthetic data.

No credentials, production requests, or remote device actions. The existing
control-console/mobile suites exercise the full workflows; this matrix guards
the shared visual system, responsive placement, keyboard menus and long data.
"""
import json
import os
import sys
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from dashboard_browser_runtime import launch

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://dashboard.test"
SPACE = "55555555-0000-4444-8888-000000000001"
MEMBER_SPACE = "55555555-0000-4444-8888-000000000002"
GROUP = "44444444-0000-4444-8888-000000000001"
OFFER = "33333333-0000-4444-8888-000000000001"
MEMBER = "66666666-0000-4444-8888-000000000001"
ASSETS = {
    "/assets/dashboard.css": ("text/css", ROOT / "web/dashboard.css"),
    "/assets/dashboard.js": ("text/javascript", ROOT / "web/dashboard.js"),
    "/assets/theme-init.js": ("text/javascript", ROOT / "web/theme-init.js"),
    "/assets/commander-icon.svg": ("image/svg+xml", ROOT / "assets/ai-commander.svg"),
}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
OUT = Path(os.environ.get("AIC_VISUAL_OUT", "console-consistency-preview"))
OUT.mkdir(exist_ok=True)


def fixture(page):
    ids = [f"00000000-0000-4000-8000-{i:012d}" for i in range(1, 41)]
    long_name = "Development workstation " + "VeryLongUnbrokenDeviceIdentifier" * 4
    devices = [
        {
            "id": i,
            "device_name": long_name if n == 0 else f"Fixture node {n + 1:02}",
            "platform": "windows" if n % 2 == 0 else "linux",
            "status": "online" if n < 10 else "offline",
            "release_version": "v0.5.0",
            **({"reconnecting": True} if n == 11 else {}),
        }
        for n, i in enumerate(ids)
    ]
    devices[0]["update_progress"] = {
        "id": OFFER, "version": "v0.5.1", "phase": "updating"
    }
    devices[1]["update_progress"] = {
        "id": OFFER, "version": "v0.5.1", "phase": "busy"
    }
    devices[2]["update"] = {"id": OFFER, "version": "v0.5.1"}
    clients = []
    now = int(time.time())
    for n, (name, letter) in enumerate([("ChatGPT", "A"), ("Claude Code", "B")]):
        redirect = f"https://fixture.invalid/callback/{n}"
        clients.append({
            "client_id": f"fixture-client-{n}",
            "client_name_unverified": name,
            "active_redirect_uris": [redirect],
            "authorized_at": now - 86400,
            "expires_at": now + 86400,
            "grant_families": [
                {"id": letter * 43 + "=", "redirect_uri": redirect, "expires_at": now + 86400, "alias": "Work account on laptop" if n==0 else None}
            ],
        })
    errors, external, writes = [], [], []

    def route(r):
        q = r.request
        if not q.url.startswith(ORIGIN + "/"):
            external.append(q.url)
            return r.abort()
        path = q.url.removeprefix(ORIGIN).split("?", 1)[0]
        if path == "/":
            return r.fulfill(
                content_type="text/html",
                body=(ROOT / "web/index.html").read_text(),
                headers={"Content-Security-Policy": CSP},
            )
        if path in ASSETS:
            media, file = ASSETS[path]
            return r.fulfill(content_type=media, body=file.read_text())
        if q.method != "GET":
            writes.append((q.method, path))
            return r.fulfill(status=405, body="{}")
        if path == "/admin/session":
            data = {
                "mode": "oidc", "authenticated": True, "csrf": "synthetic-only",
                "email_login": True, "account_type": "email", "google_link_available": True,
                "device_groups": True, "shared_spaces": True, "authorized_clients": True,
                "monthly_usage": True,
            }
        elif path == "/devices":
            data = devices
        elif path == "/device-groups":
            data = {
                "groups": [{"id": GROUP, "name": "Engineering long group " + "X" * 40}],
                "memberships": [
                    {"device_id": v["id"], "group_id": GROUP} for v in devices[:28]
                ],
            }
        elif path == "/account/shared-spaces":
            data = {"spaces": [
                {"id": SPACE, "name": "Development team " + "LongName" * 5, "role": "owner"},
                {"id": MEMBER_SPACE, "name": "Member space", "role": "member"},
            ], "device_sharing_available": True}
        elif path == f"/account/shared-spaces/{SPACE}/members":
            data = {"members": [{"account_id": MEMBER, "email": "long-synthetic-member-" + "ab" * 24 + "@example.invalid"}]}
        elif path == f"/shared-spaces/{SPACE}/device-requests":
            data = {"requests": [
                {"device_id": ids[0], "share_epoch": OFFER, "state": "pending_local_consent"},
                {"device_id": ids[1], "share_epoch": OFFER, "state": "approved"},
            ], "device_sharing_available": True}
        elif path == f"/shared-spaces/{MEMBER_SPACE}/devices":
            data = {"devices": [], "device_sharing_available": True}
        elif path == "/account/clients":
            data = {"clients": clients}
        elif path == "/account/usage":
            data = {
                "used": 8200, "reserved": 2, "limit": 10000, "remaining": 1798,
                "period_start": 1790378400, "resets_at": 1792970400,
                "history": [
                    {"period_start": 1777428000 + n * 2592000, "used": use}
                    for n, use in enumerate([0, 200, 950, 4200, 1100, 8200])
                ],
            }
        else:
            external.append(path)
            return r.fulfill(status=404, content_type="application/json", body="{}")
        return r.fulfill(content_type="application/json", body=json.dumps(data))

    page.route("**/*", route)
    page.on("pageerror", lambda e: errors.append(str(e)))
    return errors, external, writes


def assert_group_block(page, selector):
    block = page.locator(selector)
    expect(block).to_be_visible()
    assert block.evaluate("""e => {
        const style = getComputedStyle(e)
        return parseFloat(style.borderTopLeftRadius) >= 12 &&
            style.borderTopStyle === 'solid' && style.backgroundColor !== 'rgba(0, 0, 0, 0)'
    }"""), selector


def layout(page, name, touch=False):
    result = page.evaluate("""(touch) => {
        const w = document.documentElement.clientWidth;
        const vis = e => !!e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden';
        const nodes = [...document.querySelectorAll('button, input, select, .panel, .device-card, .desktop-popover, .locale-menu, .mobile-brand, .bottom-nav')].filter(vis);
        const bad = nodes.filter(e => {
          const r = e.getBoundingClientRect();
          return r.left < -1 || r.right > w + 1;
        }).map(e => e.id || e.getAttribute('class') || e.textContent?.slice(0, 30));
        const small = touch ? nodes.filter(e => e.matches('button') && !e.closest('[inert]') &&
          (e.getBoundingClientRect().height < 43.5 || e.getBoundingClientRect().width < 39))
          .map(e => e.id || e.getAttribute('class') || e.textContent?.slice(0, 30)) : [];
        const badIcons = [...document.querySelectorAll('svg.aic-icon')].filter(vis).filter(e =>
          e.getAttribute('stroke-width') !== '1.8' || !e.getAttribute('data-icon')
        ).map(e => e.outerHTML.slice(0, 70));
        return {viewport:w, width:document.documentElement.scrollWidth, body:document.body.scrollWidth, bad, small, badIcons};
    }""", touch)
    assert result["width"] <= result["viewport"] + 1, (name, result)
    assert result["body"] <= result["viewport"] + 1, (name, result)
    assert not result["bad"] and not result["small"] and not result["badIcons"], (name, result)



def mobile_chrome(page, label):
    """Verify real layout and scroll geometry; no physical iPhone is implied."""
    if not page.locator('.mobile-shell').is_visible():
        return
    pane=page.locator('.mobile-content')
    def geometry():
        return page.evaluate("""() => {
          const shell=document.querySelector('.mobile-shell'), header=shell.querySelector('.mobile-brand'),
                content=shell.querySelector('.mobile-content'), nav=shell.querySelector('.bottom-nav');
          const rect=e=>{const r=e.getBoundingClientRect();return {top:r.top,bottom:r.bottom,left:r.left,right:r.right,height:r.height}};
          return {header:rect(header),content:rect(content),nav:rect(nav),viewport:innerHeight,width:innerWidth,
                  scrollY:window.scrollY,docHeight:document.scrollingElement.scrollHeight,
                  top:content.scrollTop,extent:content.scrollHeight-content.clientHeight,
                  radius:[getComputedStyle(header).borderRadius,getComputedStyle(nav).borderRadius],
                  position:[getComputedStyle(header).position,getComputedStyle(nav).position],
                  touch:getComputedStyle(content).touchAction};
        }""")
    def verify(g):
        assert abs(g['header']['top']) <= 1 and abs(g['nav']['bottom']-g['viewport']) <= 1, (label,g)
        assert abs(g['header']['bottom']-g['content']['top']) <= 1 and abs(g['content']['bottom']-g['nav']['top']) <= 1, (label,g)
        assert all(abs(g[k]['left'])<=1 and abs(g[k]['right']-g['width'])<=1 for k in ('header','content','nav')), (label,g)
        assert g['radius']==['0px','0px'] and g['position']==['relative','relative'], (label,g)
        assert g['scrollY']==0 and g['docHeight']<=g['viewport']+1 and g['content']['height']>0,(label,g)
    start=geometry();verify(start)
    assert start['extent']>0 and start['top']==0,(label,start)
    assert 'pan-y' in start['touch'] and 'pinch-zoom' not in start['touch'],(label,start)
    assert page.locator('#device-search').evaluate('e=>parseFloat(getComputedStyle(e).fontSize)>=16')
    # Native keyboard focus and trusted browser scrolling both stay inside the
    # middle pane. Test exact last-row and pager reachability.
    pane.evaluate('e=>e.scrollTop=e.scrollHeight')
    end=geometry();verify(end)
    assert end['header']==start['header'] and end['nav']==start['nav'] and abs(end['top']-end['extent'])<=1,(label,start,end)
    assert page.locator('.device-pagination').evaluate("""e=>{const p=e.closest('.mobile-content').getBoundingClientRect(),r=e.getBoundingClientRect();return r.top>=p.top-1&&r.bottom<=p.bottom+1}""")
    # Browser gesture event fallback in Safari; not a claim about physical OS
    # assistive zoom. A real mobile pinch is tested separately on Chromium.
    assert page.evaluate("!document.querySelector('.mobile-content').dispatchEvent(new Event('gesturestart',{bubbles:true,cancelable:true}))")
    page.locator('[data-console-nav=devices]').click()
    expect(page.locator('#device-search')).to_be_visible()
    verify(geometry());assert geometry()['top']==0

def shot(page, prefix, name):
    # Keep artifacts bounded: representative desktop/mobile sizes are enough;
    # all other sizes still run actual geometry and interaction assertions.
    if any(x in prefix for x in ("-1440-", "-390-", "-320-", "-1024-")):
        page.screenshot(path=OUT / f"{prefix}-{name}.png", animations="disabled")


def exercise(browser, width, height, locale, theme, touch=False):
    ctx = browser.new_context(
        viewport={"width": width, "height": height},
        screen={"width": width, "height": height},
        color_scheme=theme, locale=locale, has_touch=touch, is_mobile=touch,
        reduced_motion="reduce",
    )
    page = ctx.new_page()
    errors, external, writes = fixture(page)
    prefix = f"{browser.browser_type.name}-{width}-{locale}-{theme}"
    page.goto(ORIGIN + "/")
    expect(page.locator("#summary-total")).to_have_text("40")
    expect(page.locator(".device-card")).to_have_count(24)
    expect(page.locator(".update-indicator[data-phase=waiting]")).to_be_visible()
    expect(page.locator(".update-indicator[data-phase=busy]")).to_be_visible()
    assert page.locator(".update-indicator[data-phase=waiting]").evaluate(
        "e=>getComputedStyle(e).backgroundColor !== 'rgba(0, 0, 0, 0)'"
    )
    assert page.locator(".update-indicator[data-phase=busy] svg[data-icon=info]").count() == 1
    assert page.locator(".os-icon.windows svg[data-icon=windows]").count() == 12
    assert page.locator(".os-icon.linux svg[data-icon=linux]").count() == 12
    layout(page, prefix + "-devices", touch)
    if width <= 360:
        assert page.locator("#device-group-filter .select-label").evaluate(
            "e => e.scrollWidth <= e.clientWidth + 1"
        ), prefix
    shot(page, prefix, "devices")
    if page.locator(".mobile-shell").is_visible():
        expect(page.locator(".mobile-device .device-identity small").first).not_to_be_visible()
        expect(page.locator(".mobile-device .os-icon[aria-label=Windows]").first).to_be_visible()
        assert_group_block(page, ".mobile-device-filters")
        assert_group_block(page, ".mobile-device-results")
    mobile_chrome(page,prefix)

    # The page's visible filters/open actions must not require locating a hidden
    # hover-only control. Desktop-only menus are keyboard operable and clamped.
    page.locator("#device-search").fill("Fixture node 03")
    expect(page.locator(".device-card")).to_have_count(1)
    menu = page.locator("[data-action=device-menu]")
    menu.focus()
    expect(menu).to_be_focused()
    page.keyboard.press("Enter")
    if page.locator('.desktop-shell').is_visible():
        expect(page.locator(".desktop-popover")).to_be_visible()
        expect(menu).to_have_attribute("aria-expanded", "true")
        expect(page.locator(".desktop-popover button").first).to_be_focused()
        page.keyboard.press("End")
        expect(page.locator(".desktop-popover button.danger-text").last).to_be_focused()
        assert page.locator(".desktop-popover button.danger-text svg[data-icon=unlink]").count() == 1
        layout(page, prefix + "-menu", touch)
        shot(page, prefix, "menu")
        page.keyboard.press("Escape")
        expect(page.locator(".desktop-popover")).to_have_count(0)
        expect(menu).to_be_focused()
        expect(menu).to_have_attribute("aria-expanded", "false")
        if touch:
            # Actual landscape tap must open the desktop menu too. Reproduce
            # the delayed focus-scroll event after it opens without moving
            # the real anchor, then verify a real scroll still dismisses it.
            # A taller coarse-pointer viewport may not scroll with a single
            # filtered result; restore the real list and address the same row.
            page.locator("#device-search").fill("")
            expect(page.locator(".device-card")).to_have_count(24)
            menu=page.locator('[data-device="00000000-0000-4000-8000-000000000003"] [data-action=device-menu]')
            menu.scroll_into_view_if_needed()
            menu.tap()
            expect(page.locator(".desktop-popover")).to_be_visible()
            expect(menu).to_have_attribute("aria-expanded", "true")
            anchor = menu.bounding_box()
            page.evaluate("window.dispatchEvent(new Event('scroll'))")
            expect(page.locator(".desktop-popover")).to_be_visible()
            assert menu.bounding_box() == anchor
            page.evaluate("window.scrollBy(0, window.scrollY > 30 ? -60 : 60)")
            expect(page.locator(".desktop-popover")).to_have_count(0)
            expect(menu).to_have_attribute("aria-expanded", "false")
            assert abs(menu.bounding_box()['y'] - anchor['y']) > 1
    else:
        expect(page.locator("dialog[open]")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)
    page.locator("#device-search").fill("")
    page.locator("[data-status=offline]").focus()
    page.keyboard.press("Enter")
    expect(page.locator("[data-status=offline]")).to_have_attribute("aria-pressed", "true")
    expect(page.locator(".device-card")).to_have_count(24)
    page.locator("[data-status=all]").click()
    page.locator("#device-group-filter").click()
    expect(page.get_by_role("menuitemradio").first).to_be_visible()
    selected=page.locator(".locale-menu [role=menuitemradio][aria-checked=true]")
    expect(selected).to_have_count(1)
    assert selected.evaluate("e=>parseFloat(getComputedStyle(e).fontWeight)>=600 && getComputedStyle(e).backgroundColor!=='rgba(0, 0, 0, 0)'")
    assert page.locator(".locale-menu [role=menuitemradio] svg[data-icon=check]").count() == 0
    shot(page, prefix, "group-selection")
    page.keyboard.press("Escape")

    page.locator("[data-console-nav=spaces]").click()
    expect(page.locator(".device-row")).to_have_count(2)
    expect(page.locator(".member-row")).to_have_count(1)
    layout(page, prefix + "-spaces", touch)
    shot(page, prefix, "spaces")
    if page.locator(".mobile-shell").is_visible():
        expect(page.locator(".space-resource-name small").first).not_to_be_visible()
        expect(page.locator(".space-resource-icon[aria-label=Windows]").first).to_be_visible()
        assert_group_block(page, "#shared-spaces-root .shared-devices-section")
        assert_group_block(page, "#shared-spaces-root .space-members-section")
    page.locator(".space-row-action").first.click()
    page.locator(".space-actions-popover [role=menuitem]").first.click()
    expect(page.locator("dialog[open]")).to_be_visible()
    layout(page, prefix + "-space-confirmation", touch)
    page.keyboard.press("Escape")
    for trigger, action in [
        (".space-picker-more", "rename-space"),
        (".space-picker-more", "delete-space"),
        (".member-remove", "remove-member"),
    ]:
        page.locator(trigger).click()
        page.locator(f".space-actions-popover [data-action={action}]").click()
        expect(page.locator("dialog[open]")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)
    page.locator("#space-select").click()
    page.locator(f"[role=menuitemradio][data-value='{MEMBER_SPACE}']").click()
    expect(page.locator(".member-remove")).to_have_count(0)
    expect(page.locator("#request-share")).to_have_count(0)
    page.locator(".space-picker-more").click()
    page.locator(".space-actions-popover [data-action=leave-space]").click()
    expect(page.locator("dialog[open]")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("dialog[open]")).to_have_count(0)

    page.locator("[data-console-nav=clients]").click()
    expect(page.locator(".client-row")).to_have_count(2)
    assert page.locator("[data-client-tab=connect]").count() == 1
    layout(page, prefix + "-clients", touch)
    shot(page, prefix, "clients")
    if page.locator(".mobile-shell").is_visible():
        assert_group_block(page, "#authorized-client-rows")
    page.locator(".client-actions-trigger").last.click()
    expect(page.locator(".client-revoke")).to_be_visible()
    page.keyboard.press("Escape")
    page.locator("[data-client-tab=connect]").click()
    expect(page.locator("#connector-panel")).to_be_visible()
    layout(page, prefix + "-connect", touch)
    shot(page, prefix, "connect")
    if page.locator(".mobile-shell").is_visible():
        assert_group_block(page, ".connector-workbench .mobile-client-picker")
        assert_group_block(page, ".connector-workbench .client-guide-panel")
    page.locator("#mobile-client-choice").select_option("claude") if page.locator(".mobile-shell").is_visible() else page.locator("[data-client-guide=claude]").click()
    expect(page.locator("#copy-client-prompt svg[data-icon=copy]")).to_be_visible()
    layout(page, prefix + "-prompt", touch)
    shot(page, prefix, "copy-fields")

    page.locator("[data-console-nav=usage]").click()
    expect(page.locator("#usage-used")).to_have_text("8,200")
    expect(page.locator(".usage-bar")).to_have_count(6)
    layout(page, prefix + "-usage", touch)
    shot(page, prefix, "usage")

    page.locator("[data-console-nav=account]").click()
    expect(page.locator(".account-panel")).to_be_visible()
    expect(page.locator(".setting-symbol svg[data-icon=globe]")).to_be_visible()
    layout(page, prefix + "-account", touch)
    shot(page, prefix, "account")
    assert not errors and not external and not writes, (prefix, errors, external, writes)
    print("PASS console visual consistency", prefix, flush=True)
    ctx.close()

def consent_visual(browser, width, height, locale, theme, touch):
    """Use the actual consent template and embedded stylesheet, with synthetic
    controls matching the real browser-decision form tested over HTTPS."""
    zh = locale == "zh-CN"
    label = "客户端别名（选填）" if zh else "Client alias (optional)"
    duration = "授权有效期（天）" if zh else "Authorization duration (days)"
    controls = f'<form method="post" action="/authorize/browser-decision"><input type="hidden" name="consent_id" value="synthetic"><label for="client-alias">{label}</label><input id="client-alias" name="client_alias" type="text" maxlength="80" autocomplete="off"><label for="grant-days">{duration}</label><input id="grant-days" name="grant_days" type="number" min="1" max="90" value="30" required><div class="actions"><button name="decision" value="deny" class="secondary">{"拒绝" if zh else "Deny"}</button><button name="decision" value="allow" class="primary">{"授权" if zh else "Authorize"}</button></div></form>'
    values = {"LANG":locale,"TITLE":"Authorize","ICON":(ROOT/"assets/ai-commander.svg").read_text(),
              "BADGE":"Authorization","HEADING":"Connect AI assistant","LEAD":"Review requested access",
              "APPLICATION":"Application","CLIENT":"Synthetic OAuth client","RESOURCE_LABEL":"Resource",
              "RESOURCE":ORIGIN+"/mcp","REDIRECT_LABEL":"Return to","REDIRECT":"https://fixture.invalid/"+("callback"*8),
              "PERMISSION_LABEL":"Permission","PERMISSION":"Use authorized remote tools","CONTROLS":controls,
              "EXPIRY":"This one-time request expires in five minutes."}
    html=(ROOT/"web/consent.html").read_text()
    for key,value in values.items(): html=html.replace("{{"+key+"}}",value)
    context=browser.new_context(locale=locale,color_scheme=theme,viewport={"width":width,"height":height},
                                is_mobile=touch,has_touch=touch)
    page=context.new_page()
    def route(req):
        if req.request.url==ORIGIN+"/consent":
            return req.fulfill(content_type="text/html",body=html,headers={"Content-Security-Policy":"default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'"})
        if req.request.url==ORIGIN+"/assets/consent.css":
            return req.fulfill(content_type="text/css",body=(ROOT/"web/consent.css").read_text())
        return req.abort()
    page.route("**/*", route)
    page.goto(ORIGIN+"/consent")
    alias=page.get_by_label(label);days=page.get_by_label(duration)
    expect(alias).to_be_visible();expect(days).to_have_value("30")
    assert alias.get_attribute("required") is None
    alias.fill("Synthetic alias")
    expect(alias).to_have_value("Synthetic alias")
    page.keyboard.press("Tab")
    expect(days).to_be_focused()
    assert days.evaluate("e=>getComputedStyle(e).boxShadow.includes('inset') && getComputedStyle(e).outlineStyle==='none'")
    assert alias.bounding_box()["width"]==days.bounding_box()["width"]
    if touch: assert alias.bounding_box()["height"]>=44 and days.bounding_box()["height"]>=44
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
    assert page.locator("button.primary").evaluate("e=>getComputedStyle(e).backgroundColor") in ("rgb(0, 85, 217)","rgb(138, 185, 255)")
    prefix=f"consent-{locale}-{theme}-{width}"
    shot(page,prefix,"alias")
    print("PASS OAuth consent optional alias visual",prefix,flush=True)
    context.close()


if __name__ == "__main__":
    engine = sys.argv[1]
    with sync_playwright() as p:
        b = launch(getattr(p, engine))
        matrix = [
            (1920, 1080, "zh-CN", "light", False),
            (1440, 900, "en", "light", False),
            (1440, 900, "zh-CN", "dark", False),
            (1180, 820, "zh-CN", "light", False),
            (1024, 768, "en", "dark", False),
            (768, 1024, "zh-CN", "light", False),
            (844, 680, "en", "dark", True),
            (844, 390, "en", "dark", True),
            (430, 932, "en", "dark", True),
            (390, 844, "zh-CN", "light", True),
            (320, 640, "en", "dark", True),
        ]
        for width, height, locale, theme, touch in matrix:
            exercise(b, width, height, locale, theme, touch)
        for width,height,locale,theme,touch in [
            (1440,900,"en","light",False), (1440,900,"zh-CN","dark",False),
            (390,844,"zh-CN","light",True),(320,640,"en","dark",True),
        ]:
            consent_visual(b,width,height,locale,theme,touch)
        b.close()
