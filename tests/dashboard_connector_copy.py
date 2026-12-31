"""Actual browser connector clarity and copy, synthetic origins only."""
from pathlib import Path
import json
import sys
from dashboard_browser_runtime import launch,engines as test_engines
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
ASSETS={
    "/":("text/html",(ROOT/"web/index.html").read_text()),
    "/assets/dashboard.css":("text/css",(ROOT/"web/dashboard.css").read_text()),
    "/assets/dashboard.js":("text/javascript",(ROOT/"web/dashboard.js").read_text()),
    "/assets/theme-init.js":("text/javascript",(ROOT/"web/theme-init.js").read_text()),
    "/assets/commander-icon.svg":("image/svg+xml",(ROOT/"assets/ai-commander.svg").read_text()),
}

def check(browser,engine,origin,local,width,locale):
    touch=width<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,viewport={"width":width,"height":844},is_mobile=touch,has_touch=touch)
    page=context.new_page();errors=[];requests=[]
    refresh={"hold":False,"pending":[],"rows":[]}
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.add_init_script("""Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{if(window.__clipboardFail)throw Error("fixture clipboard denied");window.__connectorCopied=value}}});""")
    def route(r):
        q=r.request
        assert q.url.startswith(origin+"/"),q.url
        path=q.url[len(origin):];requests.append((q.method,path))
        assert q.method=="GET",(q.method,path)
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(content_type=mime,body=body,headers=headers)
        elif path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps({"mode":"oidc","authenticated":True,"csrf":"fixture-only","mock":False}))
        elif path=="/devices":
            assert q.method=="GET" and q.headers.get("x-aic-csrf")=="fixture-only"
            if refresh["hold"]:
                refresh["pending"].append(r);return
            r.fulfill(content_type="application/json",body=json.dumps(refresh["rows"]))
        else:raise AssertionError(("unexpected",path))
    page.route("**/*",route)
    page.goto(origin+"/");expect(page.locator("#app")).to_be_visible()
    page.locator('[data-console-nav="clients"]').click()
    endpoint=page.locator("#endpoint")
    expect(endpoint).to_have_value(origin+"/mcp")
    assert endpoint.evaluate("e=>e.readOnly")
    note=page.locator("#endpoint-notice")
    if local:
        expect(note).to_have_text("当前预览使用本地回环地址，未启用公网部署。" if zh else "This preview uses a loopback address. Public deployment is not enabled.")
        expect(endpoint).to_have_attribute("aria-describedby","endpoint-notice")
    else:
        assert note.count()==0 and endpoint.get_attribute("aria-describedby") is None
        card=page.locator("#connector-panel").inner_text()
        assert "添加远程 MCP 连接器时，复制此地址。" not in card
        assert "Copy this URL when adding a remote MCP connector." not in card
    copy=page.locator("#copy-endpoint")
    expect(copy).to_have_text("复制" if zh else "Copy")
    if touch:copy.tap()
    else:copy.click()
    expect(copy).to_have_text("已复制" if zh else "Copied")
    expect(copy.locator('span[aria-live="polite"]')).to_have_text("已复制" if zh else "Copied")
    assert page.locator("#message").text_content()==""
    assert page.evaluate("window.__connectorCopied")==origin+"/mcp"
    def choose_client(client):
        if width<768: page.locator('#mobile-client-choice').select_option(client)
        else: page.locator(f'[data-client-guide={client}]').click()
    assert page.locator('[data-client-guide]').count()==10
    expect(page.locator('[data-client-guide=chatgpt]')).to_have_attribute('aria-pressed','true')
    assert page.locator('#copy-client-prompt').count()==0
    for manual,link in [('gemini','https://gemini.google.com/apps'),('claude-web','https://claude.ai/settings/connectors')]:
        choose_client(manual)
        assert page.locator('#copy-client-prompt').count()==0
        expect(page.locator('.client-guide-top a')).to_have_attribute('href',link)
    choose_client('chatgpt')
    assert page.locator('.client-group').count()==2
    for client,command in [('claude','claude mcp add'),('opencode','opencode mcp add'),('antigravity','agy mcp add'),('codex','codex mcp add'),('gemini-cli','gemini mcp add'),('workbuddy','streamableHttp')]:
        selected=page.locator(f'[data-client-guide={client}]');choose_client(client)
        expect(selected).to_have_attribute('aria-pressed','true')
        prompt=page.locator('#copy-client-prompt');prompt.tap() if touch else prompt.click()
        expect(prompt).to_have_text('已复制' if zh else 'Copied')
        payload=page.evaluate('window.__connectorCopied')
        assert origin+'/mcp' in payload and command in payload and 'list_devices' in payload and 'mcp:access' in payload
        direct=page.locator('#copy-client-command');direct.tap() if touch else direct.click()
        expect(direct).to_have_text('已复制' if zh else 'Copied')
        assert command in page.evaluate('window.__connectorCopied')
        assert page.evaluate('window.__connectorCopied')==page.locator('.guide-command-box pre').text_content()
        assert page.evaluate('''() => {
            const command=getComputedStyle(document.querySelector('.guide-command-box'));
            const address=getComputedStyle(document.querySelector('.endpoint-field'));
            return ['backgroundImage','backgroundColor','borderColor','borderRadius','padding','gap'].every(k=>command[k]===address[k]);
        }''')
        assert page.evaluate('document.documentElement.scrollWidth<=document.documentElement.clientWidth+1')
    other=page.locator('[data-client-guide=other]');choose_client('other')
    assert page.locator('#copy-client-command').count()==0
    expect(page.locator('#copy-client-prompt')).to_have_text('复制接入提示词' if zh else 'Copy setup prompt')
    page.evaluate("window.__clipboardFail=true")
    prompt=page.locator('#copy-client-prompt');prompt.tap() if touch else prompt.click()
    expect(page.locator('#manual-client-prompt')).to_be_visible()
    assert origin+'/mcp' in page.locator('#manual-client-prompt').input_value()
    page.evaluate("window.__clipboardFail=false")
    prompt.tap() if touch else prompt.click()
    expect(page.locator('#manual-client-prompt')).to_have_count(0)
    assert page.locator('#message').text_content()==""
    choose_client('chatgpt')
    trigger=page.locator("#language-trigger")
    if touch:trigger.tap()
    else:trigger.click()
    choice=page.locator("#lang-en" if zh else "#lang-zh")
    if touch:choice.tap()
    else:choice.click()
    expect(copy).to_have_text("Copy" if zh else "复制",timeout=3500)
    expect(endpoint).to_have_value(origin+"/mcp")
    if local:
        expect(note).to_have_text("This preview uses a loopback address. Public deployment is not enabled." if zh else "当前预览使用本地回环地址，未启用公网部署。")
    else:assert note.count()==0
    page.locator('[data-console-nav="devices"]').click();page.locator("#add-device").click()
    # The install button has the same inline success treatment, with exact commands.
    for platform,command in [
        ("linux","curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"),
        ("windows","irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"),
    ]:
        tab=page.locator("#install-"+platform)
        if touch:tab.tap()
        else:tab.click()
        button=page.locator("#copy-install")
        if touch:button.tap()
        else:button.click()
        expect(button).to_have_text("Copied" if zh else "已复制")
        assert page.evaluate("window.__connectorCopied")==command
        assert page.locator("#message").text_content()==""
    page.locator("dialog button[aria-label=\""+("Close" if zh else "关闭")+"\"]").click()
    if not local:
        # Manual refresh is an actual same-origin GET. Keep its response pending
        # long enough to observe the button's loading state, then show new data.
        refresh["hold"]=True
        reload=page.locator("#reload")
        with page.expect_request(origin+"/devices"):
            if touch:reload.tap()
            else:reload.click()
        expect(reload).to_be_disabled()
        expect(reload).to_have_attribute("aria-busy","true")
        expect(reload.locator("svg")).to_have_css("animation-name","spin")
        assert refresh["pending"]
        refresh["rows"]=[{"device_name":"Fixture refreshed","id":"fixture-1","status":"online","platform":"windows"},{"device_name":"Fixture Linux","id":"fixture-2","status":"offline","platform":"linux"},{"device_name":"Windows name only","id":"fixture-3","status":"offline"}]
        refresh["hold"]=False
        for pending in refresh["pending"]:pending.fulfill(content_type="application/json",body=json.dumps(refresh["rows"]))
        refresh["pending"].clear()
        expect(page.locator("[data-device]")).to_have_count(3)
        expect(page.locator(".row-name").first).to_have_text("Fixture refreshed")
        expect(page.locator("[data-device]").nth(0).get_by_role("img",name="Windows",exact=True)).to_be_visible()
        expect(page.locator("[data-device]").nth(1).get_by_role("img",name="Linux",exact=True)).to_be_visible()
        assert page.locator("[data-device]").nth(2).get_by_role("img").count()==0
        assert page.locator("[data-device]").nth(2).locator(".os-icon svg").get_attribute("aria-hidden")=="true"
        # Both places use the exact same platform glyphs; no name inference.
        glyphs={platform:page.locator("[data-device]").nth(i).locator(".os-icon svg path").evaluate_all("nodes=>nodes.map(n=>n.getAttribute('d'))") for i,platform in [(0,"windows"),(1,"linux")] }
        page.locator("#add-device").click()
        for platform,row_paths in glyphs.items():
            tab_paths=page.locator("#install-"+platform+" svg path").evaluate_all("nodes=>nodes.map(n=>n.getAttribute('d'))")
            assert row_paths==tab_paths and row_paths,(platform,row_paths,tab_paths)
        page.locator("dialog button[aria-label=\""+("Close" if zh else "关闭")+"\"]").click()
        expect(reload).to_be_enabled()
        expect(reload).to_have_attribute("aria-busy","false")
        assert page.locator("#message").text_content()==""
        # Failure restores the control and still reports the safe actual status.
        refresh["hold"]=True
        with page.expect_request(origin+"/devices"):
            if touch:reload.tap()
            else:reload.click()
        expect(reload).to_be_disabled()
        refresh["hold"]=False
        for pending in refresh["pending"]:pending.fulfill(status=503,content_type="application/json",body='{"error":"fixture-private"}')
        refresh["pending"].clear()
        expect(reload).to_be_enabled()
        expect(page.locator("#message")).to_contain_text("503")
        assert "fixture-private" not in page.locator("#message").inner_text()
        # Necessary status stays near the top, centered in the redesigned
        # shell, fully inside the viewport and unable to intercept input.
        if width==320:
            page.evaluate("""() => {
              const nodes=[...document.querySelectorAll('.resource-masthead,.resource-masthead *, .mobile-brand,.mobile-brand *, #message')]
              const sizes=nodes.map(n=>parseFloat(getComputedStyle(n).fontSize))
              nodes.forEach((n,i)=>{if(Number.isFinite(sizes[i]))n.style.fontSize=sizes[i]*2+'px'})
            }""")
        for measure in range(30):
            toast=page.evaluate("""() => {
          const m=document.getElementById('message'),b=m.getBoundingClientRect()
          const header=document.querySelector('.mobile-brand,.resource-masthead').getBoundingClientRect()
          return {top:b.top,bottom:b.bottom,left:b.left,right:b.right,header:header.bottom,v:document.documentElement.clientWidth,
            pointer:getComputedStyle(m).pointerEvents}
        }""")
            if 0<=toast["top"]<=144 and toast["bottom"]<=page.viewport_size["height"] and abs(toast["left"]+toast["right"]-toast["v"])<4:break
            page.wait_for_timeout(50)
        assert 0<=toast["top"]<=144 and toast["bottom"]<=page.viewport_size["height"],toast
        assert page.evaluate("document.documentElement.scrollWidth<=document.documentElement.clientWidth+1"),toast
        assert toast["left"]>=-1 and toast["right"]<=toast["v"]+1 and toast["pointer"]=="none",toast
        assert abs((toast["left"]+toast["right"])-toast["v"])<4,toast
        expect(page.locator("#message")).to_have_attribute("aria-atomic","true")
        if width==320:
            page.evaluate("() => {for(const n of document.querySelectorAll('.resource-masthead,.resource-masthead *, .mobile-brand,.mobile-brand *, #message'))n.style.fontSize=''}")
        page.locator('[data-console-nav="clients"]').click()
        # A denied clipboard still shows the actionable error, not success.
        page.evaluate("window.__clipboardFail=true")
        expect(copy).to_have_text("Copy" if zh else "复制",timeout=3500)
        if touch:copy.tap()
        else:copy.click()
        expect(page.locator("#message")).to_have_text("Copy the URL from the field" if zh else "复制失败，请手动复制地址")
        expect(copy).to_have_text("Copy" if zh else "复制")
        page.evaluate("window.__clipboardFail=false")
        if touch:copy.tap()
        else:copy.click()
        expect(copy).to_have_text("Copied" if zh else "已复制")
        assert page.locator("#message").text_content()==""
    layout=page.evaluate("""() => {
      const v=document.documentElement.clientWidth;
      return {v,width:document.documentElement.scrollWidth,bad:[...document.querySelectorAll('#connector-panel,#endpoint,#copy-endpoint')].filter(e=>e.getClientRects().length).filter(e=>{const b=e.getBoundingClientRect();return b.left<-1||b.right>v+1}).map(e=>e.id||e.className)};
    }""")
    assert layout["width"]<=layout["v"]+1 and not layout["bad"],layout
    assert not errors,errors
    print("PASS exact connector/copy/locale/width",engine,width,locale,"loopback" if local else "public",flush=True)
    context.close()

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=launch(getattr(p,engine))
    for width in (320,390,1440):
        for locale in ("en","zh-CN"):check(browser,engine,"https://dashboard.test",False,width,locale)
    for locale in ("en","zh-CN"):check(browser,engine,"http://127.0.0.1:8123",True,390,locale)
    browser.close()
