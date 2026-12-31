"""Real browser dashboard validation without native required-field bubbles."""
from pathlib import Path
import json
import sys
from dashboard_browser_runtime import launch,engines as test_engines
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
ORIGIN="https://dashboard.test"
ASSETS={
    "/":("text/html",(ROOT/"web/index.html").read_text()),
    "/assets/dashboard.css":("text/css",(ROOT/"web/dashboard.css").read_text()),
    "/assets/dashboard.js":("text/javascript",(ROOT/"web/dashboard.js").read_text()),
    "/assets/theme-init.js":("text/javascript",(ROOT/"web/theme-init.js").read_text()),
    "/assets/commander-icon.svg":("image/svg+xml",(ROOT/"assets/ai-commander.svg").read_text()),
}
CODE="ABCDEF123456"
def fixture(page,local,email_auth=False):
    calls=[];errors=[];state={"device_error":False}
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.add_init_script("window.__nativeInvalid=0;document.addEventListener('invalid',()=>window.__nativeInvalid++,true)")
    def route(r):
        q=r.request
        assert q.url.startswith(ORIGIN+"/"),q.url
        path=q.url[len(ORIGIN):]
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(content_type=mime,body=body,headers=headers);return
        if path=="/admin/session":
            data={"mode":"local","authenticated":False} if local else {"mode":"oidc","authenticated":not email_auth,"csrf":"fixture-csrf","mock":False}
            if email_auth:data.update(email_login=True,account_registration=True)
        elif path=="/devices":
            if local:assert q.headers.get("authorization")=="Bearer fixture-owner"
            calls.append(("devices",q.method))
            if state["device_error"]:
                r.fulfill(status=503,content_type="application/json",body='{"error":"fixture-private"}');return
            data=[]
        elif path=="/device/verify":
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf"
            body=q.post_data_json;calls.append(("verify",body))
            if body["user_code"]=="BADBADBADBAD":
                r.fulfill(status=400,content_type="application/json",body='{"error":"fixture-private"}');return
            data={"device_name":"Fixture device","user_code":body["user_code"]}
        else:raise AssertionError(("unexpected",path))
        r.fulfill(content_type="application/json",body=json.dumps(data))
    page.route("**/*",route)
    return calls,errors,state

def check_hidden_error(page,field,id_,text):
    expect(field).to_have_attribute("aria-invalid","true")
    expect(field).to_have_attribute("aria-describedby",id_)
    expect(field).to_be_focused()
    expect(page.locator("#message")).to_have_text(text)
    error=page.locator("#"+id_)
    expect(error).to_have_text(text)
    box=error.bounding_box()
    assert box and box["width"]>0 and box["height"]>0,box
    assert page.evaluate("window.__nativeInvalid")==0
    assert page.locator("#message").evaluate("e=>getComputedStyle(e).position")=="fixed"

def test_pair(browser,engine,width,locale,scheme):
    touch=width<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":width,"height":844},is_mobile=touch,has_touch=touch)
    page=context.new_page();calls,errors,state=fixture(page,False)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible();page.locator('#add-device').click()
    (page.locator("#pair-open").tap() if touch else page.locator("#pair-open").click())
    field=page.locator("#pair-code");button=page.locator("#pair-form button")
    assert page.locator("#pair-form").evaluate("e=>e.noValidate")
    assert field.evaluate("e=>e.required")
    def submit():
        if touch:button.tap()
        else:button.click()
    for value,empty in [("",True),("123",False),("GGGGGGGGGGGG",False),("123456789ABCD",False)]:
        field.fill(value);submit()
        text=("请输入验证码。" if zh else "Enter the verification code.") if empty else ("请输入 12 位验证码（0–9、A–F）。" if zh else "Use the 12-character code (0–9, A–F).")
        check_hidden_error(page,field,"pair-code-error",text)
        expect(page.locator("#message")).to_be_visible()
        assert page.locator("#message").evaluate("e => e.matches(':popover-open') && !!e.closest('dialog[open]')")
        hidden=page.locator("#pair-code-error").bounding_box()
        assert hidden["width"] <= 1 and hidden["height"] <= 1,hidden
        notice=page.locator("#message").bounding_box();title=page.locator("dialog .modal-head").bounding_box()
        assert notice["y"] >= 0 and notice["y"] < 32 and notice["y"]+notice["height"] < title["y"],(notice,title)
        assert abs(notice["x"] + notice["width"]/2 - width/2) <= 2,notice
        assert page.locator("#message").count()==1
        assert page.locator(".global-notice-text").evaluate("e=>{const b=e.getBoundingClientRect();return e.contains(document.elementFromPoint(b.x+b.width/2,b.y+b.height/2))}")
        assert field.get_attribute("aria-invalid")=="true"
        assert page.evaluate("window.__nativeInvalid")==0
        assert not [x for x in calls if x[0]=="verify"]
    field.fill("BADBADBADBAD")
    assert field.get_attribute("aria-invalid")=="false"
    assert field.get_attribute("aria-describedby") is None
    assert page.locator("#message").text_content()==""
    submit();expect(page.locator("#message")).to_contain_text("400")
    assert "fixture-private" not in page.locator("#message").inner_text()
    field.fill(" abcdef123456 ");submit()
    expect(page.locator("#pair-confirm")).to_be_visible()
    expect(page.locator("#pair-name")).to_have_text("Fixture device")
    assert [x[1] for x in calls if x[0]=="verify"]==[{"user_code":"BADBADBADBAD"},{"user_code":CODE}]
    assert not errors,errors
    context.close()
    print("PASS app-owned empty/malformed/valid and server rejection",engine,width,locale,scheme,flush=True)

def test_local(browser,engine,locale):
    zh=locale=="zh-CN";context=browser.new_context(locale=locale,viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
    page=context.new_page();calls,errors,state=fixture(page,True)
    page.goto(ORIGIN+"/");expect(page.locator("#local-auth")).to_be_visible()
    field=page.locator("#credential");button=page.locator('#signin-form [type="submit"]')
    assert page.locator("#signin-form").evaluate("e=>e.noValidate") and field.evaluate("e=>e.required")
    field.fill("");button.tap()
    check_hidden_error(page,field,"credential-error","请输入凭据" if zh else "Enter your credential")
    assert not calls
    field.fill("   ");button.tap()
    check_hidden_error(page,field,"credential-error","请输入凭据" if zh else "Enter your credential")
    assert not calls
    field.fill("fixture-owner")
    assert field.get_attribute("aria-invalid")=="false" and field.get_attribute("aria-describedby") is None
    assert page.locator("#message").text_content()==""
    button.tap();expect(page.locator("#app")).to_be_visible()
    assert calls==[("devices","GET")]
    assert not errors,errors
    context.close()
    print("PASS local credential validation and exact authentication",engine,locale,flush=True)

def test_email(browser,engine,width,locale,scheme):
    touch=width<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":width,"height":844},is_mobile=touch,has_touch=touch)
    page=context.new_page();calls,errors,state=fixture(page,False,True)
    page.goto(ORIGIN+"/");field=page.locator("#account-email")
    expect(field).to_be_visible()
    field.fill("not-an-email")
    button=page.locator(".email-submit")
    before=page.locator(".auth-card").bounding_box()
    button.tap() if touch else button.click()
    check_hidden_error(page,field,"email-auth-error","请输入有效的电子邮箱地址。" if zh else "Enter a valid email address.")
    notice=page.locator("#message");expect(notice).to_be_visible()
    box=notice.bounding_box()
    assert 0<=box["y"]<32 and abs(box["x"]+box["width"]/2-width/2)<2,box
    assert before==page.locator(".auth-card").bounding_box()
    assert notice.count()==1 and notice.evaluate("e=>e.matches(':popover-open') && !e.closest('dialog')")
    notice.get_by_role("button").tap() if touch else notice.get_by_role("button").click()
    expect(notice).to_be_hidden()
    assert not calls and not errors,(calls,errors)
    context.close()
    print("PASS global top email validation and dismiss without layout shift",engine,width,locale,scheme,flush=True)

def test_focus_and_queue(browser,engine,scheme):
    context=browser.new_context(viewport={"width":1440,"height":844},color_scheme=scheme)
    page=context.new_page();calls,errors,state=fixture(page,False)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    style_probe="e=>({visible:e.matches(':focus-visible'),shadow:getComputedStyle(e).boxShadow,outline:getComputedStyle(e).outlineStyle,radius:parseFloat(getComputedStyle(e).borderRadius)})"
    # Sidebar and tab: pointer has no focus ring; keyboard has a rounded
    # contrasting inset highlight, distinct from normal selected state.
    for selector in ('[data-console-nav=devices]','[data-status=online]'):
        ele=page.locator(selector)
        ele.click()
        # Safari/WebKit does not necessarily focus a button after pointer
        # activation. Test the pointer style without requiring that behavior,
        # then use real keyboard navigation to reach the exact same control.
        pointer=ele.evaluate(style_probe)
        assert pointer["visible"] is False,pointer
        for _ in range(80):
            page.keyboard.press("Tab")
            if ele.evaluate("e=>document.activeElement===e"):
                break
        expect(ele).to_be_focused()
        keys=ele.evaluate(style_probe)
        assert keys["visible"] and keys["shadow"]!=pointer["shadow"] and "inset" in keys["shadow"] and keys["outline"]=="none" and keys["radius"]>=6,(selector,pointer,keys)
    page.locator('[data-console-nav=devices]').click()
    page.locator("#add-device").click()
    page.locator("#pair-open").click()
    field=page.locator("#pair-code");button=page.locator("#pair-form button")
    field.fill("invalid")
    title=page.locator("dialog .modal-head");before=title.bounding_box()
    button.click()
    notice=page.locator("#message")
    expect(notice).to_contain_text("Use the 12-character code")
    expect(notice).to_be_visible()
    assert title.bounding_box()==before
    # A concurrent polling failure is held in the queue while the validation
    # error stays readable. Dismiss the first notice from the modal top layer.
    state["device_error"]=True
    with page.expect_response(lambda r:r.url==ORIGIN+"/devices" and r.status==503,timeout=8000):
        pass
    page.wait_for_timeout(100)
    expect(notice).to_contain_text("Use the 12-character code")
    notice.get_by_role("button").click()
    expect(notice).to_contain_text("503")
    expect(page.locator("dialog[open]")).to_be_visible()
    assert notice.count()==1
    state["device_error"]=False
    notice.get_by_role("button").click()
    expect(notice).to_be_hidden()
    assert title.bounding_box()==before
    # Repeated field errors never produce duplicate visible nodes.
    button.click();expect(notice).to_have_text("Use the 12-character code (0–9, A–F).")
    button.click();expect(notice).to_have_text("Use the 12-character code (0–9, A–F).")
    notice.get_by_role("button").click();expect(notice).to_be_hidden()
    assert field.get_attribute("aria-invalid")=="true"
    assert not errors,errors
    context.close()
    print("PASS pointer versus keyboard focus, modal layering and notification queue",engine,scheme,flush=True)

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=launch(getattr(p,engine))
    for width,locale,scheme in [(320,"en","light"),(320,"zh-CN","dark"),(390,"en","dark"),(390,"zh-CN","light"),(1440,"en","light"),(1440,"zh-CN","dark")]:
        test_pair(browser,engine,width,locale,scheme)
        test_email(browser,engine,width,locale,scheme)
    for locale in ("en","zh-CN"):test_local(browser,engine,locale)
    for scheme in ('light','dark'):test_focus_and_queue(browser,engine,scheme)
    browser.close()
