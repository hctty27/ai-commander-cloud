"""Actual browser confirmation dialogs; synthetic devices only, no external network."""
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
OUT=Path("device-dialog-preview");OUT.mkdir(exist_ok=True)
NAME='Fixture <img src=x onerror=alert(1)> & workstation'
class Fixture:
    def __init__(self,page):
        self.devices=[{"device_name":NAME,"id":"fixture-1","status":"online"},{"device_name":"Fixture offline","id":"fixture-2","status":"offline"}]
        self.calls=[];self.pending={};self.errors=[];self.native=[]
        page.on("pageerror",lambda e:self.errors.append(str(e)))
        page.on("dialog",lambda d:(self.native.append(d.message),d.dismiss()))
        page.route("**/*",self.route)
    def route(self,r):
        q=r.request
        assert q.url.startswith(ORIGIN+"/"),q.url
        path=q.url[len(ORIGIN):]
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(content_type=mime,body=body,headers=headers)
        elif path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps({"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False}))
        elif path=="/devices":
            r.fulfill(content_type="application/json",body=json.dumps(self.devices))
        elif path=="/device/rename":
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf"
            self.calls.append((path,q.post_data_json))
            data=q.post_data_json
            row=next(d for d in self.devices if d["id"]==data["device_id"])
            if data["alias"]=="Fixture offline":
                r.fulfill(status=409,content_type="application/json",body='{"error":"device name already in use"}')
                return
            original=row.get("original_device_name",row["device_name"])
            if data["alias"] is None:
                row["device_name"]=original
                row.pop("device_alias",None);row.pop("original_device_name",None)
            else:
                row.update(device_name=data["alias"],device_alias=data["alias"],original_device_name=original)
            r.fulfill(content_type="application/json",body=json.dumps({"renamed":True,"device_id":data["device_id"]}))
        elif path in ("/device/disconnect","/device/revoke"):
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf"
            assert "authorization" not in q.headers
            self.calls.append((path,q.post_data_json))
            assert path not in self.pending,"duplicate in-flight action"
            self.pending[path]=r
        else:raise AssertionError(("unexpected request",path))
    def release(self,path,success=True):
        assert path in self.pending,(path,self.calls)
        r=self.pending.pop(path)
        if not success:
            r.fulfill(status=403,content_type="application/json",body='{"error":"fixture-private"}')
            return
        if path=="/device/disconnect":self.devices[0]["status"]="offline"
        else:self.devices.pop(1)
        r.fulfill(content_type="application/json",body='{"isError":false}')

def act(locator,touch):
    if touch:locator.tap()
    else:locator.click()
def check_dialog(page,title,description,scheme,w):
    dialog=page.get_by_role("alertdialog",name=title,exact=True)
    expect(dialog).to_be_visible()
    assert dialog.locator("p").text_content()==description
    assert not dialog.locator("img").count()
    cancel=page.locator("#device-action-cancel")
    expect(cancel).to_be_focused(timeout=3000)
    bounds=dialog.bounding_box()
    assert bounds["x"]>=0 and bounds["x"]+bounds["width"]<=w+1,(w,bounds)
    assert dialog.evaluate("e=>getComputedStyle(e).backgroundColor")==("rgb(24, 28, 33)" if scheme=="dark" else "rgb(255, 255, 255)")
    return dialog

def duplicate_press(page,button,touch):
    expect(button).to_be_disabled()
    bounds=button.bounding_box()
    x=bounds["x"]+bounds["width"]/2;y=bounds["y"]+bounds["height"]/2
    if touch:page.touchscreen.tap(x,y)
    else:page.mouse.click(x,y)

def check(browser,engine,w,locale,scheme):
    touch=w<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":w,"height":844},has_touch=touch,is_mobile=touch)
    page=context.new_page();f=Fixture(page)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    row=page.locator(".row").nth(0)
    expect(row.locator(".row-id")).to_have_count(0)
    act(row.locator(".device-menu summary"),touch)
    disconnect=row.get_by_role("button",name="断开连接" if zh else "Disconnect",exact=True)
    act(disconnect,touch)
    dialog=check_dialog(page,"断开设备连接" if zh else "Disconnect device",("确定停止对 "+NAME+" 的远程访问？正在运行的任务将被中断。") if zh else ("Stop remote access to "+NAME+"? Running tasks will be interrupted."),scheme,w)
    assert not f.calls
    if not touch:
        page.keyboard.press("Tab")
        expect(page.locator("#device-action-confirm")).to_be_focused()
        page.keyboard.press("Tab")
        expect(page.locator("#device-action-cancel")).to_be_focused()
        page.keyboard.press("Escape")
    else:act(page.locator("#device-action-cancel"),True)
    expect(dialog).to_be_hidden()
    expect(disconnect).to_be_focused(timeout=3000)
    assert not f.calls,"cancel sent an action"
    act(disconnect,touch)
    dialog=check_dialog(page,"断开设备连接" if zh else "Disconnect device",("确定停止对 "+NAME+" 的远程访问？正在运行的任务将被中断。") if zh else ("Stop remote access to "+NAME+"? Running tasks will be interrupted."),scheme,w)
    confirm=page.locator("#device-action-confirm")
    with page.expect_request(ORIGIN+"/device/disconnect"):
        act(confirm,touch)
    page.wait_for_timeout(150)
    duplicate_press(page,confirm,touch)
    assert f.calls==[("/device/disconnect",{"device_id":"fixture-1"})]
    f.release("/device/disconnect")
    expect(dialog).to_be_hidden()
    expect(disconnect).to_be_hidden()
    expect(row.locator(".device-menu[open]")).to_have_count(0)
    expect(page.locator("#reload")).to_be_focused(timeout=3000)
    act(page.locator(".row").nth(1).locator(".device-menu summary"),touch)
    revoke=page.locator(".row").nth(1).get_by_role("button",name="撤销授权" if zh else "Revoke",exact=True)
    act(revoke,touch)
    desc="确定撤销 Fixture offline 的访问权限？此设备需要重新配对。" if zh else "Revoke access for Fixture offline? A new pairing will be required."
    dialog=check_dialog(page,"撤销设备授权" if zh else "Revoke device access",desc,scheme,w)
    page.screenshot(path=OUT/f"{engine}-{w}-{locale}-{scheme}-revoke.png")
    act(page.locator("#device-action-cancel"),touch)
    expect(dialog).to_be_hidden()
    expect(revoke).to_be_focused(timeout=3000)
    assert len(f.calls)==1
    act(revoke,touch);check_dialog(page,"撤销设备授权" if zh else "Revoke device access",desc,scheme,w)
    with page.expect_request(ORIGIN+"/device/revoke"):
        act(confirm,touch)
    page.wait_for_timeout(150);duplicate_press(page,confirm,touch)
    assert f.calls[-1]==("/device/revoke",{"device_id":"fixture-2"}) and len(f.calls)==2
    f.release("/device/revoke",False)
    expect(dialog).to_be_hidden()
    expect(page.locator("#message")).to_contain_text("403")
    assert "fixture-private" not in page.locator("#message").inner_text()
    expect(revoke).to_be_focused(timeout=3000)
    act(revoke,touch)
    check_dialog(page,"撤销设备授权" if zh else "Revoke device access",desc,scheme,w)
    with page.expect_request(ORIGIN+"/device/revoke"):
        act(confirm,touch)
    page.wait_for_timeout(150)
    f.release("/device/revoke")
    expect(dialog).to_be_hidden()
    expect(page.locator(".row")).to_have_count(1)
    expect(page.locator("#reload")).to_be_focused(timeout=3000)
    assert f.calls==[("/device/disconnect",{"device_id":"fixture-1"}),("/device/revoke",{"device_id":"fixture-2"}),("/device/revoke",{"device_id":"fixture-2"})]
    assert not f.native and not f.errors,(f.native,f.errors)
    print("PASS custom confirmation cancel/Esc, focus, explicit confirm, duplicate refusal, exact POST/CSRF and failure",engine,w,locale,scheme,flush=True)
    context.close()

def check_rename(browser,engine,w,locale,scheme):
    zh=locale=="zh-CN";touch=w<400
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":w,"height":844},has_touch=touch,is_mobile=touch)
    page=context.new_page();f=Fixture(page)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    row=page.locator(".row").nth(0)
    expect(row.locator(".row-id")).to_have_count(0)
    act(row.locator(".device-menu summary"),touch)
    rename=row.locator(".device-rename")
    if touch:
        box=rename.bounding_box();assert box["height"]>=43.5 and box["width"]>=39,box
    act(rename,touch)
    dialog=page.get_by_role("alertdialog",name="重命名设备" if zh else "Rename device",exact=True)
    expect(dialog).to_be_visible()
    field=dialog.locator("#device-alias-input")
    expect(field).to_have_value(NAME)
    field.fill("Fixture offline")
    act(dialog.locator("#device-action-confirm"),touch)
    expect(dialog.get_by_role("alert")).to_contain_text("此名称已被其他设备使用" if zh else "This name is already used by another device")
    assert f.calls[-1]==("/device/rename",{"device_id":"fixture-1","alias":"Fixture offline"})
    field.fill("华为服务器")
    act(dialog.locator("#device-action-confirm"),touch)
    expect(dialog).to_be_hidden()
    expect(row.locator(".row-name")).to_have_text("华为服务器")
    expect(row.locator(".row-original")).to_have_count(0)
    expect(row.locator(".row-id")).to_have_count(0)
    expect(row.locator(".badge")).to_contain_text("在线" if zh else "Online")
    assert f.calls[-1]==("/device/rename",{"device_id":"fixture-1","alias":"华为服务器"})
    act(rename,touch);expect(field).to_have_value("华为服务器")
    restore=dialog.get_by_role("button",name="恢复原始名称" if zh else "Restore original name")
    if touch:
        box=restore.bounding_box();assert box["height"]>=43.5 and box["width"]>=39,box
    act(restore,touch)
    expect(field).to_have_value("")
    act(dialog.locator("#device-action-confirm"),touch)
    expect(dialog).to_be_hidden();expect(row.locator(".row-name")).to_have_text(NAME)
    assert f.calls[-1]==("/device/rename",{"device_id":"fixture-1","alias":None})
    assert not f.native and not f.errors
    context.close()
    print("PASS alias dialog, exact UUID request, duplicate refusal, save/reset and retained original name",engine,w,locale,scheme,flush=True)

class GroupFixture(Fixture):
    def __init__(self,page):
        super().__init__(page)
        self.devices=[{"device_name":"Fixture workstation","id":"00000000-0000-4000-8000-000000000001","status":"online"},{"device_name":"Fixture offline","id":"00000000-0000-4000-8000-000000000002","status":"offline"}]
        self.groups=[];self.members={};self.group_id="00000000-0000-4000-8000-000000000003"
    def route(self,r):
        q=r.request;path=q.url[len(ORIGIN):]
        if path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps({"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False,"device_groups":True}))
        elif path=="/device-groups":
            r.fulfill(content_type="application/json",body=json.dumps({"groups":self.groups,"memberships":[{"device_id":d,"group_id":g} for d,g in self.members.items()]}))
        elif path.startswith("/device-groups/"):
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf" and "authorization" not in q.headers
            data=q.post_data_json;self.calls.append((path,data))
            if path.endswith("/create"):
                result={"id":self.group_id,"name":data["name"]};self.groups.append(result)
            elif path.endswith("/assign"):
                assert data["device_id"]==self.devices[0]["id"]
                if data["group_id"] is None:self.members.pop(data["device_id"],None)
                else:self.members[data["device_id"]]=data["group_id"]
                result={"assigned":True}
            elif path.endswith("/rename"):
                assert data["group_id"]==self.group_id;self.groups[0]["name"]=data["name"];result=self.groups[0]
            elif path.endswith("/delete"):
                assert data["group_id"]==self.group_id;self.groups=[];self.members={};result={"deleted":True}
            else:raise AssertionError(path)
            r.fulfill(content_type="application/json",body=json.dumps(result))
        else:super().route(r)

def check_grouping(browser,engine,w,locale,scheme):
    touch=w<400;zh=locale=="zh-CN"
    ctx=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":w,"height":844},has_touch=touch,is_mobile=touch)
    page=ctx.new_page();f=GroupFixture(page);page.goto(ORIGIN+"/")
    expect(page.locator("#group-create")).to_be_visible()
    expect(page.get_by_role("heading",name="分组" if zh else "Groups",exact=True)).to_be_visible()
    act(page.locator("#group-create"),touch)
    dialog=page.get_by_role("alertdialog",name="新建分组" if zh else "New group")
    expect(dialog).to_be_visible();field=dialog.locator("#group-name-input");expect(field).to_be_focused()
    expect(dialog.locator("#group-action-confirm")).to_be_disabled()
    field.fill("研发设备");act(dialog.locator("#group-action-confirm"),touch)
    expect(dialog).to_be_hidden();expect(page.locator(".group-toggle").filter(has_text="研发设备")).to_be_visible()
    row=page.locator(".device-card").filter(has_text="Fixture workstation")
    act(row.locator(".device-menu summary"),touch);act(row.get_by_role("button",name="移动到分组" if zh else "Move to group"),touch)
    dialog=page.get_by_role("alertdialog",name="移动到分组" if zh else "Move to group")
    expect(dialog).to_be_visible();dialog.locator("#device-group-select").select_option(f.group_id)
    act(dialog.locator("#group-action-confirm"),touch);expect(dialog).to_be_hidden()
    expect(page.locator(".device-card").first).to_contain_text("Fixture workstation")
    assert f.members=={f.devices[0]["id"]:f.group_id}
    toggle=page.locator(".group-toggle").filter(has_text="研发设备")
    act(toggle,touch);expect(row).to_be_hidden();act(toggle,touch);expect(row).to_be_visible()
    menu=page.locator(".group-menu summary");act(menu,touch)
    act(page.get_by_role("button",name="重命名分组" if zh else "Rename group"),touch)
    dialog=page.get_by_role("alertdialog",name="重命名分组" if zh else "Rename group")
    expect(dialog).to_be_visible();dialog.locator("#group-name-input").fill("Home");act(dialog.locator("#group-action-confirm"),touch);expect(dialog).to_be_hidden()
    expect(page.locator(".group-toggle").filter(has_text="Home")).to_be_visible()
    menu=page.locator(".group-menu summary")
    if not menu.locator("..").evaluate("e=>e.open"):act(menu,touch)
    act(page.get_by_role("button",name="删除分组" if zh else "Delete group"),touch)
    dialog=page.get_by_role("alertdialog",name="删除分组" if zh else "Delete group")
    expect(dialog).to_be_visible()
    bounds=dialog.bounding_box();assert bounds["x"]>=0 and bounds["x"]+bounds["width"]<=w+1
    act(dialog.get_by_role("button",name="取消" if zh else "Cancel",exact=True),touch);expect(dialog).to_be_hidden()
    assert f.groups and f.members
    if not menu.locator("..").evaluate("e=>e.open"):act(menu,touch)
    act(page.get_by_role("button",name="删除分组" if zh else "Delete group"),touch);expect(dialog).to_be_visible()
    act(dialog.locator("#group-action-confirm"),touch);expect(dialog).to_be_hidden()
    expect(page.locator(".device-card")).to_have_count(2)
    assert not f.groups and not f.members and not f.native and not f.errors
    assert page.evaluate("document.documentElement.scrollWidth")<=w+1
    page.screenshot(path=OUT/f"{engine}-{w}-{locale}-{scheme}-groups.png")
    ctx.close()
    print("PASS personal device groups create/assign/collapse/rename/delete, no pairing mutation",engine,w,locale,scheme,flush=True)

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=launch(getattr(p,engine))
    for w,locale,scheme in [(320,"en","light"),(320,"zh-CN","dark"),(390,"en","dark"),(390,"zh-CN","light"),(1440,"en","light"),(1440,"zh-CN","dark")]:
        check(browser,engine,w,locale,scheme)
        check_rename(browser,engine,w,locale,scheme)
        check_grouping(browser,engine,w,locale,scheme)
    browser.close()
