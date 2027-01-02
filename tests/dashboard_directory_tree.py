"""Exercise real generated directory UI with disposable synthetic account and API."""
import json, os, sys
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from dashboard_browser_runtime import launch

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'directory-tree-screenshots'
ORIGIN='https://dashboard.test'
def uid(n): return f'00000000-0000-4000-8000-{n:012d}'
def run(browser, width):
    context=browser.new_context(viewport={'width':width,'height':844},locale='zh-CN',has_touch=width<768,is_mobile=width<768,reduced_motion='reduce')
    page=context.new_page()
    groups=[{'id':uid(11),'name':'公司研发','parent_id':None},{'id':uid(12),'name':'生产游戏','parent_id':uid(11)},{'id':uid(13),'name':'华南大区','parent_id':uid(12)},{'id':uid(14),'name':'个人设备','parent_id':None}]
    devices=[{'id':uid(i),'device_name':name,'status':'online' if i!=3 else 'offline','platform':'linux','release_version':'v0.7.0'} for i,name in enumerate(['香港服务器','研发节点一','研发节点二','工作电脑'],1)]
    members={uid(2):uid(12),uid(3):uid(13),uid(4):uid(14)}
    calls=[]; errors=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    assets={'/':('text/html',ROOT/'web/index.html'),'/assets/dashboard.css':('text/css',ROOT/'web/dashboard.css'),'/assets/dashboard.js':('text/javascript',ROOT/'web/dashboard.js'),'/assets/theme-init.js':('text/javascript',ROOT/'web/theme-init.js'),'/assets/commander-icon.svg':('image/svg+xml',ROOT/'assets/ai-commander.svg')}
    def route(r):
        q=r.request
        assert q.url.startswith(ORIGIN+'/'),q.url
        url=q.url[len(ORIGIN):].split('?',1)[0]
        if url in assets:
            mime,path=assets[url];return r.fulfill(content_type=mime,body=path.read_text())
        if url=='/admin/session':
            data={'mode':'oidc','authenticated':True,'csrf':'fixture','mock':False,'device_groups':True}
        elif url=='/devices': data=devices
        elif url=='/device-groups':
            data={'tree_enabled':True,'groups':groups,'memberships':[{'device_id':d,'group_id':g} for d,g in members.items()]}
        elif url.startswith('/device-groups/'):
            assert q.method=='POST' and q.headers.get('x-aic-csrf')=='fixture'
            body=q.post_data_json;calls.append((url,body))
            if url.endswith('/assign'):
                if body['group_id'] is None: members.pop(body['device_id'],None)
                else:members[body['device_id']]=body['group_id']
                data={'assigned':True}
            elif url.endswith('/create'):
                data={'id':uid(20+len(groups)),'name':body['name'],'parent_id':body.get('parent_id')}
                groups.append(data)
            elif url.endswith('/move'):
                g=next(g for g in groups if g['id']==body['group_id']);g['parent_id']=body['parent_id'];data={'id':g['id'],'parent_id':g['parent_id']}
            elif url.endswith('/rename'):
                g=next(g for g in groups if g['id']==body['group_id']);g['name']=body['name'];data={'id':g['id'],'name':g['name']}
            elif url.endswith('/delete'):
                groups[:]=[g for g in groups if g['id']!=body['group_id']];data={'deleted':True}
            else:raise AssertionError(url)
        else:return r.fulfill(status=404,content_type='application/json',body='{}')
        r.fulfill(content_type='application/json',body=json.dumps(data))
    page.route('**/*',route);page.goto(ORIGIN+'/')
    folder=lambda n:page.locator(f'[data-directory="{uid(n)}"]')
    row=lambda n:page.locator(f'[data-device="{uid(n)}"]')
    expect(folder(11)).to_be_visible()
    expect(row(1)).to_be_visible()
    expect(folder(12)).to_have_count(0)
    expect(row(4)).to_have_count(0)
    OUT.mkdir(exist_ok=True)
    page.screenshot(path=OUT/f'{browser.browser_type.name}-{width}-collapsed.png')
    folder(11).locator('.directory-toggle').click()
    folder(12).locator('.directory-toggle').click()
    folder(13).locator('.directory-toggle').click()
    folder(14).locator('.directory-toggle').click()
    expect(folder(13)).to_be_visible()
    expect(row(3)).to_be_visible()
    assert page.locator('[data-directory]').count()==4
    assert page.evaluate('document.documentElement.scrollWidth')<=width+1
    OUT.mkdir(exist_ok=True)
    page.screenshot(path=OUT/f'{browser.browser_type.name}-{width}.png')
    folder(11).locator('.directory-toggle').click()
    expect(folder(12)).to_have_count(0);expect(row(2)).to_have_count(0)
    expect(row(1)).to_be_visible();expect(row(4)).to_be_visible()
    page.locator('#device-search').fill('研发节点二');expect(row(3)).to_be_visible();expect(row(1)).to_have_count(0)
    page.locator('#device-search').fill('生产游戏');expect(row(2)).to_be_visible();expect(row(3)).to_be_visible();expect(row(1)).to_have_count(0)
    page.locator('#device-search').fill('');folder(11).locator('.directory-toggle').click()
    expect(folder(13)).to_be_visible()
    if width>=768:
        row(1).drag_to(folder(14))
        page.wait_for_function("document.querySelector('[data-directory=\"00000000-0000-4000-8000-000000000014\"]').textContent.includes('2')")
        assert calls[-1]==('/device-groups/assign',{'device_id':uid(1),'group_id':uid(14)})
    else:
        row(1).locator('[data-action=device-menu]').click()
        page.locator('[data-action=move]:visible').click()
        page.locator('#device-group-select').click();page.locator(f'[role=menuitemradio][data-value="{uid(14)}"]').click()
        page.locator('#device-action-confirm').click();expect(page.locator('dialog[open]')).to_have_count(0)
        assert calls[-1]==('/device-groups/assign',{'device_id':uid(1),'group_id':uid(14)})
    folder(13).locator('[data-action=group-menu]').click()
    page.locator('[data-action=move-group]:visible').click()
    page.locator('#device-group-select').click()
    page.locator(f'[role=menuitemradio][data-value="{uid(14)}"]').click()
    page.locator('#device-action-confirm').click();expect(page.locator('dialog[open]')).to_have_count(0)
    assert calls[-1]==('/device-groups/move',{'group_id':uid(13),'parent_id':uid(14)})
    folder(14).locator('[data-action=group-menu]').click()
    page.locator('[data-action=create-child]:visible').click()
    page.locator('#group-name-input').fill('子目录测试')
    page.locator('#device-action-confirm').click();expect(page.locator('dialog[open]')).to_have_count(0)
    assert calls[-1]==('/device-groups/create',{'name':'子目录测试','parent_id':uid(14)})
    new=folder(24);expect(new).to_be_visible()
    new.locator('[data-action=group-menu]').click()
    page.locator('[data-action=rename-group]:visible').click()
    page.locator('#group-name-input').fill('已改名')
    page.locator('#device-action-confirm').click();expect(page.locator('dialog[open]')).to_have_count(0)
    expect(new).to_contain_text('已改名')
    new.locator('[data-action=group-menu]').click()
    page.locator('[data-action=delete-group]:visible').click()
    page.locator('#device-action-confirm').click();expect(page.locator('dialog[open]')).to_have_count(0)
    expect(new).to_have_count(0)
    assert page.locator('[data-device]').count()==4

    assert not errors,errors
    print('PASS directory tree',browser.browser_type.name,width,flush=True);context.close()

if __name__=='__main__':
    with sync_playwright() as p:
        for name in sys.argv[1:] or ['chromium','webkit']:
            b=launch(getattr(p,name))
            for width in (1440,390):run(b,width)
            b.close()
