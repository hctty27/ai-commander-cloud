"""Real generated Vue preview, using illustrative accounts and devices only."""
import json, time, os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from dashboard_browser_runtime import launch
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'glass-preview-screenshots'
OUT.mkdir(exist_ok=True)
ORIGIN='https://dashboard.test'
GROUPS=[{'id':f'44444444-0000-4444-8888-{i:012d}','name':n} for i,n in enumerate(['开发环境','运维分组','测试环境'],1)]
SPACE='55555555-0000-4444-8888-000000000001'
SPACE2='55555555-0000-4444-8888-000000000002'
OFFER='33333333-0000-4444-8888-000000000001'
ASSETS={
 '/assets/dashboard.css':('text/css',ROOT/'web/dashboard.css'),
 '/assets/dashboard.js':('text/javascript',ROOT/'web/dashboard.js'),
 '/assets/theme-init.js':('text/javascript',ROOT/'web/theme-init.js'),
 '/assets/commander-icon.svg':('image/svg+xml',ROOT/'assets/ai-commander.svg')
}
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
names=['开发工作站 A','构建节点 01','测试服务 01','边缘网关 01','自动化工作站','研发服务 02','构建节点 02','实验节点 01','日志服务 01','Windows 测试机','部署节点 03','监控服务 02','临时工作站','开发服务 03']
def fixture(page):
    devices=[]
    for i,name in enumerate(names):
        devices.append({
            'id':f'00000000-0000-4000-8000-{i+1:012d}',
            'device_name':name,
            'platform':'windows' if i in (0,4,9,12) else 'linux',
            'status':'offline' if i in (6,7,12) else 'online',
            'release_version':'v0.5.0' if i in (0,2,4,6) else 'v0.5.1',
            **({'reconnecting':True} if i==6 else {}),
        })
    devices[1]['update_progress']={'id':OFFER,'version':'v0.5.2','phase':'updating'}
    for i in (0,2,4): devices[i]['update']={'id':OFFER,'version':'v0.5.2'}
    clients=[]
    now=int(time.time())
    for i,(name,alias,days) in enumerate([('ChatGPT','个人助手',23),('Claude Code','开发工作台',17),('Codex','代码研发',9),('OpenCode','实验客户端',5)]):
        redirect=f'https://example.invalid/callback/{i}'
        family={'id':chr(65+i)*43+'=','redirect_uri':redirect,'expires_at':now+86400*days,'alias':alias}
        clients.append({'client_id':f'demo-client-{i}','client_name_unverified':name,'active_redirect_uris':[redirect],
                        'authorized_at':now-86400,'expires_at':family['expires_at'],'grant_families':[family]})
    errors=[]; external=[]; writes=[]
    def route(r):
        q=r.request
        if not q.url.startswith(ORIGIN+'/'):
            external.append(q.url);return r.abort()
        path=q.url.removeprefix(ORIGIN).split('?',1)[0]
        if path=='/': return r.fulfill(content_type='text/html',body=(ROOT/'web/index.html').read_text(),headers={'Content-Security-Policy':CSP})
        if path in ASSETS:
            mime,file=ASSETS[path];return r.fulfill(content_type=mime,body=file.read_text())
        if q.method!='GET':
            writes.append((q.method,path));return r.fulfill(status=405,body='{}')
        if path=='/admin/session':
            data={'mode':'oidc','authenticated':True,'csrf':'synthetic-fixture','email_login':True,'account_type':'email','google_link_available':True,'device_groups':True,'shared_spaces':True,'authorized_clients':True,'monthly_usage':True}
        elif path=='/devices':data=devices
        elif path=='/device-groups':
            data={'groups':GROUPS,'memberships':[{'device_id':v['id'],'group_id':GROUPS[i%3]['id']} for i,v in enumerate(devices) if i!=12]}
        elif path=='/account/shared-spaces':
            data={'spaces':[{'id':SPACE,'name':'项目协作空间','role':'owner'},{'id':SPACE2,'name':'测试协作空间','role':'member'}],'device_sharing_available':True}
        elif path==f'/account/shared-spaces/{SPACE}/members':
            data={'members':[{'account_id':f'66666666-0000-4444-8888-{i:012d}','email':n} for i,n in enumerate(['developer@example.invalid','reviewer@example.invalid','tester@example.invalid'],1)]}
        elif path==f'/shared-spaces/{SPACE}/device-requests':
            data={'requests':[{'device_id':d['id'],'share_epoch':f'33333333-0000-4444-8888-{i+1:012d}','state':'approved' if i!=2 else 'pending_local_consent'} for i,d in enumerate(devices[:4])],'device_sharing_available':True,'owner_managed_sharing_available':True,'agent_sharing_modes':{d['id']:'owner_managed' for d in devices}}
        elif path==f'/shared-spaces/{SPACE2}/devices':data={'devices':[],'device_sharing_available':True}
        elif path=='/account/clients':data={'clients':clients}
        elif path=='/account/usage':data={'used':4820,'reserved':2,'limit':10000,'remaining':5178,'period_start':1790378400,'resets_at':1792970400,'history':[{'period_start':1777428000+n*2592000,'used':v} for n,v in enumerate([1230,2400,1800,5200,3800,4820])]}
        else:external.append(path);return r.fulfill(status=404,content_type='application/json',body='{}')
        return r.fulfill(content_type='application/json',body=json.dumps(data))
    page.route('**/*',route)
    page.on('pageerror',lambda e:errors.append(str(e)))
    return errors,external,writes
def check(page,label):
    m=page.evaluate("""()=>{const w=document.documentElement.clientWidth; return {w,scroll:document.documentElement.scrollWidth, body:document.body.scrollWidth, bad:[...document.querySelectorAll('button,input,.device-card,.client-row,.resource-list,.bottom-nav')].filter(e=>e.getClientRects().length).filter(e=>{const r=e.getBoundingClientRect();return r.left< -1||r.right>w+1}).map(e=>e.id||e.className)}}""")
    assert m['scroll']<=m['w']+1 and m['body']<=m['w']+1 and not m['bad'],(label,m)
def capture(page,label):
    check(page,label);page.screenshot(path=OUT/f'{label}.png',animations='disabled')
def exercise(b,w,h,theme,primary=False):
    ctx=b.new_context(viewport={'width':w,'height':h},screen={'width':w,'height':h},locale='zh-CN',color_scheme=theme,has_touch=w<768,is_mobile=w<768,device_scale_factor=1,reduced_motion='reduce')
    page=ctx.new_page();errors,external,writes=fixture(page)
    page.goto(ORIGIN+'/')
    expect(page.locator('#summary-total')).to_have_text(str(len(names)))
    expect(page.locator('.device-card')).to_have_count(len(names))
    expect(page.locator('.update-indicator[data-phase=waiting]')).to_be_visible()
    expect(page.locator('#device-group-filter')).to_be_visible()
    if primary: capture(page,f'devices-{w}-{theme}')
    # direct one-click status filter and quick group picker, without a nested group rail
    page.locator('[data-status=offline]').click();expect(page.locator('.device-card')).to_have_count(3)
    page.locator('[data-status=all]').click();expect(page.locator('.device-card')).to_have_count(len(names))
    page.locator('#device-group-filter').click()
    page.locator(f'[role=menuitemradio][data-value="{GROUPS[0]["id"]}"]').click()
    expect(page.locator('.device-card')).to_have_count(4)
    page.locator('#device-group-filter').click();page.locator('[role=menuitemradio][data-value=all]').click()
    expect(page.locator('.device-card')).to_have_count(len(names))
    page.locator('#add-device').click();expect(page.locator('dialog[open]')).to_be_visible()
    if primary and w<768: capture(page,f'pairing-{w}-{theme}')
    page.keyboard.press('Escape')
    page.locator('[data-console-nav=spaces]').click();expect(page.locator('.device-row')).to_have_count(4)
    if primary: capture(page,f'spaces-{w}-{theme}')
    page.locator('[data-console-nav=clients]').click();expect(page.locator('.client-row')).to_have_count(4)
    expect(page.locator('[data-client-alias]').first).to_have_text('个人助手')
    expect(page.locator('.client-original-name')).to_have_count(0)
    if primary: capture(page,f'clients-{w}-{theme}')
    page.locator('.client-alias-edit').first.click();expect(page.locator('dialog[open]')).to_be_visible();page.keyboard.press('Escape')
    page.locator('[data-console-nav=usage]').click();expect(page.locator('#usage-used')).to_have_text('4,820');check(page,'usage')
    page.locator('[data-console-nav=account]').click();expect(page.locator('.account-panel')).to_be_visible();check(page,'account')
    assert not errors and not external and not writes,(errors,external,writes)
    print('PASS',w,h,theme,flush=True);ctx.close()
if __name__=='__main__':
    with sync_playwright() as p:
        b=launch(p.chromium)
        for w,h,t,primary in [(1440,900,'light',True),(390,844,'dark',True),(390,844,'light',True),(320,720,'light',False),(1024,768,'dark',False)]:exercise(b,w,h,t,primary)
        b.close()
