"""Actual generated dashboard, exact synthetic account-scoped authorized client HTTP."""
import json,sys,time,copy,urllib.parse,re
from pathlib import Path
from dashboard_browser_runtime import launch,engines as test_engines
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1]
ORIGIN='https://dashboard.test'
PASSWORD='Synthetic-password-123'
A={'client_id':'client-a-'+'a'*70,'client_name_unverified':'Declared A client','active_redirect_uris':['https://example.invalid/callback/'+('a'*80)],'authorized_at':None}
A2={'client_id':'client-a-second','client_name_unverified':'<img src=x onerror=alert(1)>','active_redirect_uris':['https://example.invalid/<script>alert(1)</script>'],'authorized_at':None}
B={'client_id':'client-b','client_name_unverified':'Declared B client','active_redirect_uris':['https://example.invalid/other'],'authorized_at':None}
# Realistic expiry and opaque selector, never token material.
A['expires_at']=int(time.time())+10*86400
A['grant_families']=[{'id':'A'*43+'=','redirect_uri':A['active_redirect_uris'][0],'expires_at':A['expires_at'],'alias':None}]
for row,letter in ((A2,'D'),(B,'E')):
    row['expires_at']=A['expires_at'];row['grant_families']=[{'id':letter*43+'=','redirect_uri':row['active_redirect_uris'][0],'expires_at':row['expires_at'],'alias':None}]
HTML=(ROOT/'web/index.html').read_text()
ASSETS={'/assets/dashboard.css':('text/css',ROOT/'web/dashboard.css'),'/assets/dashboard.js':('text/javascript',ROOT/'web/dashboard.js'),'/assets/theme-init.js':('text/javascript',ROOT/'web/theme-init.js'),'/assets/commander-icon.svg':('image/svg+xml',ROOT/'assets/ai-commander.svg')}
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
def fixture(page,enabled=True):
    state={'account':'A','enabled':enabled,'rows':{'A':copy.deepcopy([A,A2]),'B':copy.deepcopy([B])},'calls':[],'errors':[],'hold':False,'held':None,'list_error':False,'malformed':False,'revoke_error':False}
    def route(r):
        q=r.request;url=q.url
        if not url.startswith(ORIGIN+'/'):
            state['errors'].append('external request');return r.abort()
        path=url.removeprefix(ORIGIN)
        if path=='/':return r.fulfill(content_type='text/html',body=HTML,headers={'Content-Security-Policy':CSP})
        if path in ASSETS:
            content_type,file=ASSETS[path];return r.fulfill(content_type=content_type,body=file.read_text())
        body=q.post_data_json if q.method=='POST' and q.headers.get('content-type','').startswith('application/json') else q.post_data
        csrf=q.headers.get('x-aic-csrf')
        state['calls'].append((path,q.method,body,csrf))
        def reply(value,status=200):return r.fulfill(status=status,content_type='application/json',body=json.dumps(value))
        if path=='/admin/session':
            session={'mode':'oidc','authenticated':bool(state['account']),'mock':False,'email_login':True,'account_registration':True}
            if state['account']:
                session.update(csrf='csrf-'+state['account'],account_type='email',google_link_available=True)
                if state['enabled']:session['authorized_clients']=True
            return reply(session)
        if path=='/devices':
            assert state['account'] and q.method=='GET' and 'authorization' not in q.headers
            if csrf!='csrf-'+state['account']:return reply({'error':'browser_session_required'},401)
            return reply([])
        if path=='/account/clients' or path.startswith('/account/clients?'):
            assert state['enabled'] and state['account'] and q.method=='GET' and 'authorization' not in q.headers
            if csrf!='csrf-'+state['account']:return reply({'error':'browser_session_required'},401)
            if state['hold']:
                state['hold']=False;state['held']=r;return
            if state['list_error']:return reply({'error':'account_service_unavailable'},503)
            rows=state['rows'][state['account']]
            if state.get('paged'):
                assert state['account']=='A'
                params=urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
                first=copy.deepcopy(A);second=copy.deepcopy(A2)
                one=first['grant_families'][0];other={'id':'B'*43+'=','redirect_uri':one['redirect_uri'],'expires_at':one['expires_at']-86400}
                first.update(grant_family_count=2,grant_families_previous=None,grant_families_next=one['id'])
                if params.get('client'):
                    assert params['client']==[A['client_id']]
                    if params.get('after_family'):
                        assert params['after_family']==[one['id']]
                        first.update(grant_families=[other],grant_families_previous=other['id'],grant_families_next=None)
                    else:assert params['before_family']==[other['id']]
                    return reply({'clients':[first]})
                if params.get('after_client'):
                    assert params['after_client']==[A['client_id']]
                    return reply({'clients':[second],'previous_client':A2['client_id']})
                if params.get('before_client'):assert params['before_client']==[A2['client_id']]
                return reply({'clients':[first],'next_client':A['client_id']})
            if state['malformed']:return reply({'clients':[rows[0],rows[0]]})
            return reply({'clients':rows})
        if path=='/account/clients/alias':
            assert q.method=='POST' and q.headers.get('origin')==ORIGIN and csrf=='csrf-'+state['account']
            assert set(body)=={'client_id','family_id','expected_expires_at','alias'}
            row=next(c for c in state['rows'][state['account']] if c['client_id']==body['client_id'])
            grant=next(g for g in row['grant_families'] if g['id']==body['family_id'])
            assert grant['expires_at']==body['expected_expires_at']
            grant['alias']=body['alias']
            return reply({'renamed':True})
        if path=='/account/clients/extend':
            assert q.method=='POST' and q.headers.get('origin')==ORIGIN and csrf=='csrf-'+state['account']
            assert set(body)=={'client_id','family_id','expected_expires_at','days'}
            row=next(c for c in state['rows'][state['account']] if c['client_id']==body['client_id'])
            grant=next(g for g in row['grant_families'] if g['id']==body['family_id'])
            assert grant['expires_at']==body['expected_expires_at'] and body['days'] in (7,30,90)
            grant['expires_at']=min(grant['expires_at']+body['days']*86400,int(time.time())+90*86400);row['expires_at']=grant['expires_at']
            return reply({'expires_at':grant['expires_at']})
        if path=='/account/clients/revoke-family':
            assert state['enabled'] and state['account'] and q.method=='POST'
            assert q.headers.get('origin')==ORIGIN and csrf=='csrf-'+state['account'] and set(body)=={'client_id','family_id','expected_expires_at'}
            rows=state['rows'][state['account']]
            if state['revoke_error']:return reply({'error':'client_authorization_not_found'},404)
            row=next((r for r in rows if r['client_id']==body['client_id']),None)
            grant=next((g for g in row['grant_families'] if g['id']==body['family_id'] and g['expires_at']==body['expected_expires_at']),None) if row else None
            if not grant:return reply({'error':'client_authorization_changed'},409)
            row['grant_families'].remove(grant)
            if not row['grant_families']:rows.remove(row)
            else:row['expires_at']=max(g['expires_at'] for g in row['grant_families'])
            return reply({'revoked':True})
        if path=='/signin/logout':
            assert body=='csrf=csrf-'+state['account']+'&consent_id='
            state['account']=None;return reply({'ok':True})
        if path=='/account/login':
            assert not state['account'] and body['password']==PASSWORD
            state['account']='A' if body['email']=='a@example.invalid' else 'B'
            return reply({'authenticated':True,'csrf':'csrf-'+state['account']})
        state['errors'].append('unexpected route '+path);return r.abort()
    page.route('**/*',route)
    page.on('pageerror',lambda e:state['errors'].append(str(e)))
    page.on('dialog',lambda d:(state['errors'].append('native dialog'),d.dismiss()))
    page.add_init_script("""(() => {
      const real=window.fetch.bind(window);window.__clientProbe={drop:false,signal:null,delivered:0};
      window.fetch=(url,options={})=>{
        const p=window.__clientProbe;
        if(String(url)==='/account/clients'&&p.drop){p.drop=false;p.signal=options.signal;const {signal,...rest}=options;
          return real(url,rest).then(r=>{p.delivered++;return r});}
        return real(url,options)
      };
    })()""")
    return state
def check(page,locale,width,engine):
    zh=locale=='zh-CN';state=fixture(page)
    page.goto(ORIGIN+'/')
    card=page.locator('#authorized-clients');rows=card.locator('.client-row')
    message=page.locator('#message');app=page.locator('#app')
    def act(target):return target.tap() if width<400 else target.click()
    def calls():return [row for row in state['calls'] if row[0]=='/account/clients/revoke-family']
    def ready(names):
        if not card.is_visible():
            expect(app).to_be_visible();act(page.locator('[data-console-nav=clients]'))
        expect(card).to_be_visible()
        expect(card.locator('.client-name')).to_have_text(names)
    def layout():
        assert card.evaluate("""e=>{const w=document.documentElement.clientWidth;return document.documentElement.scrollWidth<=w+1&&[...e.querySelectorAll('.client-row,button,summary,code')].filter(n=>n.getClientRects().length).every(n=>{const r=n.getBoundingClientRect();return r.left>=-1&&r.right<=w+1})}"""),(engine,locale,width)
    def login(name):
        expect(page.locator('.email-auth')).to_be_visible()
        page.locator('#account-email').fill(name+'@example.invalid');page.locator('#account-password').fill(PASSWORD);act(page.locator('.email-submit'))
        expect(app).to_be_visible()
    def logout():
        if page.locator('#signout').count():act(page.locator('#signout'))
        else:act(page.locator('[data-console-nav=account]'));act(page.locator('button.signout'))
        act(page.locator('#device-action-confirm'));expect(app).to_be_hidden()
        expect(card).to_be_hidden()
        expect(rows).to_have_count(0)
    ready([A['client_name_unverified'],A2['client_name_unverified']])
    expect(page.locator('[data-console-view=clients]')).to_contain_text('已授权客户端' if zh else 'Authorized clients')
    assert all(('已授权' if zh else 'Authorized') in text for text in rows.locator('.client-status').all_inner_texts())
    assert card.locator('.client-authorized-time').count()==0
    assert rows.locator('img,script').count()==0
    assert rows.locator('a').count()==0
    for i,row in enumerate((A,A2)):
        expect(rows.nth(i).locator('.client-id')).to_have_count(0)
        expect(rows.nth(i).locator('.client-id')).to_have_count(0)
        assert row['client_id'] not in rows.nth(i).inner_text()
    assert rows.locator('summary').count()==0
    layout()
    assert rows.nth(0).locator('.client-expiry').is_visible()
    def action(row, name):
        act(row.locator('.client-actions-trigger'));item=row.locator('.client-'+name);expect(item).to_be_visible();act(item)
    action(rows.nth(0),'alias-edit');dialog=page.get_by_role('dialog');expect(dialog).to_be_visible()
    page.locator('#client-alias-input').fill('<img src=x onerror=alert(1)>')
    act(page.locator('#device-action-confirm'));expect(dialog).to_be_hidden()
    expect(rows.nth(0).locator('[data-client-alias]')).to_have_text('<img src=x onerror=alert(1)>')
    assert A['client_name_unverified'] not in rows.nth(0).inner_text()
    expect(rows.nth(0).locator('.client-original-name')).to_have_count(0)
    assert rows.nth(0).locator('img,script').count()==0
    layout()
    action(rows.nth(0),'alias-edit');page.locator('#client-alias-input').fill('')
    act(page.locator('#device-action-confirm'));expect(dialog).to_be_hidden()
    expect(rows.nth(0).locator('[data-client-alias]')).to_have_text(A['client_name_unverified'])
    expect(rows.nth(0).locator('.client-original-name')).to_have_count(0)
    assert len([r for r in state['calls'] if r[0]=='/account/clients/alias'])==2
    action(rows.nth(0),'extend');dialog=page.get_by_role('dialog');expect(dialog).to_be_visible()
    def select_days(value):
        act(page.locator('#client-extension-days'))
        item=page.locator('[role="menuitemradio"][data-value="'+value+'"]')
        expect(item).to_be_visible()
        # Menu stays within the native dialog top layer and can actually be
        # reached by a pointer/touch, even on a narrow Safari viewport.
        expect(item).to_be_in_viewport()
        assert item.evaluate("e=>!!e.closest('#dialog-menu-anchor')")
        act(item)
    select_days('30')
    assert ('新的到期时间' if zh else 'New expiration') in dialog.inner_text()
    act(page.locator('#device-action-cancel'));expect(dialog).to_be_hidden()
    assert not [r for r in state['calls'] if r[0]=='/account/clients/extend']
    action(rows.nth(0),'extend');select_days('7')
    act(page.locator('#device-action-confirm'));expect(dialog).to_be_hidden()
    expect(message).to_have_text('已延长授权' if zh else 'Authorization extended')
    ready([A['client_name_unverified'],A2['client_name_unverified']])
    assert state['rows']['A'][0]['expires_at']==A['expires_at']+7*86400
    revoke=rows.nth(0).locator('.client-actions-trigger')
    action(rows.nth(0),'revoke')
    modal=page.get_by_role('alertdialog')
    expect(modal).to_be_visible()
    expect(page.locator('#device-action-cancel')).to_be_focused()
    assert A['client_name_unverified'] in modal.inner_text()
    assert ('设备配对保留' if zh else 'Devices remain paired') in modal.inner_text()
    assert not calls()
    act(page.locator('#device-action-cancel'));expect(modal).to_be_hidden();expect(revoke).to_be_focused()
    assert not calls()
    action(rows.nth(0),'revoke');page.keyboard.press('Escape');expect(modal).to_be_hidden();expect(revoke).to_be_focused()
    assert not calls()
    state['revoke_error']=True
    action(rows.nth(0),'revoke');act(page.locator('#device-action-confirm'))
    expect(modal).to_be_visible()
    expect(message).to_have_text('请求失败（HTTP 404）' if zh else 'Request failed: 404')
    act(page.locator('#device-action-cancel'));expect(modal).to_be_hidden()
    ready([A['client_name_unverified'],A2['client_name_unverified']])
    assert calls()[-1]==('/account/clients/revoke-family','POST',{'client_id':A['client_id'],'family_id':A['grant_families'][0]['id'],'expected_expires_at':A['expires_at']+7*86400},'csrf-A')
    state['revoke_error']=False
    action(rows.nth(0),'revoke');act(page.locator('#device-action-confirm'))
    expect(modal).to_be_hidden();ready([A2['client_name_unverified']])
    expect(message).to_have_text('已撤销客户端授权' if zh else 'Client authorization revoked')
    assert calls()[-1]==('/account/clients/revoke-family','POST',{'client_id':A['client_id'],'family_id':A['grant_families'][0]['id'],'expected_expires_at':A['expires_at']+7*86400},'csrf-A')
    assert state['rows']['B']==[B]
    # Distinguish load failures from a true empty list; malformed list fails closed.
    state['list_error']=True;act(page.locator('#reload-clients'))
    expect(card.locator('.client-state')).to_contain_text('无法加载已授权客户端' if zh else 'Could not load authorized clients')
    assert rows.count()==0
    state['list_error']=False;state['malformed']=True;act(card.get_by_role('button',name='重试' if zh else 'Try again'))
    expect(card.locator('.client-state')).to_contain_text('无法加载已授权客户端' if zh else 'Could not load authorized clients')
    state['malformed']=False;act(card.get_by_role('button',name='重试' if zh else 'Try again'));ready([A2['client_name_unverified']])
    # Deliver old A success and old B 401 even though the actual attached signal
    # was aborted; the same-account client list and session fence must refuse both.
    for current,next_account,status,value,names in [
        ('A','b',200,{'clients':[A2]},[B['client_name_unverified']]),
        ('B','a',401,{'error':'browser_session_required'},[A2['client_name_unverified']])]:
        assert state['account']==current
        state['hold']=True;state['held']=None;page.evaluate('window.__clientProbe.drop=true')
        with page.expect_request(ORIGIN+'/account/clients'):
            act(page.locator('#reload-clients'))
        expect(card.locator('.client-state')).to_contain_text('正在加载' if zh else 'Loading authorized clients')
        assert state['held'] is not None
        held=state['held'];state['held']=None
        logout();assert page.evaluate('window.__clientProbe.signal.aborted') is True
        login(next_account);ready(names)
        delivered=page.evaluate('window.__clientProbe.delivered')
        with page.expect_response(lambda r:r.url==ORIGIN+'/account/clients' and r.status==status):
            held.fulfill(status=status,content_type='application/json',body=json.dumps(value))
        for _ in range(40):
            if page.evaluate('window.__clientProbe.delivered')==delivered+1:break
            page.wait_for_timeout(25)
        assert page.evaluate('window.__clientProbe.delivered')==delivered+1
        page.wait_for_timeout(80);expect(app).to_be_visible();ready(names)
        assert message.text_content()==''
    # Revoke the remaining own authorization, real empty; B never changed.
    action(rows.nth(0),'revoke');act(page.locator('#device-action-confirm'))
    expect(card.locator('.client-state')).to_contain_text('暂无已授权客户端。' if zh else 'No authorized clients yet.')
    assert state['rows']['A']==[] and state['rows']['B']==[B] and rows.count()==0
    assert calls()[-1]==('/account/clients/revoke-family','POST',{'client_id':A2['client_id'],'family_id':A2['grant_families'][0]['id'],'expected_expires_at':A2['expires_at']},'csrf-A')
    assert len(calls())==3
    assert not state['errors'],state['errors']
    assert page.locator('#install-hint').count()==0
    assert ('HTTPS 直接执行安装脚本' if zh else 'HTTPS runs the installer directly') not in app.inner_text()
    assert ('本机确认系统账号权限' if zh else 'Confirm OS account access locally') not in app.inner_text()
    print('PASS exact client list/revoke/cancel/CSRF/unknown time/stale account response and concise pairing',engine,locale,width,flush=True)
def independent_rows(page,locale,width):
    zh=locale=='zh-CN';state=fixture(page);row=state['rows']['A'][0]
    row['grant_families']=[{**row['grant_families'][0],'id':letter*43+'=','alias':'Same alias'} for letter in 'ABC']
    page.goto(ORIGIN+'/');page.locator('[data-console-nav=clients]').click()
    card=page.locator('#authorized-clients');rows=card.locator('.client-row').filter(has=page.locator('.client-name').filter(has_text=re.compile(r'^(Same alias|Edited only A)$')))
    expect(rows).to_have_count(3)
    label='Same alias'
    expect(rows.locator('.client-name')).to_have_text([label]*3)
    expect(rows.locator('.client-original-name')).to_have_count(0)
    assert A['client_name_unverified'] not in card.inner_text()
    assert card.locator('.client-instance-count').count()==0 and rows.locator('.client-brand-mark').count()==3
    def act(locator):return locator.tap() if width<400 else locator.click()
    def action(index,name):
        act(rows.nth(index).locator('.client-actions-trigger'));item=rows.nth(index).locator('.client-'+name);expect(item).to_be_visible();act(item)
    action(0,'alias-edit');page.locator('#client-alias-input').fill('Edited only A');act(page.locator('#device-action-confirm'))
    expect(rows.locator('.client-name')).to_have_text(['Edited only A',label,label])
    action(1,'extend');act(page.locator('#client-extension-days'));act(page.locator('[role=menuitemradio][data-value="7"]'));act(page.locator('#device-action-confirm'))
    expect(page.get_by_role('dialog')).to_be_hidden()
    assert row['grant_families'][1]['expires_at']>row['grant_families'][2]['expires_at']
    act(rows.nth(2).locator('.client-actions-trigger'));item=rows.nth(2).locator('.client-revoke');expect(item).to_have_text('撤销授权' if zh else 'Revoke authorization');act(item);act(page.locator('#device-action-confirm'))
    expect(rows).to_have_count(2);assert [g['id'] for g in row['grant_families']]==['A'*43+'=','B'*43+'=']
    assert [g['alias'] for g in row['grant_families']]==['Edited only A','Same alias']
    assert state['calls'][-1][0] in ('/account/clients','/account/clients/revoke-family')
    assert [x[2]['family_id'] for x in state['calls'] if x[0]=='/account/clients/revoke-family']==['C'*43+'=']
    assert not [x for x in state['calls'] if x[0]=='/account/clients/revoke'];assert not state['errors']
    print('PASS three independent same-client grants, duplicate alias, exact individual edit/extend/revoke',locale,width,flush=True)

def paged(page,locale,width,engine):
    state=fixture(page);state['paged']=True;zh=locale=='zh-CN'
    page.goto(ORIGIN+'/')
    card=page.locator('#authorized-clients');rows=card.locator('.client-row')
    def act(target):return target.tap() if width<400 else target.click()
    expect(page.locator('#app')).to_be_visible();act(page.locator('[data-console-nav=clients]'))
    expect(rows.locator('.client-name')).to_have_text([A['client_name_unverified']])
    next_label='下一页' if zh else 'Next page';prev_label='上一页' if zh else 'Previous page'
    expect(card.locator('.client-grant')).to_have_count(1)
    act(card.locator('.family-page-nav').get_by_role('button',name=next_label))
    expect(card.locator('.client-grant')).to_have_count(1)
    expect(card.locator('.family-page-nav').get_by_role('button',name=prev_label)).to_be_visible()
    act(card.locator('.family-page-nav').get_by_role('button',name=prev_label))
    expect(card.locator('.family-page-nav').get_by_role('button',name=next_label)).to_be_visible()
    act(card.locator('.client-page-nav').get_by_role('button',name=next_label))
    expect(rows.locator('.client-name')).to_have_text([A2['client_name_unverified']])
    act(card.locator('.client-page-nav').get_by_role('button',name=prev_label))
    expect(rows.locator('.client-name')).to_have_text([A['client_name_unverified']])
    assert card.evaluate("""e=>{const w=document.documentElement.clientWidth;return document.documentElement.scrollWidth<=w+1&&[...e.querySelectorAll('.client-row,button')].filter(n=>n.getClientRects().length).every(n=>{const r=n.getBoundingClientRect();return r.left>=-1&&r.right<=w+1})}""")
    assert not state['errors'],state['errors']
    print('PASS bounded authorized client and family pagination',engine,locale,width,flush=True)
def cross_tab(browser):
    ctx=browser.new_context(locale='en',viewport={'width':1440,'height':960})
    page=ctx.new_page();state=fixture(page);page.goto(ORIGIN+'/')
    expect(page.locator('#app')).to_be_visible()
    page.locator('[data-console-nav=clients]').click()
    expect(page.locator('.client-name')).to_have_text([A['client_name_unverified'],A2['client_name_unverified']])
    # Keep an old A response outstanding, even after AbortSignal is fired.
    state['hold']=True;page.evaluate('window.__clientProbe.drop=true')
    with page.expect_request(ORIGIN+'/account/clients'):
        page.locator('#reload-clients').click()
    # expect_request resolves on request dispatch, before the route handler
    # necessarily runs. Wait for the intercepted synthetic response itself.
    for _ in range(80):
        if state['held'] is not None:break
        page.wait_for_timeout(25)
    held=state['held'];assert held is not None
    other=ctx.new_page()
    other.route(ORIGIN+'/tab',lambda r:r.fulfill(content_type='text/html',body='<p>Secondary synthetic browser tab</p>'))
    other.goto(ORIGIN+'/tab')
    # Same browser context receives account B cookie. Simulated server enforces
    # exact CSRF on GET, while the browser uses its real storage-event channel.
    state['account']='B'
    other.evaluate("localStorage.setItem('aic-browser-session-changed',crypto.randomUUID());localStorage.removeItem('aic-browser-session-changed')")
    page.bring_to_front()
    expect(page.locator('.client-name')).to_have_text([B['client_name_unverified']])
    assert page.evaluate('window.__clientProbe.signal.aborted')
    held.fulfill(content_type='application/json',body=json.dumps({'clients':[A,A2]}))
    for _ in range(40):
        if page.evaluate('window.__clientProbe.delivered'):break
        page.wait_for_timeout(25)
    assert page.evaluate('window.__clientProbe.delivered')==1
    expect(page.locator('.client-name')).to_have_text([B['client_name_unverified']])
    assert page.evaluate("fetch('/account/clients',{headers:{'X-AIC-CSRF':'csrf-A'}}).then(r=>r.status)")==401
    assert not state['errors'],state['errors']
    assert page.evaluate("!Object.keys(localStorage).includes('aic-browser-session-changed')")
    print('PASS actual cross-tab event reauthenticates before new account display, stale response and stale GET fenced',flush=True)
    ctx.close()
engine=sys.argv[1]
assert engine in ('chromium','webkit')
with sync_playwright() as p:
    browser=launch(getattr(p,engine))
    for w,h in [(320,720),(390,844),(1440,960)]:
        for locale in ('en','zh-CN'):
            ctx=browser.new_context(locale=locale,color_scheme='dark' if locale=='zh-CN' else 'light',viewport={'width':w,'height':h},is_mobile=w<400,has_touch=w<400)
            check(ctx.new_page(),locale,w,engine);ctx.close()
            ctx=browser.new_context(locale=locale,viewport={"width":w,"height":h},is_mobile=w<400,has_touch=w<400)
            independent_rows(ctx.new_page(),locale,w);ctx.close()
    for locale in ('en','zh-CN'):
        ctx=browser.new_context(locale=locale,viewport={'width':320,'height':720},is_mobile=True,has_touch=True)
        paged(ctx.new_page(),locale,320,engine);ctx.close()
    ctx=browser.new_context(locale='en');page=ctx.new_page();state=fixture(page,enabled=False)
    page.goto(ORIGIN+'/');expect(page.locator('#app')).to_be_visible();expect(page.locator('#authorized-clients')).to_be_hidden()
    assert not [r for r in state['calls'] if r[0].startswith('/account/clients')]
    assert not state['errors']
    ctx.close();cross_tab(browser);browser.close()
