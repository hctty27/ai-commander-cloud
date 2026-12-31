"""Actual user-visible client authorization and individual revoke (synthetic accounts only).
Invoked from tenant_account_browser's independent fresh email account contexts.
No live provider, native device mutation, or real network beyond disposable named TLS.
"""
import base64, hashlib, http.server, re, secrets, threading, urllib.parse
from contextlib import contextmanager
from playwright.sync_api import expect

def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
@contextmanager
def callback_listener():
    """Real ephemeral loopback HTTP endpoint. Browser redirects may bypass route mocks."""
    received={}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            parsed=urllib.parse.urlparse(self.path)
            values=urllib.parse.parse_qs(parsed.query)
            states=values.get('state',[]);codes=values.get('code',[])
            valid=parsed.path=='/callback' and len(states)==1 and len(codes)==1 and states[0]==received.get('expected') and bool(codes[0])
            if valid:received['code']=codes[0]
            body=b'<!doctype html><style>body{font:16px DejaVu Sans,Arial,sans-serif}p{min-height:20px}</style><p id="synthetic-callback">Synthetic callback complete</p>' if valid else b'<p>Synthetic callback rejected</p>'
            self.send_response(200 if valid else 400)
            self.send_header('Content-Type','text/html')
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers();self.wfile.write(body)
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield 'http://127.0.0.1:'+str(server.server_port)+'/callback',received
        finally:server.shutdown();thread.join(timeout=5)
def register(req,name,listener):
    redirect,received=listener
    status,body,_=req('/register',obj={'client_name':name,'redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
    assert status==201 and isinstance(body.get('client_id'),str) and body['client_id'],'synthetic DCR registration failed'
    return body['client_id'],redirect,received
def authorize(page,req,issuer,resource,client,alias=""):
    ident,redirect,received=client
    verifier=secrets.token_urlsafe(32);state=secrets.token_urlsafe(24)
    params={'response_type':'code','client_id':ident,'redirect_uri':redirect,'scope':'mcp:access','state':state,'resource':resource,'code_challenge_method':'S256','code_challenge':b64(hashlib.sha256(verifier.encode()).digest())}
    received.clear();received['expected']=state
    pattern=re.compile(re.escape(redirect)+r'\?.*')
    def callback(route):
        # Permit only exact disposable loopback listener, not arbitrary external hosts.
        u=urllib.parse.urlparse(route.request.url)
        assert u.scheme+'://'+u.netloc+u.path==redirect
        route.continue_()
    decision_url=issuer+'/authorize/browser-decision'
    actual_posts=[]; responses=[]
    def form_post(route):
        q=route.request
        headers=q.all_headers()
        form=urllib.parse.parse_qs(q.post_data or '',keep_blank_values=True)
        assert q.url==decision_url and q.method=='POST','actual consent form method/path'
        assert headers.get('origin')==issuer,'actual consent form same origin'
        assert headers.get('content-type','').startswith('application/x-www-form-urlencoded'),'actual consent encoding'
        assert set(form)=={'consent_id','csrf','decision','grant_days','client_alias'} and all(len(form[k])==1 and bool(form[k][0]) for k in ('consent_id','csrf','decision','grant_days')) and form['decision']==['allow'] and form['grant_days']==['30'] and form['client_alias']==[alias],'actual consent form exact fields including optional alias'
        actual_posts.append(True)
        route.continue_()
    def observe_response(response):
        if response.url==decision_url and response.request.method=='POST':
            # Some WebKit navigation redirects do not emit this intermediate event.
            responses.append((response.status,response.headers.get('location','')))
    page.route(pattern,callback)
    page.route(decision_url,form_post)
    page.on('response',observe_response)
    try:
        page.goto(issuer+'/authorize?'+urllib.parse.urlencode(params))
        allow=page.locator('form[action="/authorize/browser-decision"] button[value="allow"]')
        expect(allow).to_be_visible()
        alias_input=page.locator('#client-alias')
        expect(alias_input).to_be_visible()
        expect(alias_input).to_have_value('')
        assert alias_input.get_attribute('required') is None and alias_input.get_attribute('maxlength')=='80'
        if alias: alias_input.fill(alias)
        (allow.tap() if page.viewport_size['width']<400 else allow.click())
        try:expect(page.locator('#synthetic-callback')).to_be_visible(timeout=15000)
        except AssertionError:
            # No tokens, states, cookies, query values or raw body in diagnostics.
            print('CALLBACK DIAGNOSTIC',len(actual_posts),[status for status,_ in responses],urllib.parse.urlparse(page.url).path,flush=True)
            raise AssertionError('Synthetic callback did not display') from None
        assert actual_posts==[True],'actual explicit consent HTTP POST must occur exactly once'
        for status,location in responses:
            assert status in (302,303),'actual consent approval did not redirect'
            u=urllib.parse.urlparse(location)
            assert u.scheme+'://'+u.netloc+u.path==redirect,'actual consent redirected to unexpected callback'
            assert urllib.parse.parse_qs(u.query).get('state')==[state],'actual consent callback state mismatch'
        assert received.get('code'),'synthetic OAuth code missing'
    finally:
        page.remove_listener('response',observe_response)
        page.unroute(decision_url,form_post)
        page.unroute(pattern,callback)
    status,body,_=req('/token',form={'grant_type':'authorization_code','client_id':ident,'redirect_uri':redirect,'resource':resource,'code':received['code'],'code_verifier':verifier})
    received.clear()
    assert status==200 and isinstance(body.get('access_token'),str) and isinstance(body.get('refresh_token'),str),'synthetic OAuth exchange failed'
    page.goto(issuer+'/')
    expect(page.locator('#app')).to_be_visible()
    return body['refresh_token']
def display_name(name,alias,locale):
    return alias or name
def expected_names(page,names):
    page.locator('[data-console-nav=clients]').click()
    card=page.locator('#authorized-clients')
    expect(card).to_be_visible()
    expect(card.locator('.client-row')).to_have_count(len(names))
    assert sorted(card.locator('.client-name').all_text_contents())==sorted(names)
    assert card.locator('.client-authorized-time').count()==0,'legacy authorization time invented'
    return card
def execute(req,issuer,resource,pa,pb,locale_a,locale_b,check):
    """A/B below are fresh synthetic email contexts, not the native matrix owners."""
    shared_name='Synthetic shared client'
    own_name='Synthetic first-account-only client'
    with callback_listener() as shared_listener, callback_listener() as own_listener:
        shared=register(req,shared_name,shared_listener);own=register(req,own_name,own_listener)
        first_alias='Synthetic first-account alias <literal>'
        first_shared=authorize(pa,req,issuer,resource,shared,alias=first_alias)
        first_own=authorize(pa,req,issuer,resource,own)
        second_shared=authorize(pb,req,issuer,resource,shared)
    ca=expected_names(pa,[display_name(shared_name,first_alias,locale_a),own_name]);cb=expected_names(pb,[shared_name])
    assert own_name not in cb.inner_text()
    row=ca.locator('.client-row').filter(has=pa.locator('.client-name').filter(has_text=re.compile('^(?:'+re.escape(first_alias)+'|Synthetic renamed client <still literal>|'+re.escape(shared_name)+')$')))
    assert row.count()==1
    assert row.locator('summary').count()==0
    expect(row.locator('.client-id')).to_have_count(0)
    assert shared[0] not in row.inner_text()
    assert row.locator('a').count()==0
    expect(row.locator('[data-client-alias]')).to_have_text(display_name(shared_name,first_alias,locale_a))
    expect(cb.locator('[data-client-alias]')).to_have_text(shared_name)
    expect(row.locator('.client-original-name')).to_have_count(0)
    assert shared_name not in row.inner_text()
    assert first_alias not in cb.inner_text()
    # User-visible editor uses the actual scoped API and preserves identity,
    # exact expiry snapshot and the independent second-account grant.
    row.locator('.client-actions-trigger').click();row.locator('.client-alias-edit').click()
    editor=pa.get_by_role('dialog');expect(editor).to_be_visible()
    alias_input=editor.locator('#client-alias-input');expect(alias_input).to_have_value(first_alias)
    edited='Synthetic renamed client <still literal>'
    alias_input.fill(edited)
    with pa.expect_response(lambda r:r.url==issuer+'/account/clients/alias' and r.request.method=='POST') as alias_response:
        editor.locator('#device-action-confirm').click()
    response=alias_response.value
    assert response.status==200 and response.json()=={'renamed':True}
    payload=response.request.post_data_json
    assert set(payload)=={'client_id','family_id','expected_expires_at','alias'} and payload['client_id']==shared[0] and payload['alias']==edited and payload['expected_expires_at']>0 and payload['family_id']
    expect(row.locator('[data-client-alias]')).to_have_text(display_name(shared_name,edited,locale_a))
    expect(row.locator('.client-name')).to_have_text(display_name(shared_name,edited,locale_a))
    pb.reload();cb=expected_names(pb,[shared_name]);expect(cb.locator('[data-client-alias]')).to_have_text(shared_name)
    row.locator('.client-actions-trigger').click();row.locator('.client-alias-edit').click();expect(editor).to_be_visible()
    alias_input.fill('')
    with pa.expect_response(lambda r:r.url==issuer+'/account/clients/alias' and r.request.method=='POST') as clear_response:
        editor.locator('#device-action-confirm').click()
    response=clear_response.value
    assert response.status==200 and response.json()=={'renamed':True}
    assert response.request.post_data_json=={**payload,'alias':None}
    expect(row.locator('[data-client-alias]')).to_have_text(shared_name)
    expect(row.locator('.client-original-name')).to_have_count(0)
    check('actual consent optional alias and scoped browser editor restore declared name without changing OAuth identity or other account',True)
    check('actual browser account-specific grant list, declared names and exact callback identity',True)
    row.locator('.client-actions-trigger').click();row.locator('.client-revoke').click()
    modal=pa.get_by_role('alertdialog');expect(modal).to_be_visible()
    assert shared_name in modal.inner_text()
    pa.locator('#device-action-cancel').click();expect(modal).to_be_hidden()
    expected_names(pa,[shared_name,own_name])
    row.locator('.client-actions-trigger').click();row.locator('.client-revoke').click()
    with pa.expect_response(lambda r:r.url==issuer+'/account/clients/revoke-family' and r.request.method=='POST') as response:
        pa.locator('#device-action-confirm').click()
    result=response.value
    assert result.status==200 and result.json()=={'revoked':True}
    assert result.request.post_data_json=={'client_id':shared[0],'family_id':payload['family_id'],'expected_expires_at':payload['expected_expires_at']}
    expect(modal).to_be_hidden()
    expected_names(pa,[own_name])
    pb.reload();expected_names(pb,[shared_name])
    def refresh(client,credential):
        return req('/token',form={'grant_type':'refresh_token','client_id':client[0],'resource':resource,'refresh_token':credential})[0]
    assert refresh(shared,first_shared)==400
    assert refresh(own,first_own)==200
    assert refresh(shared,second_shared)==200
    check('actual individual browser revoke invalidates only own client refresh; other own and other account grants survive',True)

    # Three actual grants of a single registered provider, including duplicate
    # aliases. Select an independent visible row and verify the request's exact
    # family and sibling refresh behavior on the real backend.
    duplicate_name='Synthetic independent authorizations'
    with callback_listener() as duplicate_listener:
        duplicate=register(req,duplicate_name,duplicate_listener)
        def grants(page):
            return page.evaluate("async (client)=>{const r=await fetch('/account/clients?client='+encodeURIComponent(client));if(!r.ok)throw new Error('fixture grants unavailable');return (await r.json()).clients.flatMap(c=>c.grant_families)}",duplicate[0])
        tokens={}
        for _ in range(3):
            before={g['id'] for g in grants(pa)}
            credential=authorize(pa,req,issuer,resource,duplicate,alias='Duplicate alias')
            new=set(g['id'] for g in grants(pa))-before;assert len(new)==1
            tokens[new.pop()]=credential
        other_credential=authorize(pb,req,issuer,resource,duplicate,alias='Duplicate alias')
        ca=expected_names(pa,[own_name]+[display_name(duplicate_name,'Duplicate alias',locale_a)]*3)
        cb=expected_names(pb,[shared_name,display_name(duplicate_name,'Duplicate alias',locale_b)])
        rows=ca.locator('.client-row').filter(has=pa.locator('.client-name').filter(has_text=re.compile(r'^(Duplicate alias|Edited one)$')));expect(rows).to_have_count(3)
        assert ca.locator('.client-instance-count').count()==0 and rows.locator('.client-brand-mark').count()==3
        expect(rows.locator('.client-original-name')).to_have_count(0)
        assert duplicate_name not in ca.inner_text()
        initial=grants(pa);assert len(initial)==3
        def action(row,kind):
            row.locator('.client-actions-trigger').click();row.locator('.client-'+kind).click()
        action(rows.nth(0),'alias-edit');pa.locator('#client-alias-input').fill('Edited one')
        with pa.expect_response(lambda r:r.url==issuer+'/account/clients/alias' and r.request.method=='POST') as response:
            pa.locator('#device-action-confirm').click()
        result=response.value;assert result.status==200 and result.request.post_data_json['family_id']==initial[0]['id']
        expect(rows.locator('.client-name')).to_have_text([display_name(duplicate_name,'Edited one',locale_a)]+[display_name(duplicate_name,'Duplicate alias',locale_a)]*2)
        action(rows.nth(1),'extend');pa.locator('#client-extension-days').click();pa.locator('[role=menuitemradio][data-value="7"]').click()
        with pa.expect_response(lambda r:r.url==issuer+'/account/clients/extend' and r.request.method=='POST') as response:
            pa.locator('#device-action-confirm').click()
        result=response.value;assert result.status==200 and result.request.post_data_json['family_id']==initial[1]['id']
        rows.nth(2).locator('.client-actions-trigger').click();item=rows.nth(2).locator('.client-revoke')
        expect(item).to_have_text('撤销授权' if locale_a.startswith('zh') else 'Revoke authorization');item.click()
        with pa.expect_response(lambda r:r.url==issuer+'/account/clients/revoke-family' and r.request.method=='POST') as response:
            pa.locator('#device-action-confirm').click()
        result=response.value;assert result.status==200 and result.json()=={'revoked':True} and result.request.post_data_json=={'client_id':duplicate[0],'family_id':initial[2]['id'],'expected_expires_at':initial[2]['expires_at']}
        expect(rows).to_have_count(2)
        assert refresh(duplicate,tokens[initial[2]['id']])==400
        assert refresh(duplicate,tokens[initial[0]['id']])==200 and refresh(duplicate,tokens[initial[1]['id']])==200 and refresh(duplicate,other_credential)==200
        pb.reload();expected_names(pb,[shared_name,display_name(duplicate_name,'Duplicate alias',locale_b)])
        check('actual same-client grants render only alias when set, independent alias/extend/revoke, duplicate labels retain exact family isolation',True)
        # Keep subsequent cross-tab isolation fixture's intentionally single
        # grant per account. Revoke only the new disposable fixture families.
        for page in (pa,pb):
            for grant in grants(page):
                response=page.evaluate("""async ({client,grant})=>{const session=await fetch('/admin/session',{cache:'no-store'}).then(r=>r.json());return fetch('/account/clients/revoke-family',{method:'POST',headers:{'Content-Type':'application/json','X-AIC-CSRF':session.csrf},body:JSON.stringify({client_id:client,family_id:grant.id,expected_expires_at:grant.expires_at})}).then(r=>r.status)}""",{'client':duplicate[0],'grant':grant})
                assert response==200
            assert not grants(page)
