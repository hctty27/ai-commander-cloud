"""Actual named HTTPS multi-account migration, email/Google and shared DCR proof.
All mail, OIDC signing credentials and files are synthetic and private."""
import contextlib,base64,hashlib,http.server,http.client,json,os,pathlib,re,secrets,socket,ssl,subprocess,tempfile,threading,time,urllib.error,urllib.parse,urllib.request,uuid
from tls_fixture import ca,leaf

BIN=pathlib.Path(os.environ.get('AIC_TEST_CLOUD_BIN_DIR',pathlib.Path(__file__).resolve().parents[1]/'target/debug')).resolve()
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
def pkce(s):return b64(hashlib.sha256(s.encode()).digest())
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
with tempfile.TemporaryDirectory(prefix='aic-tenant-http-') as td:
    td=pathlib.Path(td);td.chmod(0o700)
    if os.environ.get('AIC_TEST_SHARED_SPACE')=='1':
        # Exercise the actual binary's production startup, not a mode mock.
        # Rejection must occur before TLS/DB/OIDC config or network activity.
        clean={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}
        flags=('AIC_TEST_SHARED_SPACE','AIC_TEST_SCOPED_STATIC_FIXTURE','AIC_TEST_SCOPED_DYNAMIC_FIXTURE','AIC_TEST_SHARED_CLUSTER','AIC_TEST_SHARED_CLUSTER_TRACE',
               'AIC_TEST_FORWARD_FAULT_DIR','AIC_TEST_SHARED_HTTP','AIC_TEST_ROOT_SHARED','AIC_TEST_SHARED_OLD_AGENT',
               'AIC_TEST_CLUSTER_SHARED_ONLY')
        for flag in flags:
            for value in ('1','0',''):
                refused=subprocess.run([str(BIN/'server'),'127.0.0.1:1',str(td/'unused.sqlite')],
                    env={**clean,'AIC_NAMED_HTTPS_MODE':'production-candidate','AIC_TENANT_MODE':'1',flag:value},
                    capture_output=True,text=True,timeout=10)
                assert refused.returncode!=0 and f'{flag} not allowed for named HTTPS server' in refused.stderr
        check('actual production startup refuses all shared fixture controls before external configuration',
              not (td/'unused.sqlite').exists())
    key=td/'id-signing.pem'
    subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True)
    key.chmod(0o600)
    modulus=bytes.fromhex(subprocess.check_output(['openssl','rsa','-in',str(key),'-noout','-modulus'],stderr=subprocess.DEVNULL).decode().strip().split('=')[1])
    ca_cert,ca_key=ca(td)
    cert,tls_key=leaf(td,ca_cert,ca_key,'named-tenant','DNS:localhost')
    routed_fixture=os.environ.get('AIC_TEST_PUBLIC_DIRECT_ROUTED')=='1'
    addr=f'{"10.251.0.1" if routed_fixture else "127.0.0.1"}:{port()}'
    family_proxy=None
    if os.environ.get('AIC_TEST_RUNTIME_FAMILY')=='1':
        assert not routed_fixture
        from runtime_family_matrix import WireProxy
        family_proxy=WireProxy(int(addr.split(':')[1]))
    local_copy=os.environ.get('AIC_TEST_CLUSTER_LOCAL_COPY')=='1'
    gateway_port=port() if os.environ.get('AIC_TEST_CLUSTER_GATEWAY')=='1' or local_copy else None
    assert not gateway_port or (os.environ.get('AIC_TEST_CLUSTER_ROUTE')=='1' and not family_proxy and not routed_fixture)
    issuer=family_proxy.url if family_proxy else 'https://localhost:'+str(gateway_port or int(addr.split(':')[1]))
    resource=issuer+'/mcp'
    redirect=f'http://127.0.0.1:{port()}/callback'
    anti_callbacks=['https://antigravity.google/oauth-callback','https://antigravity.google.com/oauth/callback']
    unrelated_callback='https://example.invalid/synthetic-callback'
    authdb=td/'oauth.sqlite';relaydb=td/'relay.sqlite';maildir=td/'synthetic-mail';maildir.mkdir(mode=0o700)
    old_subject='verified-legacy-google-A';linked_subject='verified-linked-google-B'
    email='synthetic-account@example.invalid';password='synthetic long password A1';new_password='synthetic replacement password B2'
    oidc_client='synthetic-oidc-tenant';oidc_secret=secrets.token_urlsafe(32);introspection=secrets.token_urlsafe(32)
    static_client='tenant-static-client';introspector='tenant-introspector'
    codes={}
    claim_email={}
    claim_verified={}
    claim_fault={}
    class Provider(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def send_json(self,value,status=200):
            body=json.dumps(value).encode()
            self.send_response(status);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(body)
        def do_GET(self):
            if self.path=='/.well-known/openid-configuration':
                self.send_json({'issuer':provider,'authorization_endpoint':provider+'/auth','token_endpoint':provider+'/token','jwks_uri':provider+'/jwks','response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256'],'token_endpoint_auth_methods_supported':['client_secret_basic'],'scopes_supported':['openid','email'],'code_challenge_methods_supported':['S256']})
            elif self.path=='/jwks':
                self.send_json({'keys':[{'kty':'RSA','kid':'fixture','use':'sig','alg':'RS256','n':b64(modulus),'e':'AQAB'}]})
            else:self.send_error(404)
        def do_POST(self):
            if self.path!='/token':self.send_error(404);return
            auth='Basic '+base64.b64encode((oidc_client+':'+oidc_secret).encode()).decode()
            if self.headers.get('Authorization')!=auth:self.send_json({'error':'invalid_client'},401);return
            p=urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            record=codes.pop(p.get('code',[''])[0],None)
            if not record or p.get('grant_type')!=['authorization_code'] or p.get('redirect_uri')!=[issuer+'/signin/callback'] or pkce(p.get('code_verifier',[''])[0])!=record[0]['code_challenge']:
                self.send_json({'error':'invalid_grant'},400);return
            params,subject=record
            now=int(time.time());access=secrets.token_urlsafe(32)
            # Both signed subjects intentionally claim identical verified email.
            # The application must never join them by email.
            claims={'iss':provider,'sub':subject,'aud':oidc_client,'iat':now,'exp':now+300,'nonce':params['nonce'],'at_hash':b64(hashlib.sha256(access.encode()).digest()[:16]),'email':claim_email.get(subject,email),'email_verified':claim_verified.get(subject,True)}
            if claim_fault.get(subject)=='nonce':claims['nonce']='wrong-signed-nonce'
            jwt=b64(json.dumps({'alg':'RS256','typ':'JWT','kid':'fixture'}).encode())+'.'+b64(json.dumps(claims).encode())
            sig=subprocess.check_output(['openssl','dgst','-sha256','-sign',str(key)],input=jwt.encode())
            self.send_json({'access_token':access,'token_type':'Bearer','expires_in':300,'id_token':jwt+'.'+b64(sig)})
    httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Provider);provider=f'http://127.0.0.1:{httpd.server_port}'
    threading.Thread(target=httpd.serve_forever,daemon=True).start()
    context=ssl.create_default_context(cafile=str(ca_cert))
    if family_proxy or gateway_port:
        # Keep the exact canonical HTTPS Host and TLS SNI/certificate while
        # connecting the synthetic owner/MCP test client directly to the
        # configured loopback backend. Only the native Agent's opaque TCP
        # front path is interrupted; all actual server authorization stays on.
        class BackendConnection(http.client.HTTPSConnection):
            def __init__(self,*args,**kwargs):
                super().__init__(*args,**kwargs)
                def connect_backend(address,*args,**kwargs):
                    assert address==('localhost',urllib.parse.urlparse(issuer).port)
                    return socket.create_connection(('127.0.0.1',int(addr.split(':')[1])),*args,**kwargs)
                self._create_connection=connect_backend
        class BackendHTTPS(urllib.request.HTTPSHandler):
            def https_open(self,request):return self.do_open(BackendConnection,request,context=self._context)
        handler=BackendHTTPS(context=context)
    else:handler=urllib.request.HTTPSHandler(context=context)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),handler,NoRedirect())
    def req(path,*,obj=None,form=None,headers=None,requester=None,binary=None,binary_response=False):
        h=dict(headers or {})
        if binary is not None:h['Content-Type']='application/octet-stream';data=binary
        elif form is not None:h['Content-Type']='application/x-www-form-urlencoded';data=urllib.parse.urlencode(form).encode()
        elif obj is not None:h['Content-Type']='application/json';data=json.dumps(obj).encode()
        else:data=None
        try:r=(requester or opener).open(urllib.request.Request(issuer+path,data=data,headers=h),timeout=15)
        except urllib.error.HTTPError as e:r=e
        with r:
            data=r.read()
            if binary_response:return r.status,data,r.headers
            raw=data.decode()
            try:body=json.loads(raw) if raw else {}
            except ValueError:body={'raw':raw}
            return r.status,body,r.headers
    base={'AIC_NAMED_HTTPS_MODE':'fixture','AIC_NAMED_DCR':'1','AIC_NAMED_DCR_HTTPS_REDIRECTS':json.dumps(anti_callbacks+[unrelated_callback]),'AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_AUTH_CLIENT_ID':static_client,'AIC_AUTH_REDIRECT':redirect,'AIC_AUTH_OWNER_SUBJECT':old_subject,'AIC_AUTH_INTROSPECTION_ID':introspector,'AIC_AUTH_INTROSPECTION_SECRET':introspection,'AIC_OIDC_ISSUER':provider,'AIC_OIDC_CLIENT_ID':oidc_client,'AIC_OIDC_CLIENT_SECRET':oidc_secret,'AIC_OIDC_OWNER_SUBJECT':old_subject,'AIC_OIDC_MOCK_LOOPBACK':'1','AIC_AUTH_DB':str(authdb),'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':introspector,'AIC_OAUTH_CLIENT_SECRET':introspection,'AIC_OAUTH_OWNER_SUBJECT':old_subject,'AIC_TLS_CERT':str(cert),'AIC_TLS_KEY':str(tls_key),'AIC_TLS_CA':str(ca_cert)}
    if routed_fixture:base['AIC_TEST_PUBLIC_DIRECT_ROUTED']='1'
    if os.environ.get('AIC_TEST_SHARED_SPACE')=='1':base['AIC_TEST_SHARED_SPACE']='1'
    if os.environ.get('AIC_TEST_DEVICE_MEMORY')=='1':base['AIC_TEST_DEVICE_MEMORY']='1'
    if os.environ.get('AIC_TEST_SHARED_HTTP')=='1':base['AIC_TEST_SHARED_HTTP']='1'
    if os.environ.get('AIC_TEST_SHARED_CLUSTER')=='1':base['AIC_TEST_SHARED_CLUSTER']='1'
    if os.environ.get('AIC_TEST_SHARED_CLUSTER_TRACE')=='1':base['AIC_TEST_SHARED_CLUSTER_TRACE']='1'
    if family_proxy:base['AIC_NAMED_LOOPBACK_PROXY']='1'
    tenant={**base,'AIC_TENANT_MODE':'1','AIC_ACCOUNT_REGISTRATION':'1','AIC_ACCOUNT_TEST_MAIL_DIR':str(maildir)}
    # Operator hash is scoped solely to synthetic fixtures; never production.
    from operator_console_matrix import PHC as OPERATOR_PHC
    tenant['AIC_OPERATOR_PASSWORD_HASH']=OPERATOR_PHC
    if os.environ.get('AIC_TEST_HOT_RELOAD')=='1':
        root=pathlib.Path(os.environ['AIC_TEST_COMPONENT_ROOT']).resolve()
        assert root.is_relative_to(pathlib.Path(os.environ['RUNNER_TEMP']).resolve())
        tenant['AIC_COMPONENT_RELEASE_ROOT']=str(root)
    proc=None
    def launch(env,bind=addr,binary=None):
        p=subprocess.Popen([str(binary or BIN/'server'),bind,str(relaydb)],env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        marker=p.stdout.readline()
        # An empty Web channel is valid; its watcher may announce the embedded
        # fallback before the server's readiness marker. Accept only that
        # exact diagnostic in this explicitly configured synthetic fixture.
        if env.get('AIC_WEB_RELEASE_ROOT') and marker.strip()=='Web activation unavailable; retaining last verified dashboard or embedded fallback':
            marker=p.stdout.readline()
        expected='named HTTPS private-proxy candidate' if routed_fixture else 'named HTTPS loopback candidate'
        if expected not in marker:
            p.terminate();p.wait(timeout=8)
            raise AssertionError('named tenant startup failed: '+marker.strip()[:240])
        return p
    def stop(p):
        p.terminate();p.wait(timeout=8)
        if p.stdout is not None and (os.environ.get('AIC_TEST_CLUSTER_ROUTE')=='1' or os.environ.get('AIC_TEST_SHARED_CLUSTER_TRACE')=='1'):
            output=p.stdout.read()
            if isinstance(output,bytes):output=output.decode(errors="replace")
            categories=[]
            for line in output.splitlines():
                if os.environ.get('AIC_TEST_SHARED_CLUSTER_TRACE')=='1' and line.startswith(("AIC_SYNTHETIC_CLUSTER_FORWARD ","AIC_SYNTHETIC_CLUSTER_TRANSFER ")):
                    print(line,flush=True)
                # Only static production-safe result migration categories;
                # no credentials, IDs, command arguments, payloads or errors.
                if re.fullmatch(r'cluster retained result stage=[a-z0-9_-]{1,60}',line) and line not in categories:
                    categories.append(line)
            for line in categories[:32]:print(line,flush=True)
    def cookie(h,name):
        return next(v.split(';')[0] for v in h.get_all('Set-Cookie') if v.startswith(name+'='))
    def flow_finish(url,flow,subject,session=None,callback=None,language=None):
        target=urllib.parse.urlparse(url)
        assert target.scheme+'://'+target.netloc+target.path==provider+'/auth'
        params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        nonce=secrets.token_urlsafe(32);codes[nonce]=(params,subject)
        path='/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':nonce})
        headers={'Cookie':flow+('; '+session if session else '')}
        if language:headers['Accept-Language']=language
        return (callback or req)(path,headers=headers)
    def google(subject,start=None,callback=None,language=None):
        st,_,h=(start or req)('/signin/dashboard');assert st==303
        return flow_finish(h['Location'],cookie(h,'__Secure-aic_oidc_flow'),subject,callback=callback,language=language)
    def session(cs):
        st,b,_=req('/admin/session',headers={'Cookie':cs});assert st==200
        return b
    def consent(cs,client,callback=redirect,*,expect_alias=False):
        verifier=secrets.token_urlsafe(32)
        params={'response_type':'code','client_id':client,'redirect_uri':callback,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(verifier)}
        st,b,_=req('/authorize?'+urllib.parse.urlencode(params),headers={'Cookie':cs,'Accept':'text/html'})
        assert st==200 and 'name="consent_id"' in b['raw']
        if expect_alias:assert 'name="client_alias"' in b['raw']
        ident=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        csrf=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        return ident,csrf,params,verifier
    def decide(cs,ident,csrf,alias=None):
        form={'consent_id':ident,'csrf':csrf,'decision':'allow'}
        if alias is not None: form['client_alias']=alias
        return req('/authorize/browser-decision',form=form,headers={'Cookie':cs,'Origin':issuer})
    def exchange(cs,client,pre=None,alias=None):
        ident,csrf,params,v=pre or consent(cs,client)
        st,_,h=decide(cs,ident,csrf,alias);assert st in (302,303)
        q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        assert q['state']==[params['state']]
        st,b,_=req('/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':params['redirect_uri'],'resource':resource,'code':q['code'][0],'code_verifier':v})
        assert st==200
        return b['access_token'],b['refresh_token']
    def introspect(token):
        basic=base64.b64encode((introspector+':'+introspection).encode()).decode()
        st,b,_=req('/introspect',form={'token':token,'token_type_hint':'access_token'},headers={'Authorization':'Basic '+basic})
        assert st==200
        return b
    def refresh(token,client):
        return req('/token',form={'grant_type':'refresh_token','client_id':client,'resource':resource,'refresh_token':token})
    def first_google_registration_matrix(label,client,existing_ids,peer=None):
        prefix=secrets.token_hex(8)
        def subject(suffix,mail=None):
            principal='google-registration-'+prefix+'-'+suffix
            claim_email[principal]=mail or prefix+'-'+suffix+'@example.invalid'
            return principal
        def normal(principal,start=None,callback=None):
            return google(principal,start=start,callback=callback)
        def denial(reply,expected=None):
            st,b,h=reply
            assert st==401 and 'text/html' in h.get('Content-Type','') and h['Cache-Control']=='no-store'
            assert 'raw' in b and (expected is None or expected in b['raw'])
            assert not any(v.startswith('__Host-aic_oidc_session=') for v in h.get_all('Set-Cookie',[]))
        first=subject('first')
        st,_,h=normal(first,callback=peer);assert st==303 and h['Location']=='/'
        C=cookie(h,'__Host-aic_oidc_session')
        assert session(C)['authenticated'] and session(C)['account_type']=='google'
        Ctoken,_=exchange(C,client)
        Cid=introspect(Ctoken)['account_id']
        check(label+' first verified Google subject creates independent fresh account',Cid not in existing_ids and req('/devices',headers={'Cookie':C})[:2]==(200,[]))
        st,_,h=normal(first,start=peer,callback=req);assert st==303
        C2=cookie(h,'__Host-aic_oidc_session')
        C2token,_=exchange(C2,client)
        check(label+' exact already registered principal signs in again without another account',introspect(C2token)['account_id']==Cid)
        switch=subject('switch-other-account')
        # Start with no cookies; another valid browser session may appear in a
        # second tab before callback. It must not create a different account.
        st,_,h=req('/signin/dashboard');assert st==303
        denial(flow_finish(h['Location'],cookie(h,'__Secure-aic_oidc_flow'),switch,session=C2),'Sign out')
        claim_verified[switch]=False
        denial(normal(switch),'verified Google email')
        check(label+' valid different browser session prevents account switch and creation',True)
        # Sign in directly from a disconnected AI client's OAuth flow too.
        fresh=subject('consent-origin')
        v=secrets.token_urlsafe(32)
        params={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(v)}
        st,b,_=req('/authorize?'+urllib.parse.urlencode(params));assert st==200
        ident=b['consent_id'];query=urllib.parse.urlencode({'consent_id':ident})
        st,_,h=(peer or req)('/signin/start?'+query);assert st==303
        st,_,h=flow_finish(h['Location'],cookie(h,'__Secure-aic_oidc_flow'),fresh,callback=req)
        assert st==303 and h['Location']=='/authorize/resume?'+query
        cs=cookie(h,'__Host-aic_oidc_session')
        st,b,_=(peer or req)(h['Location'],headers={'Cookie':cs});assert st==200
        csrf=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        token,_=exchange(cs,client,pre=(ident,csrf,params,v))
        check(label+' first verified Google login from disconnected AI client completes exact PKCE exchange',introspect(token)['account_id'] not in [Cid,*existing_ids])
        # Prove actual populated tenant data, not only distinct account IDs.
        space_path='/account/shared-spaces';csrf_C2=session(C2)['csrf']
        st,space,_=account(space_path,{'name':'Google registration isolation fixture'},cs=C2,csrf=csrf_C2);assert st==200
        path=space_path+'/'+space['id']
        check(label+' newly registered Google sibling sees no private space and cannot mutate it',any(v['id']==space['id'] for v in req(space_path,headers={'Cookie':C2})[1]['spaces']) and req(space_path,headers={'Cookie':cs})[1]['spaces']==[] and account(path+'/rename',{'name':'Foreign change'},cs=cs,csrf=session(cs)['csrf'])[0]==404)
        # The signed-old Cloud interoperability run uses its own disposable
        # database and must keep it free of deletion tombstones until the
        # obsolete process joins. The new account is synthetic and isolated;
        # deleting this fixture space here would intentionally block that
        # later compatibility check. All other matrices still test deletion.
        if os.environ.get('AIC_TEST_CLUSTER_MIXED_OLD_ONLY')!='1':
            assert account(path+'/delete',{},cs=C2,csrf=csrf_C2)[0]==200
        else:
            assert any(v['id']==space['id'] for v in req(space_path,headers={'Cookie':C2})[1]['spaces'])
        denial(google(subject('local-conflict',email),language='zh-CN'), '该邮箱已属于现有账号')
        denial(google(subject('google-conflict',claim_email[first]),language='en'),'existing account')
        check(label+' same local or Google claimed mailbox never auto-links, errors localized',True)
        denial(req('/signin/callback?error=access_denied&error_description=%3Cprivate-marker%3E',headers={'Accept-Language':'zh-CN'}))
        denied_reply=req('/signin/callback?error=access_denied&error_description=%3Cprivate-marker%3E')
        assert 'private-marker' not in denied_reply[1]['raw']
        unverified=subject('unverified');claim_verified[unverified]=False
        denial(normal(unverified),'verified Google email')
        bad=subject('bad-signed-nonce');claim_fault[bad]='nonce'
        denial(normal(bad),'could not be verified')
        claim_fault.pop(bad);claim_verified[bad]=False
        denial(normal(bad),'verified Google email')
        check(label+' unverified or cryptographically invalid callback creates no account',True)
        # Independent real browser callbacks on A and B contend for the same
        # verified email; only one principal may commit registration.
        from concurrent.futures import ThreadPoolExecutor
        shared_mail=prefix+'-concurrent@example.invalid'
        p1=subject('racer-one',shared_mail);p2=subject('racer-two',shared_mail)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(normal,p1,None,peer);b=pool.submit(normal,p2,peer,req)
            outcomes=[a.result(timeout=30),b.result(timeout=30)]
        assert sorted(v[0] for v in outcomes)==[303,401],[(v[0],v[1]) for v in outcomes]
        loser=p1 if outcomes[0][0]==401 else p2
        denial(normal(loser),'existing account')
        check(label+' simultaneous different Google subjects claiming one email cannot both register',True)
        # Real email verification vs signed OIDC first login. No claim from a
        # pending mail challenge is authoritative until its proof commits.
        cross_mail=prefix+'-cross-channel@example.invalid'
        assert account('/account/register',{'email':cross_mail,'locale':'en'})[0]==202
        signup=wait_mail('signup',set(),cross_mail)
        cross=subject('cross-channel',cross_mail)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(normal,cross,peer,req)
            b=pool.submit(account,'/account/verify',{'token':signup,'password':password})
            login_reply=a.result(timeout=30);verify_reply=b.result(timeout=30)
        assert (login_reply[0]==303) != (verify_reply[0]==200), (login_reply[0],verify_reply[0])
        if login_reply[0]==303:
            assert account('/account/login',{'email':cross_mail,'password':password})[0]==401
        else:denial(normal(cross),'existing account')
        check(label+' simultaneous verified email and Google registration cannot split mailbox ownership',True)
    def anti_registration(callbacks):
        status,body,_=req('/register',obj={'client_name':'Synthetic public web client','redirect_uris':callbacks,'token_endpoint_auth_method':'none'})
        assert status==201 and body['application_type']=='web' and body['token_endpoint_auth_method']=='none'
        return body['client_id']
    def anti_basic(client,secret=''):
        return {'Authorization':'Basic '+base64.b64encode((client+':'+secret).encode()).decode()}
    def anti_refresh(credential,client=None,audience=None,headers=None,scope=None):
        form={'grant_type':'refresh_token','refresh_token':credential}
        if client is not None:form['client_id']=client
        if audience is not None:form['resource']=audience
        if scope is not None:form['scope']=scope
        return req('/token',form=form,headers=headers)
    def anti_matrix(cs,csrf,strict_client,strict_refresh,backend):
        google_callback='https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-synthetic-a'
        google_other='https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-synthetic-b'
        google_client=anti_registration([google_callback])
        google_ident,google_csrf,google_params,google_verifier=consent(cs,google_client,google_callback)
        status,_,header=decide(cs,google_ident,google_csrf);assert status in (302,303)
        assert header['Location'].startswith(google_callback+'?')
        google_code=urllib.parse.parse_qs(urllib.parse.urlparse(header['Location']).query)['code'][0]
        google_form={'grant_type':'authorization_code','client_id':google_client,'redirect_uri':google_callback,'resource':resource,'code':google_code,'code_verifier':google_verifier}
        check(backend+' Gemini callback exact binding rejects another user-bound URI',req('/token',form={**google_form,'redirect_uri':google_other})[0]==400)
        google_access,google_refresh=exchange(cs,google_client,consent(cs,google_client,google_callback))
        check(backend+' Gemini dynamic DCR callback and PKCE code exchange',introspect(google_access)['active'])
        for bad in ['https://oauth-redirect.googleusercontent.com.evil.invalid/r/synthetic','https://oauth-redirect.googleusercontent.com/r/x?next=evil','https://oauth-redirect.googleusercontent.com/r/x/y']:
            check(backend+' rejects unauthorized Gemini-like redirect',req('/register',obj={'redirect_uris':[bad],'token_endpoint_auth_method':'none'})[0]==400)
        one=anti_registration(anti_callbacks+[unrelated_callback])
        two=anti_registration([anti_callbacks[1]])
        ordinary=anti_registration([unrelated_callback])
        def issue(client,callback):
            return exchange(cs,client,consent(cs,client,callback))
        # Exact official callback grants use normal PKCE code exchange and
        # remain public (no client secret). Test omitted resource only in refresh.
        at,rt=issue(one,anti_callbacks[0]); at2,rt2=issue(two,anti_callbacks[1])
        unrelated_at,unrelated_rt=issue(ordinary,unrelated_callback)
        mixed_at,mixed_rt=issue(one,unrelated_callback)
        check(backend+' strict native and unrelated web clients still require resource',anti_refresh(strict_refresh,strict_client)[0]==400 and anti_refresh(unrelated_rt,ordinary)[0]==400)
        check(backend+' unrelated redirect on otherwise eligible client is not compatible',anti_refresh(mixed_rt,one)[0]==400 and introspect(mixed_at)['active'])
        check(backend+' explicit empty or incorrect resource never inferred',anti_refresh(rt,one,'')[0]==400 and anti_refresh(rt,one,'https://foreign.invalid/mcp')[0]==400)
        duplicate=[('grant_type','refresh_token'),('refresh_token',rt),('client_id',one),('resource',resource),('resource',resource)]
        check(backend+' duplicate resource rejected',req('/token',form=duplicate)[0]==400)
        check(backend+' nonempty Basic password and malformed Basic rejected',anti_refresh(rt,one,headers=anti_basic(one,'secret'))[0]==400 and anti_refresh(rt,one,headers={'Authorization':'Basic !!!'})[0]==400)
        check(backend+' conflicting Basic and body IDs and wrong scope rejected',anti_refresh(rt,two,headers=anti_basic(one))[0]==400 and anti_refresh(rt,one,scope='mcp:admin')[0]==400)
        check(backend+' wrong client cannot redeem another active refresh',anti_refresh(rt,two,headers=anti_basic(two))[0]==400 and introspect(at)['active'])
        check(backend+' strict native Basic remains rejected',anti_refresh(strict_refresh,strict_client,resource,anti_basic(strict_client))[0]==400)
        # Code exchange must never inherit the refresh-only compatibility rule.
        ident,csrf_code,params,verifier=consent(cs,one,anti_callbacks[0])
        status,_,h=decide(cs,ident,csrf_code);assert status in (302,303)
        code=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)['code'][0]
        form={'grant_type':'authorization_code','client_id':one,'redirect_uri':params['redirect_uri'],'code':code,'code_verifier':verifier}
        check(backend+' authorization code still requires explicit resource and rejects Basic',req('/token',form=form)[0]==400 and req('/token',form={**form,'resource':resource},headers=anti_basic(one))[0]==400)
        status,body,_=req('/token',form={**form,'resource':resource});assert status==200
        issued_at,issued_rt=body['access_token'],body['refresh_token']
        status,result,_=anti_refresh(rt,one)
        assert status==200, f'{backend} omitted-resource refresh rejected: HTTP {status} / {result.get("error","unknown")}'
        check(backend+' omitted-resource public refresh succeeds',introspect(result['access_token'])['aud']==resource)
        # Matching Basic form identifier is permitted; Basic-only exact ID is
        # allowed with empty password. Both continue rotation/replay defense.
        status,rotated,_=anti_refresh(result['refresh_token'],one,resource,anti_basic(one))
        check(backend+' exact Basic plus matching form ID refresh succeeds',status==200 and introspect(rotated['access_token'])['active'])
        status,second,_=anti_refresh(rt2,headers=anti_basic(two))
        check(backend+' Basic-only ID with omitted resource on second official callback works',status==200 and introspect(second['access_token'])['aud']==resource)
        check(backend+' replay of old exact compatible token revokes only its family',anti_refresh(rt,headers=anti_basic(one))[0]==400 and not introspect(rotated['access_token'])['active'] and introspect(second['access_token'])['active'] and anti_refresh(rotated['refresh_token'],one)[0]==400)
        check(backend+' unrelated and independent family remain active',introspect(unrelated_at)['active'] and introspect(mixed_at)['active'] and introspect(issued_at)['active'])
        # Revoke exact browser grant, then ensure compatibility cannot revive it.
        assert account('/account/clients/revoke',{'client_id':two},cs,csrf)[0]==200
        check(backend+' revoked compatible refresh never resurrected',anti_refresh(second['refresh_token'],headers=anti_basic(two))[0]==400 and not introspect(second['access_token'])['active'])
        assert account('/account/clients/revoke',{'client_id':one},cs,csrf)[0]==200
        assert account('/account/clients/revoke',{'client_id':ordinary},cs,csrf)[0]==200
        check(backend+' exact revocation preserves independent strict client',anti_refresh(issued_rt,one)[0]==400 and anti_refresh(unrelated_rt,ordinary,resource)[0]==400)
    def scalability_pages(cs,csrf,foreign,foreigncsrf,protected,backend,registered_ids=None):
        if registered_ids is None:
            registered_ids=[]
            for n in range(66):
                st,body,h=req('/register',obj={'client_name':f'Pagination synthetic {n}','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
                if st==429:
                    # Only the real public short-window abuse guard may delay
                    # registration; never assert a fabricated total cap removal.
                    assert h.get('Retry-After')=='60'
                    time.sleep(60)
                    st,body,_=req('/register',obj={'client_name':f'Pagination synthetic {n}','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
                assert st==201
                registered_ids.append(body['client_id'])
            check('actual public DCR succeeds beyond former 64 lifetime count',len(set(registered_ids))==66)
        selected=registered_ids[:21]
        for ident in selected:exchange(cs,ident)
        for _ in range(33):exchange(cs,selected[0])
        seen=set();after=None;pages=0
        while True:
            path='/account/clients'+('?'+urllib.parse.urlencode({'after_client':after}) if after else '')
            st,body,_=req(path,headers={'Cookie':cs});assert st==200
            assert len(body['clients'])<=20
            for row in body['clients']:
                assert row['client_id'] not in seen;seen.add(row['client_id'])
            pages+=1;after=body.get('next_client')
            if not after:break
            assert pages<10
        check(backend+' actual authorized client pagination traverses all distinct clients',set(selected).issubset(seen) and pages>=2)
        st,body,_=req('/account/clients?'+urllib.parse.urlencode({'client':selected[0]}),headers={'Cookie':cs})
        first=body['clients'][0];assert st==200 and first['grant_family_count']==34 and len(first['grant_families'])==32
        next=first['grant_families_next'];assert next
        st,body,_=req('/account/clients?'+urllib.parse.urlencode({'client':selected[0],'after_family':next}),headers={'Cookie':cs})
        last=body['clients'][0];assert st==200 and len(last['grant_families'])==2 and set(g['id'] for g in last['grant_families']).isdisjoint(g['id'] for g in first['grant_families'])
        selected_family=last['grant_families'][0]
        st,body,_=req('/account/clients?'+urllib.parse.urlencode({'client':selected[0],'before_family':last['grant_families_previous']}),headers={'Cookie':cs});assert st==200 and body['clients'][0]['grant_families']==first['grant_families']
        st,body,_=req('/account/clients?'+urllib.parse.urlencode({'client':selected[0],'after_family':next}),headers={'Cookie':foreign});assert st==200 and body['clients']==[]
        check(backend+' actual family cursor exact page and independent account, indexed extension',
              extend(foreign,foreigncsrf,selected[0],selected_family)[0]==409 and extend(cs,csrf,selected[0],selected_family)[0]==200)
        for ident in selected:assert revoke_client(cs,csrf,ident)[0]==200
        check(backend+' scoped revoke of paged registrations preserves existing authorizations',introspect(protected)['active'])
        return registered_ids
    def account(path,payload,cs=None,csrf=None,origin=issuer):
        headers={'Origin':origin}
        if cs:headers['Cookie']=cs
        if csrf:headers['X-AIC-CSRF']=csrf
        return req(path,obj=payload,headers=headers)
    def wait_mail(purpose,known,recipient=None):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            for path in maildir.glob('*.json'):
                if path in known:continue
                try:record=json.loads(path.read_text())
                except (OSError,ValueError):continue
                if record.get('purpose')==purpose and (recipient is None or record.get('email')==recipient):
                    assert path.stat().st_mode&0o777==0o600 and record['email']==(recipient or email)
                    known.add(path);path.unlink()
                    return record['token']
            time.sleep(.05)
        raise AssertionError('synthetic transactional mail absent')
    def login(pw):
        st,b,h=account('/account/login',{'email':email,'password':pw});assert st==200 and b['authenticated']
        raw=cookie(h,'__Host-aic_account_session')
        header=next(v for v in h.get_all('Set-Cookie') if v.startswith('__Host-aic_account_session='))
        assert all(x in header for x in ('Max-Age=604800','Secure','HttpOnly','SameSite=Lax','Path=/'))
        return raw,b['csrf']
    def logout(cs):
        csrf=session(cs)['csrf']
        return req('/signin/logout',form={'consent_id':'','csrf':csrf},headers={'Origin':issuer,'Cookie':cs})
    try:
        if os.environ.get('AIC_TEST_WEB_ACTIVATION')=='1':
            from web_channel_http import setup as web_setup, exercise as web_exercise
            fixture=web_setup(td)
            proc=launch({**base,'AIC_WEB_RELEASE_ROOT':str(fixture[0]),'AIC_WEB_RELEASE_PUBLIC_KEY_HEX':fixture[1]})
            web_exercise(req,fixture,proc,check)
            raise SystemExit(0)
        if os.environ.get('AIC_TEST_CLUSTER_ROUTE')=='1':
            assert not routed_fixture and not family_proxy
            split_plane=os.environ.get('AIC_TEST_CONNECTION_PLANE')=='1'
            shared_only=os.environ.get('AIC_TEST_CLUSTER_SHARED_ONLY')=='1'
            assert not shared_only or (os.environ.get('AIC_TEST_SHARED_CLUSTER')=='1' and (not gateway_port or local_copy))
            cluster_pg=os.environ['AIC_TEST_CLUSTER_PG_URL']
            parsed=urllib.parse.urlsplit(cluster_pg)
            assert parsed.hostname in ('localhost','127.0.0.1')
            if split_plane:
                assert parsed.path in ('/aic_cluster_plane','/aic_cluster_plane_single','/aic_cluster_handoff','/aic_cluster_legacy_plane','/aic_cluster_plane_dynamic')
            else:
                assert parsed.path==('/aic_cluster_abuse' if os.environ.get('AIC_TEST_ABUSE_ONLY')=='1' else ('/aic_cluster_http_mixed' if os.environ.get('AIC_TEST_CLUSTER_MIXED_OLD_ONLY')=='1' else '/aic_cluster_http'))
            cluster_env={**tenant,'AIC_DATABASE_BACKEND':'postgres','AIC_POSTGRES_URL':cluster_pg,
                         'AIC_POSTGRES_TLS':'disable','AIC_NAMED_LOOPBACK_PROXY':'1',
                         'AIC_TEST_CLUSTER_MODE':'1',
                         'AIC_DEVICE_TREE_ENABLED':'1'}
            if split_plane:
                assert gateway_port and not shared_only
                cluster_env['AIC_SERVICE_ROLE']='business'
            if os.environ.get('AIC_TEST_ABUSE_ONLY')=='1':
                cluster_env.update(AIC_ABUSE_CALLS_PER_SECOND='1', AIC_ABUSE_CALL_BURST='4')
            if os.environ.get('AIC_TEST_FORWARD_FAULTS')=='1':
                fault_dir=td/'forward-faults';fault_dir.mkdir(mode=0o700)
                cluster_env['AIC_TEST_FORWARD_FAULT_DIR']=str(fault_dir)
            for env_key in ('AIC_TEST_NATS_ENDPOINT','AIC_TEST_NATS_USER','AIC_TEST_NATS_PASSWORD','AIC_TEST_NATS_CA'):
                cluster_env[env_key]=os.environ[env_key]
            def control(path,op,peer=None):
                args={'op':op}
                if peer is not None:args['peer']=peer
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(12);sock.connect(str(path));sock.sendall(json.dumps(args).encode()+b'\n')
                    raw=sock.makefile('rb').readline(4096)
                    return json.loads(raw)
            a_socket=td/'a.sock';b_socket=td/'b.sock';c_socket=td/'c.sock'
            if os.environ.get('AIC_TEST_SHARED_CLUSTER')=='1':
                # This share fixture requires an unambiguous verified recipient;
                # other standalone fixtures explicitly prove duplicate-email denial.
                claim_email[old_subject]='synthetic-cluster-owner@example.invalid'
            if os.environ.get('AIC_TEST_SCOPED_DYNAMIC_CLUSTER')=='1':
                assert split_plane and parsed.path=='/aic_cluster_plane_dynamic' and not shared_only
                pg_container=os.environ['AIC_TEST_PG_CONTAINER'];assert re.fullmatch('[a-f0-9]{64}',pg_container)
                # Prepare actual fresh named PostgreSQL schemas off-line, then
                # mark only the isolated empty synthetic fixture, no real data.
                preparer=launch({**tenant,'AIC_DATABASE_BACKEND':'postgres','AIC_POSTGRES_URL':cluster_pg,'AIC_POSTGRES_TLS':'disable','AIC_NAMED_LOOPBACK_PROXY':'1'})
                stop(preparer)
                query="BEGIN; DO $$ BEGIN IF EXISTS(SELECT 1 FROM aic_auth.shared_spaces) OR NOT EXISTS(SELECT 1 FROM aic_auth.account_credential_schema WHERE id=1 AND version=1) THEN RAISE EXCEPTION 'not an empty dynamic fixture'; END IF; END $$; INSERT INTO aic_auth.shared_space_scope_mode VALUES(1,extract(epoch FROM clock_timestamp())::bigint); UPDATE aic_auth.account_credential_schema SET version=3 WHERE id=1 AND version=1; COMMIT;"
                subprocess.run(['docker','exec',pg_container,'psql','-X','-v','ON_ERROR_STOP=1','-U','aic_ci','-d','aic_cluster_plane_dynamic','-c',query],check=True,capture_output=True,text=True)
                cluster_env.update(AIC_TEST_SCOPED_DYNAMIC_FIXTURE='1',AIC_SHARED_SCOPE_RULES_PREVIEW='1')
            proc=launch(cluster_env if shared_only else {**cluster_env,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(a_socket)})
            if not shared_only:
                cli_env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_CLUSTER_CONTROL_SOCKET':str(a_socket)}
                cli=subprocess.run([str(BIN/'server'),'cluster-control','status'],env=cli_env,capture_output=True,text=True,timeout=15)
                check('actual built-in local operator status matches owner-only socket',cli.returncode==0 and json.loads(cli.stdout)==control(a_socket,'status'))
                # A different trust root still permits a syntactically valid
                # isolated named config, but cannot join the existing TLS peer.
                bad_tls=td/'wrong-peer-ca';bad_tls.mkdir(mode=0o700)
                bad_ca,_=ca(bad_tls)
                bad_socket=td/'wrong-peer.sock'
                bad_env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|cluster_env|{'AIC_TLS_CA':str(bad_ca),'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(bad_socket)}
                bad=subprocess.run([str(BIN/'server'),f'127.0.0.1:{port()}',str(relaydb)],env=bad_env,capture_output=True,text=True,timeout=30)
                check('cluster join with wrong peer TLS CA fails before operator socket/serving',bad.returncode!=0 and 'cluster peer TLS readiness verification failed' in bad.stderr and not bad_socket.exists())
                check('existing native Cloud remains ready after wrong peer CA refusal',control(a_socket,'status')['ready'])
            claim_email[old_subject]='cluster-legacy-owner@example.invalid'
            st,_,h=google(old_subject);assert st==303
            A=cookie(h,'__Host-aic_oidc_session')
            csrf=session(A)['csrf']
            st,b,_=req('/register',obj={'client_name':'Cluster synthetic DCR','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
            assert st==201
            client=b['client_id']
            owner,owner_refresh=exchange(A,client)
            sibling,sibling_refresh=exchange(A,client)
            known=set()
            assert account('/account/register',{'email':email,'locale':'en'})[0]==202
            assert account('/account/verify',{'token':wait_mail('signup',known),'password':password})[0]==200
            B,bcsrf=login(password)
            foreign,foreign_refresh=exchange(B,client)
            foreign_sibling,foreign_sibling_refresh=exchange(B,client)
            cluster_tokens=[(owner,owner_refresh,A),(sibling,sibling_refresh,A),(foreign,foreign_refresh,B),(foreign_sibling,foreign_sibling_refresh,B)]
            cluster_identities=[introspect(token) for token,_,_ in cluster_tokens]
            def renew_cluster_tokens(minimum=180):
                assert 0 <= minimum <= 240
                for index,(token,refresh_token,cs) in enumerate(cluster_tokens):
                    actual=introspect(token)
                    if actual.get('active') and actual['exp']>int(time.time())+minimum:continue
                    def families():
                        st,body,_=req('/account/clients',headers={'Cookie':cs});assert st==200
                        return next(c['grant_families'] for c in body['clients'] if c['client_id']==client)
                    before=families()
                    st,body,_=refresh(refresh_token,client);assert st==200
                    next_token,next_refresh=body['access_token'],body['refresh_token']
                    fresh=introspect(next_token)
                    assert fresh['active'] and all(fresh.get(k)==cluster_identities[index].get(k) for k in ('account_id','client_id','sub','aud'))
                    assert families()==before
                    cluster_tokens[index]=(next_token,next_refresh,cs)
                return tuple(token for token,_,_ in cluster_tokens)
            # Independent same-account OAuth family for raw transfer
            # refresh/revocation; no production credentials or mint bypass.
            def new_cluster_http_family():
                token, refresh_token = exchange(B, client)
                identity = introspect(token)
                current = [token, refresh_token]
                assert identity['active']
                def rotate():
                    status, body, _ = refresh(current[1], client)
                    assert status == 200
                    current[:] = [body['access_token'], body['refresh_token']]
                    fresh = introspect(current[0])
                    assert fresh['active'] and all(fresh.get(k)==identity.get(k) for k in ('account_id','client_id','sub','aud'))
                    return current[0]
                def revoke():
                    assert peer_req('/revoke',form={'token':current[1],'client_id':client})[0]==200
                return token, rotate, revoke, introspect
            peer_port=port()
            class ClusterPeerConnection(http.client.HTTPSConnection):
                def __init__(self,*args,**kwargs):
                    super().__init__(*args,**kwargs)
                    def connect_peer(address,*args,**kwargs):
                        assert address==('localhost',urllib.parse.urlparse(issuer).port)
                        return socket.create_connection(('127.0.0.1',peer_port),*args,**kwargs)
                    self._create_connection=connect_peer
            class ClusterPeerHTTPS(urllib.request.HTTPSHandler):
                def https_open(self,request):
                    return self.do_open(ClusterPeerConnection,request,context=self._context)
            peer_opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),ClusterPeerHTTPS(context=context),NoRedirect())
            def peer_req(path,**kwargs):return req(path,requester=peer_opener,**kwargs)
            peer=launch(cluster_env if shared_only else {**cluster_env,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(b_socket)},f'127.0.0.1:{peer_port}')
            if split_plane:
                from connection_plane_matrix import exercise
                from cluster_gateway import Gateway
                connection_count=int(os.environ.get('AIC_TEST_CONNECTION_PLANE_NODES','1'))
                assert connection_count in (1,2)
                connection_ports=[port() for _ in range(connection_count)]
                control_paths=[c_socket]+([td/'d.sock'] if connection_count==2 else [])
                connections=[]
                gateway=None
                new_business=[]
                try:
                    legacy_split=os.environ.get('AIC_TEST_LEGACY_SPLIT_ONLY')=='1'
                    if legacy_split:
                        assert connection_count==2 and parsed.path=='/aic_cluster_legacy_plane'
                    for index,(connection_port,control_path) in enumerate(zip(connection_ports,control_paths)):
                        role='unified' if legacy_split and index==0 else 'connection'
                        connections.append(launch({**cluster_env,'AIC_SERVICE_ROLE':role,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(control_path)},f'127.0.0.1:{connection_port}'))
                    gateway=Gateway(td,gateway_port,int(addr.split(':')[1]),peer_port,ca_cert,connection_ports,cert,tls_key)
                    external=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),NoRedirect())
                    def public_req(path,**kwargs):return req(path,requester=external,**kwargs)
                    def replace(expected):
                        assert control(a_socket,'status')['node']==expected and control(a_socket,'status')['phase']=='sealed'
                        stop(proc)
                        socket_path=td/'new-business.sock'
                        new=launch({**cluster_env,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(socket_path)},addr)
                        new_business.append(new)
                        gateway.admin_state('a','ready')
                        return control(socket_path,'status')
                    class ConnectionHTTPS(http.client.HTTPSConnection):
                        def __init__(self,*args,**kwargs):
                            super().__init__(*args,**kwargs)
                            def connect_stable(address,*args,**kwargs):
                                assert address==('localhost',urllib.parse.urlparse(issuer).port)
                                return socket.create_connection(('127.0.0.1',connection_ports[0]),*args,**kwargs)
                            self._create_connection=connect_stable
                    class ConnectionHandler(urllib.request.HTTPSHandler):
                        def https_open(self,request):return self.do_open(ConnectionHTTPS,request,context=self._context)
                    connection_opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),ConnectionHandler(context=context),NoRedirect())
                    def connection_req(path,**kwargs):return req(path,requester=connection_opener,**kwargs)
                    def mixed_unified_probe(device,token,path,marker):
                        # Transitional role compatibility, not a claim that an
                        # obsolete binary can decode the new internal messages.
                        port_unified=port();sock_unified=td/'mixed-unified.sock'
                        unified=launch({**cluster_env,'AIC_SERVICE_ROLE':'unified','AIC_TEST_CLUSTER_CONTROL_SOCKET':str(sock_unified)},f'127.0.0.1:{port_unified}')
                        class UnifiedHTTPS(http.client.HTTPSConnection):
                            def __init__(self,*args,**kwargs):
                                super().__init__(*args,**kwargs)
                                def connect_unified(address,*args,**kwargs):
                                    assert address==('localhost',urllib.parse.urlparse(issuer).port)
                                    return socket.create_connection(('127.0.0.1',port_unified),*args,**kwargs)
                                self._create_connection=connect_unified
                        class UnifiedHandler(urllib.request.HTTPSHandler):
                            def https_open(self,request):return self.do_open(UnifiedHTTPS,request,context=self._context)
                        op=urllib.request.build_opener(urllib.request.ProxyHandler({}),UnifiedHandler(context=context),NoRedirect())
                        def unified_req(path,**kwargs):return req(path,requester=op,**kwargs)
                        def call(name,args):
                            st,body,_=unified_req('/mcp',obj={'jsonrpc':'2.0','id':78,'method':'tools/call','params':{'name':name,'arguments':args}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
                            assert st==200
                            if 'raw' in body:body=next(json.loads(line[6:]) for line in body['raw'].splitlines() if line.startswith('data: ') and json.loads(line[6:]).get('id')==78)
                            return body['result']
                        try:
                            role=control(sock_unified,'status')
                            assert role['service_role']=='unified' and role['ready'] and role['connections']==0
                            result=call('read_file',{'deviceId':device,'path':str(path)})
                            until=time.monotonic()+20
                            while result.get('structuredContent',{}).get('status') in ('pending','executing') and time.monotonic()<until:
                                result=call('get_tool_result',{'call_id':result['structuredContent']['call_id']})
                                time.sleep(.05)
                            assert not result.get('isError',False) and marker in json.dumps(result)
                            target=control(a_socket,'status')['node']
                            assert control(sock_unified,'begin',target)['ok']
                            until=time.monotonic()+25
                            while time.monotonic()<until:
                                done=control(sock_unified,'finish',target)
                                if done['ok']:break
                                time.sleep(.1)
                            assert done['ok'] and done['phase']=='sealed'
                            return True
                        finally:
                            if unified.poll() is None:stop(unified)
                    def pending_login():
                        status,_,head=public_req('/signin/dashboard')
                        assert status==303
                        url=head['Location'];flow=cookie(head,'__Secure-aic_oidc_flow')
                        def finish():
                            status,_,head=flow_finish(url,flow,old_subject,callback=public_req)
                            assert status==303 and head['Location']=='/'
                            session_cookie=cookie(head,'__Host-aic_oidc_session')
                            session_status,session_body,_=public_req('/admin/session',headers={'Cookie':session_cookie})
                            return session_status==200 and session_body['authenticated']
                        return finish
                    def connection_control(index,op,target=None):return control(control_paths[index],op,target)
                    def replace_connection(index,expected):
                        assert control(control_paths[index],'status')['node']==expected and control(control_paths[index],'status')['phase']=='sealed'
                        stop(connections[index])
                        next_socket=td/f'new-connection-{index}-{uuid.uuid4().hex[:8]}.sock'
                        new=launch({**cluster_env,'AIC_SERVICE_ROLE':'connection','AIC_TEST_CLUSTER_CONTROL_SOCKET':str(next_socket)},f'127.0.0.1:{connection_ports[index]}')
                        connections[index]=new;control_paths[index]=next_socket
                        gateway.admin_state(f'stable{index+1}','ready')
                        return control(next_socket,'status')
                    # v0.7.1 production already has commercial authority active.
                    # Exercise the actual new split topology under that same state,
                    # not merely the staged compatibility default. The dedicated
                    # fixture database is disposable; no production grants exist.
                    from membership_fixture import grant
                    for account_id in (cluster_identities[0]['account_id'],cluster_identities[2]['account_id']):
                        grant(account_id,int(time.time())+86400,pg_url=cluster_pg)
                    if connection_count==2 and os.environ.get('AIC_TEST_STANDBY_ONLY')!='1' and not legacy_split:
                        from operator_console_matrix import execute as operator_execute
                        operator_execute(req,issuer,cluster_identities[2]['account_id'],B,foreign,check,peer_req)
                    check('active Pro unlimited usage is authoritative across both business nodes',
                          all(worker('/account/usage',headers={'Cookie':cs})[1]['limit'] is None for worker in (req,peer_req) for cs in (A,B)))
                    exercise(public_req,req,peer_req,connection_req,issuer,ca_cert,A,csrf,B,bcsrf,owner,sibling,foreign,email,
                             lambda op,target=None:control(a_socket,op,target),
                             lambda op,target=None:control(b_socket,op,target),
                             lambda:[control(path,'status') for path in control_paths],gateway,replace,check,pending_login,mixed_unified_probe,connection_control,replace_connection,renew_cluster_tokens)
                finally:
                    if gateway:gateway.close()
                    for new in new_business:
                        if new.poll() is None:stop(new)
                    for connection in connections:
                        if connection.poll() is None:stop(connection)
                    if peer.poll() is None:stop(peer)
                raise SystemExit(0)
            @contextlib.contextmanager
            def old_cloud_peer():
                # Stage script verifies the exact signed immutable historical
                # binary before entering the isolated provider namespace.
                old_binary=pathlib.Path(os.environ['AIC_TEST_OLD_CLOUD_BIN']).resolve()
                assert not shared_only and not local_copy and old_binary.is_file() and os.access(old_binary,os.X_OK)
                old_port=port();old_socket=td/'old-cloud-v050.sock'
                old_env={k:v for k,v in cluster_env.items() if k not in ('AIC_TEST_SHARED_HTTP','AIC_TEST_SHARED_ATTACHMENT','AIC_DEVICE_TREE_ENABLED')}
                old=launch({**old_env,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(old_socket)},f'127.0.0.1:{old_port}',old_binary)
                class OldConnection(http.client.HTTPSConnection):
                    def __init__(self,*args,**kwargs):
                        super().__init__(*args,**kwargs)
                        def connect_old(address,*a,**kw):
                            assert address==('localhost',urllib.parse.urlparse(issuer).port)
                            return socket.create_connection(('127.0.0.1',old_port),*a,**kw)
                        self._create_connection=connect_old
                class OldHTTPS(urllib.request.HTTPSHandler):
                    def https_open(self,request):return self.do_open(OldConnection,request,context=self._context)
                old_opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),OldHTTPS(context=context),NoRedirect())
                def old_req(path,**kwargs):return req(path,requester=old_opener,**kwargs)
                try:
                    old_status=control(old_socket,'status');assert old_status['ready'] and old_status['connections']==0
                    assert old_req('/health/ready')[0]==200
                    yield old_req,OldConnection,old_status['node']
                    # Exact old native-free process can be drained and sealed
                    # using its original operator; no real routes are moved.
                    target=control(a_socket,'status')['node']
                    assert control(old_socket,'begin',target)['ok']
                    until=time.monotonic()+15
                    while time.monotonic()<until:
                        finished=control(old_socket,'finish',target)
                        if finished['ok']:break
                        time.sleep(.1)
                    assert finished['ok'] and finished['phase']=='sealed'
                finally:
                    if old.poll() is None:stop(old)
            def cloud_memory():
                result={}
                for label,cloud in (('a',proc),('b',peer)):
                    assert cloud.poll() is None, 'benchmark Cloud stopped'
                    try:
                        lines=pathlib.Path(f'/proc/{cloud.pid}/status').read_text().splitlines()
                        stat=pathlib.Path(f'/proc/{cloud.pid}/stat').read_text().rsplit(')',1)[1].split()
                    except (OSError,IndexError):return {}
                    values=[line.split()[1] for line in lines if line.startswith('VmRSS:')]
                    if len(values)!=1 or len(stat)<13:return {}
                    # Process-relative user+system CPU ticks, no cmdline/name.
                    result[label]=(int(values[0]),int(stat[11])+int(stat[12]))
                return result
            gateway=None
            try:
                if os.environ.get('AIC_TEST_ABUSE_ONLY')=='1':
                    from cluster_abuse_matrix import execute as abuse_execute
                    abuse_execute(req,peer_req,owner,sibling,foreign,check)
                    raise SystemExit(0)
                if not shared_only and not os.environ.get('AIC_TEST_CLUSTER_MIXED_OLD_ONLY')=='1':
                    from operator_console_matrix import execute as operator_execute
                    operator_execute(req,issuer,cluster_identities[2]['account_id'],B,foreign,check,peer_req)
                first_google_registration_matrix('cluster PostgreSQL',client,[cluster_identities[0]['account_id'],cluster_identities[2]['account_id']],peer_req)
                if gateway_port:
                    if local_copy:from cluster_local_gateway import Gateway
                    else:from cluster_gateway import Gateway
                    gateway=Gateway(td,gateway_port,int(addr.split(':')[1]),peer_port,ca_cert)
                gateway_opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),NoRedirect())
                def gateway_req(path,**kwargs):return req(path,requester=gateway_opener,**kwargs)
                if shared_only:
                    from cluster_route_matrix import execute as cluster_execute
                    cluster_execute(req,peer_req,lambda:peer,stop,issuer,resource,ca_cert,A,csrf,B,bcsrf,owner,sibling,foreign,client,check,None,None,gateway,gateway_req,share_email=email,member_sibling=foreign_sibling,renew_tokens=renew_cluster_tokens,
                                    http_connections=(BackendConnection,ClusterPeerConnection) if gateway_port else None,new_http_family=new_cluster_http_family,cloud_memory=cloud_memory,inspect_access=introspect)
                    raise SystemExit(0)
                a_status=control(a_socket,'status');b_status=control(b_socket,'status')
                check('gateway readiness only reports live ready nodes',req('/health/ready')[0]==200 and peer_req('/health/ready')[0]==200 and a_status['ready'] and b_status['ready'])
                c=launch({**cluster_env,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(c_socket)},f'127.0.0.1:{port()}')
                try:
                    check('idle third fixture node drains independently',control(c_socket,'begin',a_status['node'])['ok'])
                    cancelled=control(c_socket,'cancel',a_status['node'])
                    check('explicit abort reopens exact draining node',cancelled['ok'] and cancelled['phase']=='ready' and cancelled['ready'] and cancelled['peer'] is None)
                    check('drain can be safely retried after abort',control(c_socket,'begin',a_status['node'])['ok'])
                    # Finish is a two-phase seal: the durable gate closes,
                    # then the HTTPS listener and accepted streams retire.
                    # Even an idle node can require one more operator poll.
                    until=time.monotonic()+15
                    while time.monotonic()<until:
                        c_done=control(c_socket,'finish',a_status['node'])
                        if c_done['ok']:break
                        assert c.poll() is None and c_done['phase'] in ('draining','sealed'),c_done
                        time.sleep(.1)
                    assert c_done['ok'] and c_done['phase']=='sealed' and c_done['ingress_quiescent'] and c_done['ingress_connections']==0,c_done
                    check('empty drained node seals without stopping the process',c.poll() is None and control(c_socket,'finish',a_status['node'])['ok'])
                    # Actual operator status after more than the 10s heartbeat
                    # interval: the terminal seal must remain inspectable.
                    time.sleep(11)
                    sealed=control(c_socket,'status')
                    check('durably sealed node stays terminal after heartbeat interval',sealed['phase']=='sealed' and not sealed['ready'] and sealed['connections']==sealed['calls']==sealed['sessions']==sealed['transfers']==sealed['flows']==sealed['pending_handoffs']==0 and c.poll() is None and control(c_socket,'finish',a_status['node'])['ok'] and control(a_socket,'status')['ready'])
                finally:stop(c)
                # OIDC authorization starts on A, but completes on B. Wrong
                # browser cookie cannot consume the actual state.
                st,_,h=req('/signin/dashboard');assert st==303
                flow=cookie(h,'__Secure-aic_oidc_flow')
                target=urllib.parse.urlparse(h['Location'])
                op={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
                nonce=secrets.token_urlsafe(32);codes[nonce]=(op,old_subject)
                path='/signin/callback?'+urllib.parse.urlencode({'state':op['state'],'code':nonce})
                check('cluster OAuth wrong browser cannot consume real Google state',peer_req(path,headers={'Cookie':'__Secure-aic_oidc_flow=wrong'})[0]==401)
                st,_,h=peer_req(path,headers={'Cookie':flow});assert st==303
                C=cookie(h,'__Host-aic_oidc_session')
                check('cluster Google callback on peer preserves cookie and canonical redirect',h['Location']=='/' and session(C)['authenticated'])
                check('cluster OIDC state replay rejected',req(path,headers={'Cookie':flow})[0]==401)
                # Consent and code remain on A, with resume, decision and
                # exchange all arriving via the other actual HTTPS socket.
                ident,csrf2,params,v=consent(A,client)
                st,b,_=peer_req('/authorize/resume?'+urllib.parse.urlencode({'consent_id':ident}),headers={'Cookie':A})
                check('cluster consent resumes on peer',st==200 and ident in b['raw'])
                bad={'consent_id':ident,'csrf':csrf2,'decision':'allow'}
                st,_,_=peer_req('/authorize/browser-decision',form=bad,headers={'Cookie':B,'Origin':issuer})
                check('foreign browser cannot consume cluster consent',st in (400,403))
                st,_,h=peer_req('/authorize/browser-decision',form=bad,headers={'Cookie':A,'Origin':issuer})
                assert st in (302,303)
                out=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
                check('cluster consent decision preserved exact client state',out['state']==[params['state']])
                form={'grant_type':'authorization_code','client_id':client,'redirect_uri':params['redirect_uri'],'resource':resource,'code':out['code'][0],'code_verifier':v}
                st,b,_=peer_req('/token',form=form)
                check('cluster PKCE code exchange on other HTTPS node',st==200 and introspect(b['access_token'])['active'])
                check('cluster code replay refused at original node',req('/token',form=form)[0]==400)
                # Create a consent without a browser login on A. Google start,
                # callback, resume and decision can all enter B.
                v=secrets.token_urlsafe(32)
                params={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(v)}
                st,b,_=req('/authorize?'+urllib.parse.urlencode(params));assert st==200
                ident=b['consent_id']
                query=urllib.parse.urlencode({'consent_id':ident})
                st,_,h=peer_req('/signin/start?'+query);assert st==303
                flow=cookie(h,'__Secure-aic_oidc_flow')
                op={k:v[0] for k,v in urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query).items()}
                nonce=secrets.token_urlsafe(32);codes[nonce]=(op,old_subject)
                path='/signin/callback?'+urllib.parse.urlencode({'state':op['state'],'code':nonce})
                st,_,h=peer_req(path,headers={'Cookie':flow})
                check('cluster consent-origin Google state continues on peer',st==303 and h['Location']=='/authorize/resume?'+query)
                C=cookie(h,'__Host-aic_oidc_session')
                st,b,_=peer_req(h['Location'],headers={'Cookie':C});assert st==200
                csrf2=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
                st,_,h=peer_req('/authorize/browser-decision',form={'consent_id':ident,'csrf':csrf2,'decision':'allow'},headers={'Cookie':C,'Origin':issuer})
                assert st in (302,303)
                out=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
                st,b,_=peer_req('/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':out['code'][0],'code_verifier':v})
                check('cluster consent-origin Google completes exact PKCE exchange',st==200 and introspect(b['access_token'])['active'])
                # Account linking stays bound to the exact verified local
                # session and current password even when callback changes node.
                st,b,h=account('/account/link/google',{'email':email,'password':password},cs=B,csrf=bcsrf);assert st==200
                flow=cookie(h,'__Secure-aic_oidc_flow')
                op={k:v[0] for k,v in urllib.parse.parse_qs(urllib.parse.urlparse(b['url']).query).items()}
                nonce=secrets.token_urlsafe(32);codes[nonce]=(op,linked_subject)
                path='/signin/callback?'+urllib.parse.urlencode({'state':op['state'],'code':nonce})
                st,_,h=peer_req(path,headers={'Cookie':flow+'; '+B})
                check('cluster account link callback preserves exact local account',st==303 and h['Location']=='/?linked=google' and session(B)['authenticated'] and session(A)['authenticated'])
                def replace_sealed_node(which,expected):
                    # Only this disposable fixture's exact sealed process
                    # can be replaced. Ports and trusted TLS identity stay
                    # fixed; the new registry incarnation has a fresh ID.
                    global proc,peer,a_socket,b_socket
                    assert gateway and which in ('a','b')
                    old,old_socket,bind=(proc,a_socket,addr) if which=='a' else (peer,b_socket,f'127.0.0.1:{peer_port}')
                    status=control(old_socket,'status')
                    assert status['node']==expected and status['phase']=='sealed' and old.poll() is None,status
                    stop(old)
                    # Repeated rollovers replace a sealed process again.
                    # SIGTERM may leave its Unix socket inode; the production
                    # binder correctly refuses to unlink an existing path.
                    # Each exact sealed incarnation gets a fresh local path;
                    # never remove or reuse an unrelated or live socket.
                    new_socket=td/f'{which}-{expected}.sock'
                    assert not new_socket.exists() and not new_socket.is_symlink()
                    new=launch({**cluster_env,'AIC_TEST_CLUSTER_CONTROL_SOCKET':str(new_socket)},bind)
                    if which=='a':proc,a_socket=new,new_socket
                    else:peer,b_socket=new,new_socket
                    new_status=control(new_socket,'status')
                    assert new_status['node']!=expected and new_status['ready'],new_status
                    gateway.wait(which,'UP')
                    return new_status
                from cluster_route_matrix import execute as cluster_execute
                cluster_execute(req,peer_req,lambda:peer,stop,
                                issuer,resource,ca_cert,A,csrf,B,bcsrf,owner,sibling,foreign,client,check,
                                lambda op,peer=None:control(a_socket,op,peer),lambda op,peer=None:control(b_socket,op,peer),gateway,gateway_req,
                                replace_sealed_node if gateway else None,share_email=email,member_sibling=foreign_sibling,renew_tokens=renew_cluster_tokens,
                                    http_connections=(BackendConnection,ClusterPeerConnection) if gateway_port else None,new_http_family=new_cluster_http_family,
                                    old_cloud_peer=old_cloud_peer if os.environ.get('AIC_TEST_OLD_CLOUD_BIN') else None,cloud_memory=cloud_memory,inspect_access=introspect)
            finally:
                if gateway:gateway.close()
                if peer.poll() is None:stop(peer)
            raise SystemExit(0)
        proc=launch(base)
        st,_,h=google(old_subject);check('legacy signed Google owner creates existing browser session',st==303)
        A=cookie(h,'__Host-aic_oidc_session')
        st,b,_=req('/register',obj={'client_name':'shared synthetic DCR','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
        check('legacy DCR registration succeeds',st==201)
        shared=b['client_id']
        oldA,oldRefresh=exchange(A,shared)
        check('legacy introspection exact old subject',introspect(oldA)['sub']==old_subject)
        check('legacy account does not expose tenant client management routes',req('/account/clients',headers={'Cookie':A})[0]==404 and not session(A).get('authorized_clients',False))
        stop(proc)
        disabled={k:v for k,v in tenant.items() if k not in ('AIC_ACCOUNT_REGISTRATION','AIC_ACCOUNT_TEST_MAIL_DIR')}
        proc=launch(disabled)
        claim_email[old_subject]='migrated-owner@example.invalid'
        st,_,h=google(old_subject);assert st==303 and session(cookie(h,'__Host-aic_oidc_session'))['authenticated']
        no_registration='registration-disabled-fixture'
        claim_email[no_registration]='disabled-google@example.invalid'
        st,error_page,h=google(no_registration)
        check('registration disabled blocks first verified Google login but permits exact linked actor',st==401 and 'New account registration' in error_page['raw'] and 'text/html' in h['Content-Type'])
        stop(proc);proc=launch(tenant)
        claim_email.pop(old_subject,None)
        currentA=session(A)
        check('migrated prior browser session and old OAuth token stay valid',currentA['authenticated'] and introspect(oldA)['active'] and introspect(oldA)['sub']==old_subject and introspect(oldA)['account_id'])
        check('tenant account login/register readiness is explicit',currentA.get('email_login') is True and currentA.get('account_registration') is True and currentA.get('authorized_clients') is True and currentA.get('device_groups') is True)
        if os.environ.get('AIC_TEST_SCOPED_BOOT_ONLY')=='1':
            # Explicitly isolated temporary SQLite fixture; no production
            # activation control is exposed by the server candidate.
            import sqlite3
            old_binary=pathlib.Path(os.environ['AIC_TEST_SCOPED_OLD_CLOUD_BIN']).resolve()
            assert old_binary.is_file() and old_binary!=(BIN/'server').resolve()
            stop(proc);proc=None
            # Actual normal build must reject dynamic marker3 even if an
            # isolated fixture flag is accidentally set; no public route can
            # activate it. Use separate disposable copies, not the legacy test DB.
            dynamic_auth=td/'dynamic-boot-auth.sqlite';dynamic_relay=td/'dynamic-boot-relay.sqlite'
            for src,dst in [(authdb,dynamic_auth),(relaydb,dynamic_relay)]:
                with sqlite3.connect(src) as source, sqlite3.connect(dst) as target:source.backup(target)
                dst.chmod(0o600)
            with sqlite3.connect(dynamic_auth) as fixture:
                fixture.execute("INSERT INTO shared_space_scope_mode VALUES(1,?)",(int(time.time()),))
                fixture.execute("UPDATE account_credential_schema SET version=3 WHERE id=1 AND version=1")
            refused=subprocess.run([str(BIN/'server'),addr,str(dynamic_relay)],env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|tenant|{'AIC_AUTH_DB':str(dynamic_auth),'AIC_TEST_SCOPED_DYNAMIC_FIXTURE':'1'},capture_output=True,text=True,timeout=15)
            check('normal release build refuses dynamic marker3 before listener',refused.returncode!=0 and 'unsupported account credential schema' in refused.stderr)
            with sqlite3.connect(authdb) as fixture:
                assert fixture.execute("SELECT count(*) FROM shared_spaces").fetchone()[0]==0
                assert fixture.execute("SELECT version FROM account_credential_schema WHERE id=1").fetchone()[0]==1
                fixture.execute("INSERT INTO shared_space_scope_mode VALUES(1,?)",(int(time.time()),))
                fixture.execute("UPDATE account_credential_schema SET version=2 WHERE id=1 AND version=1")
            # The real historical binary must refuse before serving any
            # listener. A timeout would fail the test, not force old startup.
            old=subprocess.run([str(old_binary),addr,str(relaydb)],env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|tenant,capture_output=True,text=True,timeout=15)
            check('actual obsolete SQLite Cloud refuses scoped marker startup',old.returncode!=0 and 'unsupported account credential schema' in old.stderr)
            proc=launch({**tenant,'AIC_TEST_SCOPED_STATIC_FIXTURE':'1'})
            check('scoped candidate reopens exact marked account and personal session',session(A)['authenticated'] and introspect(oldA)['active'])
            st,created,_=account('/account/shared-spaces',{'name':'Scoped first'},cs=A,csrf=currentA['csrf']);assert st==200
            check('normal server build never exposes test scope apply routes even in isolated fixture mode',account('/shared-spaces/'+created['id']+'/scope-fixture-pool',{'device_ids':[]},cs=A,csrf=currentA['csrf'])[0]==404)
            check('scoped candidate permits only one owned active space',account('/account/shared-spaces',{'name':'Scoped duplicate'},cs=A,csrf=currentA['csrf'])[0]!=200 and len(req('/account/shared-spaces',headers={'Cookie':A})[1]['spaces'])==1)
            stop(proc);proc=None
            raise SystemExit(0)
        known=set()
        check('cross-origin registration denied',account('/account/register',{'email':email,'locale':'en'},origin='https://foreign.invalid')[0]==403)
        check('registration generic accepted',account('/account/register',{'email':email,'locale':'en'})[:2]==(202,{'accepted':True}))
        signup=wait_mail('signup',known)
        check('GET email verify does not consume capability',req('/account/verify')[0]==200)
        check('before explicit verification no local login',account('/account/login',{'email':email,'password':password})[0]==401)
        check('explicit verification sets password',account('/account/verify',{'token':signup,'password':password})[:2]==(200,{'completed':True}))
        check('signup link replay denied',account('/account/verify',{'token':signup,'password':password})[0]==400)
        B,bcsrf=login(password)
        existing_b,_=exchange(B,shared)
        if os.environ.get('AIC_TEST_SCOPED_NATIVE_ONLY')=='1' or os.environ.get('AIC_TEST_SCOPED_DYNAMIC_ONLY')=='1':
            dynamic=os.environ.get('AIC_TEST_SCOPED_DYNAMIC_ONLY')=='1'
            import sqlite3
            assert os.environ.get('AIC_TEST_SHARED_SPACE')=='1' and os.environ.get('AIC_TEST_SHARED_HTTP')=='1'
            stop(proc);proc=None
            with sqlite3.connect(authdb) as fixture:
                assert fixture.execute("SELECT count(*) FROM shared_spaces").fetchone()[0]==0
                fixture.execute("INSERT INTO shared_space_scope_mode VALUES(1,?)",(int(time.time()),))
                fixture.execute("UPDATE account_credential_schema SET version=? WHERE id=1 AND version=1",(3 if dynamic else 2,))
            proc=launch({**tenant,('AIC_TEST_SCOPED_DYNAMIC_FIXTURE' if dynamic else 'AIC_TEST_SCOPED_STATIC_FIXTURE'):'1','AIC_SHARED_SCOPE_RULES_PREVIEW':'1','AIC_DEVICE_TREE_ENABLED':'1'})
            from tenant_relay_matrix import execute
            A_native,_=exchange(A,shared);B_native,_=exchange(B,shared)
            execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A_native,B_native,shared,check,share_email=email,scope_owner_id=introspect(A_native)['account_id'])
            stop(proc);proc=None
            raise SystemExit(0)
        from operator_console_matrix import execute as operator_execute
        operator_execute(req,issuer,introspect(existing_b)['account_id'],B,existing_b,check,exercise_browser=os.environ.get('AIC_TENANT_BROWSER_MATRIX')=='1')
        first_google_registration_matrix('SQLite',shared,[introspect(oldA)['account_id'],introspect(existing_b)['account_id']])
        # Remove the temporary B grant created for the exact independent ID
        # check, leaving the historical later fixtures' family counts intact.
        assert account('/account/clients/revoke',{'client_id':shared},cs=B,csrf=bcsrf)[0]==200
        if os.environ.get('AIC_TEST_GOOGLE_REGISTRATION_ONLY')=='1':
            raise SystemExit(0)
        # Same browser cookie may be replaced by another tab. New dashboard
        # reads opt into exact session binding; legacy cookie-only reads remain.
        assert currentA['csrf'] != bcsrf
        for path in ('/devices','/device-groups','/account/usage','/account/clients','/account/shared-spaces'):
            check('dashboard GET exact session binding '+path,
                  req(path,headers={'Cookie':A,'X-AIC-CSRF':currentA['csrf']})[0]==200
                  and req(path,headers={'Cookie':B,'X-AIC-CSRF':currentA['csrf']})[0]==401
                  and req(path,headers={'Cookie':B,'X-AIC-CSRF':bcsrf})[0]==200
                  and req(path,headers={'Cookie':B})[0]==200)
        space_path='/account/shared-spaces'
        check('shared spaces requires browser authentication',req(space_path)[0]==403)
        check('shared space creation requires CSRF',account(space_path,{'name':'Wrong'},cs=A,csrf='wrong')[0]==403)
        st,b,_=account(space_path,{'name':'Synthetic shared space'},cs=A,csrf=currentA['csrf']);assert st==200
        space=b['id']
        check('new shared space visible only to owner',req(space_path,headers={'Cookie':A})[1]['spaces'][0]['id']==space and req(space_path,headers={'Cookie':B})[1]['spaces']==[])
        invite_path=space_path+'/'+space+'/invite'
        mail_before=set(maildir.glob('*.json'))
        check('shared invite mail requires exact owner Origin and CSRF',
              account(invite_path,{'email':email,'send_email':True,'locale':'zh-CN'},cs=A,csrf='wrong')[0]==403
              and account(invite_path,{'email':email,'send_email':True,'locale':'zh-CN'},cs=A,csrf=currentA['csrf'],origin='https://foreign.invalid')[0]==403
              and set(maildir.glob('*.json'))==mail_before)
        st,b,_=account(invite_path,{'email':email,'send_email':True,'locale':'zh-CN'},cs=A,csrf=currentA['csrf']);assert st==200 and b['sent']
        invitation=b['token']
        def capture_invitation(before,recipient,token,language):
            files=set(maildir.glob('*.json'))-before;assert len(files)==1
            record_path=files.pop();record=json.loads(record_path.read_text())
            assert record_path.stat().st_mode&0o777==0o600 and record['purpose']=='shared_invite'
            assert record['email']==recipient and record['token']==token and record['locale']==language
            assert token in record['text'] and token in record['html'] and issuer+'/#spaces' in record['text']
            assert token not in record_path.name and 0<record['expires']-int(time.time())<=900
            assert ('共享空间' if language=='zh-CN' else 'shared-space') in record['subject']
            record_path.unlink()
        capture_invitation(mail_before,email,invitation,'zh-CN')
        check('actual Chinese shared invitation captured by private synthetic outbox with exact code',True)
        mail_before=set(maildir.glob('*.json'))
        st,repeated,_=account(invite_path,{'email':email,'send_email':True,'locale':'zh-CN'},cs=A,csrf=currentA['csrf'])
        check('repeated invitation mail is suppressed and returns manual code fallback',
              st==200 and not repeated['sent'] and repeated['token']!=invitation and set(maildir.glob('*.json'))==mail_before)
        synthetic_recipient='invite-english@example.invalid'
        st,english,_=account(invite_path,{'email':synthetic_recipient,'send_email':True,'locale':'en'},cs=A,csrf=currentA['csrf'])
        assert st==200 and english['sent']
        capture_invitation(mail_before,synthetic_recipient,english['token'],'en')
        check('actual English invitation body delivered only to synthetic outbox',True)
        # The fixture capture location is synthetic and private. Temporarily
        # make that exact path absent to exercise delivery failure without a
        # real provider or a real recipient.
        held_maildir=maildir.with_name('synthetic-mail-held')
        maildir.rename(held_maildir)
        try:
            st,failed,_=account(invite_path,{'email':'invite-failure@example.invalid','send_email':True,'locale':'en'},cs=A,csrf=currentA['csrf'])
            check('provider capture failure preserves exact manual invitation code',
                  st==200 and not failed['sent'] and len(failed['token'])==43)
        finally:
            held_maildir.rename(maildir)
        from concurrent.futures import ThreadPoolExecutor
        send_barrier=threading.Barrier(2)
        concurrent_recipient='invite-concurrent@example.invalid'
        mail_before=set(maildir.glob('*.json'))
        def concurrent_invite():
            send_barrier.wait(timeout=10)
            return account(invite_path,{'email':concurrent_recipient,'send_email':True,'locale':'en'},cs=A,csrf=currentA['csrf'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(concurrent_invite);second=pool.submit(concurrent_invite)
            concurrent=[first.result(timeout=20),second.result(timeout=20)]
        assert all(item[0]==200 for item in concurrent)
        assert sum(item[1]['sent'] for item in concurrent)==1
        assert concurrent[0][1]['token']!=concurrent[1][1]['token']
        captured=next(item[1]['token'] for item in concurrent if item[1]['sent'])
        capture_invitation(mail_before,concurrent_recipient,captured,'en')
        check('concurrent duplicate owner requests produce exactly one synthetic email',True)
        check('mail invitation cannot be used by other browser account',account(space_path+'/accept',{'token':invitation},cs=A,csrf=currentA['csrf'])[0]==404)
        check('exact verified email can consume single-use shared invitation',account(space_path+'/accept',{'token':invitation},cs=B,csrf=bcsrf)[0]==200 and account(space_path+'/accept',{'token':invitation},cs=B,csrf=bcsrf)[0]==404)
        check('member can see shared space but cannot invite',req(space_path,headers={'Cookie':B})[1]['spaces'][0]['role']=='member' and account(space_path+'/'+space+'/invite',{'email':email},cs=B,csrf=bcsrf)[0]==404)
        st,b,_=req(space_path+'/'+space+'/members',headers={'Cookie':A});assert st==200
        member_id=b['members'][0]['account_id'];assert b['members'][0]['email']==email
        check('member cannot read private member email directory',req(space_path+'/'+space+'/members',headers={'Cookie':B})[0]==404)
        check('shared member directory stale browser session header refused before lookup',
              req(space_path+'/'+space+'/members',headers={'Cookie':A,'X-AIC-CSRF':currentA['csrf']})[0]==200
              and req(space_path+'/'+space+'/members',headers={'Cookie':B,'X-AIC-CSRF':currentA['csrf']})[0]==401
              and req(space_path+'/'+space+'/members',headers={'Cookie':B,'X-AIC-CSRF':bcsrf})[0]==404)

        # Isolated owner-authored draft metadata. No native device is
        # connected here; opt in only for this disposable browser fixture.
        draft_path='/shared-spaces/'+space+'/scope-drafts/'+member_id
        check('scope draft API is absent by default',req(draft_path,headers={'Cookie':A})[0]==404
              and account(draft_path,{},cs=A,csrf=currentA['csrf'])[0]==404)
        stop(proc);proc=launch({**tenant,'AIC_SHARED_SCOPE_RULES_PREVIEW':'1'})
        empty_rule={'snapshot_device_ids':[],'dynamic_directory_ids':[],'excluded_device_ids':[]}
        draft_response=req(draft_path,headers={'Cookie':A})
        assert draft_response[0]==200
        draft_epoch=draft_response[1]['draft']['target_epoch']
        empty_draft={'target_epoch':draft_epoch,'revision':0,'rule':empty_rule}
        check('draft reads strictly owner-only, never actual permission',
              req(draft_path,headers={'Cookie':A})[:2]==(200,{'draft':empty_draft,'planned_device_ids':[],'effective':False})
              and req(draft_path,headers={'Cookie':B})[0]==404
              and req(draft_path)[0]==401)
        check('scope draft same-Origin and CSRF guards unchanged',
              account(draft_path,empty_draft,cs=A,csrf='wrong')[0]==401
              and account(draft_path,empty_draft,cs=A,csrf=currentA['csrf'],origin='https://foreign.invalid')[0]==401
              and account(draft_path,empty_draft,cs=B,csrf=bcsrf)[0]==404)
        wrong_rule={**empty_rule,'snapshot_device_ids':['00000000-0000-0000-0000-000000000001']}
        check('unknown device UUID and stale revision refused for draft',
              account(draft_path,{'target_epoch':draft_epoch,'revision':0,'rule':wrong_rule},cs=A,csrf=currentA['csrf'])[0]==400
              and account(draft_path,{'target_epoch':draft_epoch,'revision':1,'rule':empty_rule},cs=A,csrf=currentA['csrf'])[0]==409)
        check('valid draft writes use optimistic revision and remain inactive',
              account(draft_path,empty_draft,cs=A,csrf=currentA['csrf'])[:2]==(200,{'saved':True,'revision':1,'effective':False})
              and account(draft_path,empty_draft,cs=A,csrf=currentA['csrf'])[0]==409)
        st,own_group,_=account('/device-groups/create',{'name':'Scope draft only'},cs=A,csrf=currentA['csrf']);assert st==200
        st,foreign_group,_=account('/device-groups/create',{'name':'Scope draft only'},cs=B,csrf=bcsrf);assert st==200
        own_rule={**empty_rule,'dynamic_directory_ids':[own_group['id']]}
        foreign_rule={**empty_rule,'dynamic_directory_ids':[foreign_group['id']]}
        check('scope draft accepts owner directory and rejects same-named foreign directory',
              account(draft_path,{'target_epoch':draft_epoch,'revision':1,'rule':foreign_rule},cs=A,csrf=currentA['csrf'])[0]==400
              and account(draft_path,{'target_epoch':draft_epoch,'revision':1,'rule':own_rule},cs=A,csrf=currentA['csrf'])[:2]==(200,{'saved':True,'revision':2,'effective':False}))
        assert account('/device-groups/delete',{'group_id':own_group['id']},cs=A,csrf=currentA['csrf'])[0]==200
        assert account('/device-groups/delete',{'group_id':foreign_group['id']},cs=B,csrf=bcsrf)[0]==200
        check('deleted directory draft remains inert and plans no devices',req(draft_path,headers={'Cookie':A})[1]['planned_device_ids']==[])
        device_requests='/shared-spaces/'+space+'/device-requests'
        sharing_enabled=os.environ.get('AIC_TEST_SHARED_SPACE')=='1'
        check('owner sees empty pending requests and new sharing capability metadata',req(device_requests,headers={'Cookie':A})[:2]==(200,{'requests':[],'device_sharing_available':sharing_enabled,'agent_sharing_modes':{},'owner_managed_sharing_available':sharing_enabled}))
        member_devices='/shared-spaces/'+space+'/devices'
        check('shared member metadata requires exact browser membership and never lists pending requests',
              req(member_devices,headers={'Cookie':B})[:2]==(200,{'devices':[],'device_sharing_available':sharing_enabled})
              and req(member_devices)[0]==401 and req(member_devices,headers={'Cookie':A})[0]==404
              and req('/shared-spaces/00000000-0000-0000-0000-000000000001/devices',headers={'Cookie':B})[0]==404)
        check('member cannot inspect pending device requests',req(device_requests,headers={'Cookie':B})[0]==404)
        check('foreign or unknown device cannot be requested for sharing',account(device_requests,{'device_id':'00000000-0000-0000-0000-000000000001'},cs=A,csrf=currentA['csrf'])[0]==404)
        check('pending device requests require CSRF',account(device_requests,{'device_id':'00000000-0000-0000-0000-000000000001'},cs=A,csrf='wrong')[0]==401)
        st,b,_=account(space_path+'/'+space+'/invite',{'email':email},cs=A,csrf=currentA['csrf']);assert st==200
        pending=b['token']
        check('owner removes member and revokes outstanding invitation',account(space_path+'/'+space+'/remove',{'account_id':member_id},cs=A,csrf=currentA['csrf'])[0]==200 and req(space_path,headers={'Cookie':B})[1]['spaces']==[] and account(space_path+'/accept',{'token':pending},cs=B,csrf=bcsrf)[0]==404)
        check('removed member draft hidden',req(draft_path,headers={'Cookie':A})[0]==404)
        check('owner cannot leave his own space',account(space_path+'/'+space+'/leave',{},cs=A,csrf=currentA['csrf'])[0]==404)
        st,b,_=account(space_path+'/'+space+'/invite',{'email':email},cs=A,csrf=currentA['csrf']);assert st==200
        accepted=account(space_path+'/accept',{'token':b['token']},cs=B,csrf=bcsrf)[0]==200
        fresh=req(draft_path,headers={'Cookie':A})
        check('fresh membership does not recover old scope drafts or accept old target epoch',
              accepted and fresh[0]==200 and fresh[1]['draft']['revision']==0
              and fresh[1]['draft']['target_epoch']!=draft_epoch
              and account(draft_path,empty_draft,cs=A,csrf=currentA['csrf'])[0]==409)
        check('new invitation creates new membership and member may leave',accepted and account(space_path+'/'+space+'/leave',{},cs=B,csrf=bcsrf)[0]==200)
        stop(proc);proc=launch(tenant)
        check('scope draft disabled again without changing existing membership state',req(draft_path,headers={'Cookie':A})[0]==404)

        # Same signed email on two distinct accounts is never an account merge
        # or an unambiguous invitation target. Old Google-only session obtains
        # fresh verified claims only through the actual OIDC callback.
        st,_,h=google(old_subject);assert st==303
        signed_a=cookie(h,'__Host-aic_oidc_session')
        signed_csrf=session(signed_a)['csrf']
        st,ambiguous,_=account(space_path+'/'+space+'/invite',{'email':email},cs=A,csrf=currentA['csrf']);assert st==200
        check('two exact account identities with the same verified email cannot redeem ambiguous invitation',
              account(space_path+'/accept',{'token':ambiguous['token']},cs=B,csrf=bcsrf)[0]==404)
        distinct='synthetic-google-only@example.invalid'
        claim_email[old_subject]=distinct
        time.sleep(1.05) # distinct signed issue time for a changed provider claim
        st,_,h=google(old_subject);assert st==303
        signed_a=cookie(h,'__Host-aic_oidc_session')
        signed_csrf=session(signed_a)['csrf']
        check('fresh signed distinct Google claim removes ambiguity without merging accounts',
              account(space_path+'/accept',{'token':ambiguous['token']},cs=B,csrf=bcsrf)[0]==200)
        assert account(space_path+'/'+space+'/leave',{},cs=B,csrf=bcsrf)[0]==200
        st,google_space,_=account(space_path,{'name':'Google only member'},cs=B,csrf=bcsrf);assert st==200
        google_space=google_space['id']
        st,target,_=account(space_path+'/'+google_space+'/invite',{'email':distinct},cs=B,csrf=bcsrf);assert st==200
        check('existing Google-only account may join by exact verified signed email',
              account(space_path+'/accept',{'token':target['token']},cs=signed_a,csrf=signed_csrf)[0]==200)
        assert account(space_path+'/'+google_space+'/leave',{},cs=signed_a,csrf=signed_csrf)[0]==200
        st,target,_=account(space_path+'/'+google_space+'/invite',{'email':distinct},cs=B,csrf=bcsrf);assert st==200
        claim_verified[old_subject]=False
        time.sleep(1.05)
        st,_,h=google(old_subject);assert st==303
        signed_a=cookie(h,'__Host-aic_oidc_session')
        signed_csrf=session(signed_a)['csrf']
        check('fresh unverified provider email cannot redeem invitation',
              account(space_path+'/accept',{'token':target['token']},cs=signed_a,csrf=signed_csrf)[0]==404)
        claim_email.pop(old_subject,None);claim_verified.pop(old_subject,None)

        check('email session is distinct from migrated Google owner',session(B)['authenticated'] and session(B).get('account_type')=='email')
        # Real named HTTPS sessions + exact cookies, synthetic expiry only.
        # GET is read-only; only the same-origin CSRF-gated POST extends the
        # existing live credential. No OAuth, consent, or account switch.
        import sqlite3
        for cs in (A,B):
            cookie_name,raw=cs.split('=',1)
            if cookie_name=='__Host-aic_oidc_session':
                table,col,dig='browser_sessions','hash',hashlib.sha256(raw.encode()).digest()
            else:
                table,col='local_account_sessions','token_hash'
                # Exact domain-separated local cookie digest implemented by account_auth.rs.
                # The synthetic fixture has only one local session at this point;
                # update it without exposing any credential/digest.
                dig=None
            near=int(time.time())+1800
            with sqlite3.connect(authdb) as fixture_db:
                if dig is None:
                    cur=fixture_db.execute('UPDATE local_account_sessions SET expires=?',(near,))
                else:
                    cur=fixture_db.execute('UPDATE browser_sessions SET expires=? WHERE hash=?',(near,dig))
                assert cur.rowcount==1
            status=session(cs)
            assert status['authenticated'] and status['session_renew_after']==0
            check('renew missing CSRF, foreign origin, and cross-account CSRF denied',
                  account('/admin/session/renew',{},cs)[0]==403 and
                  account('/admin/session/renew',{},cs,status['csrf'],'https://foreign.invalid')[0]==403 and
                  account('/admin/session/renew',{},cs,session(B if cs==A else A)['csrf'])[0]==403)
            check('session GET did not renew',session(cs)['session_renew_after']==0)
            code,body,headers=account('/admin/session/renew',{},cs,status['csrf'])
            check('same-origin authenticated CSRF renewal preserves exact cookie and secure flags',
                  code==200 and body['session_renew_after']>5*86400 and cookie(headers,cookie_name)==cs and
                  all(x in headers['Set-Cookie'] for x in ('Max-Age=604800','Secure','HttpOnly','SameSite=Lax','Path=/')))
            stable=session(cs)
            code,body,headers=account('/admin/session/renew',{},cs,status['csrf'])
            check('renewal preserves CSRF and does not churn fresh cookie',
                  stable['csrf']==status['csrf'] and code==200 and headers.get('Set-Cookie') is None)
        check('signed OIDC subject with same verified email cannot auto-link',google(linked_subject)[0]==401)
        check('simultaneous valid A and B cookies fail closed',not session(A+'; '+B)['authenticated'])
        check('authenticated email user cannot silently replace live user session',account('/account/login',{'email':email,'password':password},cs=A)[0]==409)
        pendingA=consent(A,shared,expect_alias=True)
        check('other account cannot approve bound OAuth consent with own CSRF',decide(B,pendingA[0],bcsrf)[0]==403)
        check('invalid optional OAuth alias rejected without consuming the exact pending consent',decide(A,pendingA[0],pendingA[1],alias='x'*81)[0]==400)
        A2,A2refresh=exchange(A,shared,pendingA,alias='Work browser <safe>')
        Btoken,Brefresh=exchange(B,shared)
        ai,bi=introspect(A2),introspect(Btoken)
        old_ai=introspect(oldA)
        check('same global DCR client uses distinct durable account grants',ai['client_id']==bi['client_id']==shared and ai['account_id']!=bi['account_id'] and ai['account_id']==introspect(oldA)['account_id'])
        def membership_grant(label,expiry):
            from membership_fixture import grant
            # Synthetic verified account IDs, never production.
            grant((ai if label=='A' else bi)['account_id'],expiry,os.environ.get('AIC_TEST_PG_URL'),relaydb)
        def inspect_privacy_result(cid,marker,backend):
            import uuid,sqlite3
            assert str(uuid.UUID(cid))==cid and re.fullmatch(r'[a-z0-9-]+',marker)
            if backend=='PostgreSQL':
                url=os.environ['AIC_TEST_PG_URL']
                parsed=urllib.parse.urlsplit(url)
                assert parsed.scheme in ('postgresql','postgres') and parsed.hostname in ('127.0.0.1','localhost')
                env=dict(os.environ)
                env.update(PGHOST=parsed.hostname,PGPORT=str(parsed.port or 5432),PGUSER=urllib.parse.unquote(parsed.username or ''),PGPASSWORD=urllib.parse.unquote(parsed.password or ''),PGDATABASE=urllib.parse.unquote(parsed.path.removeprefix('/')),PGSSLMODE='disable')
                # Existing CI provisions a disposable PostgreSQL container.
                # Use the exact database and app role over its local TCP
                # socket; do not depend on a host client's URI defaults.
                container=os.environ.get('AIC_TEST_PG_CONTAINER')
                if container:
                    assert re.fullmatch(r'[a-f0-9]{12,64}',container)
                    command=['docker','exec','-e','PGPASSWORD','-e','PGSSLMODE',container,'psql','-X','-Atq','-v','ON_ERROR_STOP=1','-h','127.0.0.1','-p','5432','-U',env['PGUSER'],'-d',env['PGDATABASE']]
                else:
                    command=['psql','-X','-Atq','-v','ON_ERROR_STOP=1']
                def query(sql):
                    r=subprocess.run(command+['-c',sql],env=env,capture_output=True,text=True,timeout=25)
                    if r.returncode:
                        # Report only a fixed diagnostic class, never the
                        # connection string, role/password, query or raw stderr.
                        known=('password authentication failed','connection refused','permission denied','does not exist','timeout','invalid connection option')
                        category=next((kind for kind in known if kind in r.stderr.lower()),'unknown client error')
                        raise AssertionError('disposable PostgreSQL metadata verification failed: '+category)
                    return r.stdout.strip()
                raw=query("SELECT record_json FROM aic_relay.remote_calls WHERE id='"+cid+"'")
                audit_count=int(query("SELECT count(*) FROM aic_relay.audit WHERE strpos(event_json,'"+marker+"')>0"))
            else:
                with sqlite3.connect('file:'+urllib.parse.quote(str(relaydb))+'?mode=ro',uri=True) as sql:
                    raw=sql.execute('SELECT record_json FROM remote_calls WHERE id=?',(cid,)).fetchone()[0]
                    audit_count=sql.execute('SELECT count(*) FROM audit WHERE instr(event_json,?)>0',(marker,)).fetchone()[0]
            assert marker not in raw and audit_count==0
            record=json.loads(raw)
            assert record['id']==cid and record['status']=='completed' and record['ephemeral_result'] is True
            assert record['tool']=='start_process' and record['result'] is None and 'args' not in record and 'arguments' not in record
            assert record['origin']['family'] and len(record['origin']['client_id_digest'])==32
            assert isinstance(record['duration_ms'],int) and record['duration_ms']>=0
        def run_runtime_family(label):
            if os.environ.get('AIC_TEST_RUNTIME_FAMILY')!='1':return set()
            assert os.environ.get('AIC_FILE_TRANSFER_AGENT') and not routed_fixture
            from runtime_family_matrix import execute as family_execute
            ids=[]
            def new_client():
                st,body,_=req('/register',obj={'client_name':'Synthetic isolated family test','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
                assert st==201
                ids.append(body['client_id']);return ids[-1]
            token_families={}
            def client_families(client):
                status,data,_=req('/account/clients?client='+urllib.parse.quote(client),headers={'Cookie':A})
                assert status==200
                return {g['id']:g for row in data['clients'] if row['client_id']==client for g in row['grant_families']}
            def exchange_runtime(client):
                before=set(client_families(client))
                token,refresh_token=exchange(A,client)
                created=set(client_families(client))-before
                assert len(created)==1
                token_families[token]=created.pop()
                return token,refresh_token
            def revoke_runtime(token,client):
                family_id=token_families[token]
                family=client_families(client)[family_id]
                assert account('/account/clients/revoke-family',{'client_id':client,'family_id':family_id,'expected_expires_at':family['expires_at']},A,currentA['csrf'])[0]==200
            def restart_cloud():
                global proc
                stop(proc);proc=launch(tenant)
            try:
                one=new_client();two=new_client()
                ta,ra=exchange_runtime(one);tb,rb=exchange_runtime(one);tc,rc=exchange_runtime(two);td,rd=exchange_runtime(two)
                device=family_execute(req,issuer,ca_cert,A,currentA['csrf'],Btoken,[(one,ta,ra),(one,tb,rb),(two,tc,rc),(two,td,rd)],refresh,revoke_runtime,introspect,restart_cloud,check,label,family_proxy)
                return {device}
            finally:
                for client in ids:
                    assert account('/account/clients/revoke',{'client_id':client},A,currentA['csrf'])[0] in (200,404)
        prior_transfer_audit={'A':set(),'B':set()}
        if routed_fixture:
            from public_direct_matrix import execute as public_direct_execute
            public_direct_execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,check)
            # Existing normal CI exercises the complete account and transfer
            # matrices in both databases. This third isolated route fixture
            # uses real signed accounts and avoids unrelated internet access.
            raise SystemExit(0)
        if os.environ.get('AIC_FILE_TRANSFER_AGENT'):
            from file_transfer_matrix import execute as file_transfer_execute
            prior_transfer_audit=file_transfer_execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,check,proc.pid,same_account_other=oldA,privacy_inspect=inspect_privacy_result)
            prior_transfer_audit['A'].update(run_runtime_family('SQLite'))
        st,b,_=req('/register',obj={'client_name':'B-only synthetic DCR','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
        assert st==201
        onlyB=b['client_id']
        onlyToken,onlyRefresh=exchange(B,onlyB)
        only_identity=introspect(onlyToken)
        if os.environ.get('AIC_TEST_ROOT_SHARED')=='1':
            # Root Agent only; the synthetic HTTPS Cloud remains ordinary UID.
            assert os.environ.get('AIC_TEST_SHARED_SPACE')=='1' and not os.environ.get('AIC_TEST_PG_URL')
            from shared_root_uid_matrix import execute as root_execute
            old_ai=introspect(oldA)
            if not old_ai.get('active') or old_ai['exp']<=int(time.time())+180:
                st,fresh,_=refresh(oldRefresh,shared);assert st==200
                oldA=fresh['access_token'];assert introspect(oldA)['account_id']==ai['account_id']
            root_execute(req,issuer,ca_cert,A,currentA['csrf'],B,bcsrf,A2,oldA,Btoken,onlyToken,shared,email,ai['account_id'],check)
            raise SystemExit(0)
        if os.environ.get('AIC_TEST_SHARED_OLD_AGENT')=='1':
            assert os.environ.get('AIC_TEST_SHARED_SPACE')=='1' and not os.environ.get('AIC_TEST_PG_URL')
            from shared_old_agent_matrix import execute as old_execute
            old_execute(req,issuer,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,onlyToken,email,check)
            if os.environ.get('AIC_SHARED_MANUAL_AGENT_BIN'):
                old_execute(req,issuer,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,onlyToken,email,check,manual_shared=True)
            if os.environ.get('AIC_SHARED_CURRENT_AGENT_BIN'):
                old_execute(req,issuer,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,onlyToken,email,check,manual_shared=True,current_release=True)
            raise SystemExit(0)
        # Optional separate relay isolation matrix owns actual WSS and tool
        # actions; account HTTP fixture passes only synthetic credentials.
        if os.environ.get('AIC_TENANT_RELAY_MATRIX')=='1' and not os.environ.get('AIC_TEST_PG_URL'):
            from tenant_relay_matrix import execute
            browser_check=None
            if os.environ.get('AIC_TENANT_BROWSER_MATRIX')=='1':
                from tenant_account_browser import check_live_devices
                browser_check=lambda:check_live_devices(issuer,A,email,password,check)
            same_member_family=exchange(B,shared)[0] if os.environ.get('AIC_TEST_SHARED_SPACE')=='1' and os.environ.get('AIC_TEST_SHARED_HTTP')=='1' else None
            if same_member_family:
                primary,sibling=introspect(Btoken),introspect(same_member_family)
                assert primary['active'] and sibling['active'] and same_member_family!=Btoken
                assert all(primary[k]==sibling[k] for k in ('account_id','client_id','sub','aud'))
            execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,shared,check,browser_check=browser_check,prior_audit_devices=prior_transfer_audit,share_email=email,other_member_token=onlyToken,same_member_family_token=same_member_family,http_connection=BackendConnection if family_proxy else None,membership_grant=membership_grant)
        def clients(cs):
            st,b,_=req('/account/clients',headers={'Cookie':cs})
            assert st==200 and set(b)=={'clients'}
            assert all(set(c)=={'client_id','client_name_unverified','active_redirect_uris','authorized_at','expires_at','grant_families'} and c['authorized_at'] is None for c in b['clients'])
            return {c['client_id']:c for c in b['clients']}
        def renew_fixture_access(token,refresh_token,client,owner,expected,minimum_seconds):
            # Real short access-token TTL remains unchanged. The additional
            # two native lifecycle proofs can cross 300 seconds; refresh
            # the same disposable durable family through the normal public
            # OAuth flow rather than changing its grant or clock.
            current=introspect(token)
            keys=('account_id','client_id','sub','aud')
            if current.get('active') and current['exp']>int(time.time())+minimum_seconds:
                assert all(current.get(key)==expected.get(key) for key in keys)
                return token,refresh_token
            before=clients(owner)[client]['grant_families']
            st,body,_=refresh(refresh_token,client);assert st==200
            next_access,next_refresh=body['access_token'],body['refresh_token']
            after=introspect(next_access)
            check('long-running fixture rotates short access token, preserves exact durable family and account',
                  after['active'] and all(after.get(key)==expected.get(key) for key in keys)
                  and clients(owner)[client]['grant_families']==before and next_refresh!=refresh_token
                  and next_access!=token and not introspect(token)['active'])
            print('Synthetic fixture access renewal: previously active',bool(current.get('active')),
                  'prior seconds remaining',max(0,current.get('exp',0)-int(time.time())),flush=True)
            return next_access,next_refresh
        def revoke_client(cs,csrf,client,origin=issuer):
            return account('/account/clients/revoke',{'client_id':client},cs=cs,csrf=csrf,origin=origin)
        ac,bc=clients(A),clients(B)
        check('authorized client list is actual account grants only, unverified label and unknown time',set(ac)=={shared} and set(bc)=={shared,onlyB} and ac[shared]['client_name_unverified']=='shared synthetic DCR' and ac[shared]['active_redirect_uris']==[redirect])
        a_grant=ac[shared]['grant_families'][0]
        b_grant=bc[shared]['grant_families'][0]
        alias_grant=next(g for g in ac[shared]['grant_families'] if g.get('alias')=='Work browser <safe>')
        check('optional OAuth alias binds only one exact family, separate from real client identity',len([g for g in ac[shared]['grant_families'] if g.get('alias')])==1 and not b_grant.get('alias') and ac[shared]['client_name_unverified']=='shared synthetic DCR')
        def rename_family(cs,csrf,client,grant,alias,origin=issuer):
            return account('/account/clients/alias',{'client_id':client,'family_id':grant['id'],'expected_expires_at':grant['expires_at'],'alias':alias},cs=cs,csrf=csrf,origin=origin)
        check('alias rejects cross-account family, wrong origin and CSRF, malformed alias',
              rename_family(B,bcsrf,shared,alias_grant,'foreign')[0]==409 and
              rename_family(A,'wrong',shared,alias_grant,'bad')[0]==403 and
              rename_family(A,currentA['csrf'],shared,alias_grant,'bad','https://foreign.invalid')[0]==403 and
              rename_family(A,currentA['csrf'],shared,alias_grant,'x'*81)[0]==400)
        check('exact alias can be edited without changing OAuth identity or expiry',
              rename_family(A,currentA['csrf'],shared,alias_grant,'Edited browser')[0]==200 and
              next(g for g in clients(A)[shared]['grant_families'] if g['id']==alias_grant['id'])=={**alias_grant,'alias':'Edited browser'} and
              introspect(A2)==ai)
        check('empty alias restores real client name and keeps authorization',rename_family(A,currentA['csrf'],shared,alias_grant,None)[0]==200 and
              next(g for g in clients(A)[shared]['grant_families'] if g['id']==alias_grant['id'])['alias'] is None)
        ac=clients(A);a_grant=next(g for g in ac[shared]['grant_families'] if g['id']==a_grant['id'])
        assert ac[shared]['expires_at']==max(g['expires_at'] for g in ac[shared]['grant_families'])
        def extend(cs,csrf,client,grant,days=7,origin=issuer):
            return account('/account/clients/extend',{'client_id':client,'family_id':grant['id'],'expected_expires_at':grant['expires_at'],'days':days},cs=cs,csrf=csrf,origin=origin)
        check('extension cannot change other account family or wrong csrf and origin',extend(B,bcsrf,shared,a_grant)[0]==409 and extend(A,'wrong',shared,a_grant)[0]==403 and extend(A,currentA['csrf'],shared,a_grant,origin='https://foreign.invalid')[0]==403)
        check('extension rejects unsupported period',extend(A,currentA['csrf'],shared,a_grant,8)[0]==400)
        status,extended,_=extend(A,currentA['csrf'],shared,a_grant)
        check('own exact active family extends seven days without another grant changing',introspect(A2)['exp']==ai['exp'] and status==200 and extended['expires_at']==a_grant['expires_at']+7*86400 and clients(B)[shared]['grant_families']==bc[shared]['grant_families'])
        check('stale family expiry cannot extend twice',extend(A,currentA['csrf'],shared,a_grant)[0]==409)
        extended_a={**a_grant,'expires_at':extended['expires_at']}
        check('client grant list requires verified browser, not OAuth bearer or ambiguous sessions',req('/account/clients')[0]==401 and req('/account/clients',headers={'Authorization':'Bearer '+A2})[0]==401 and req('/account/clients',headers={'Cookie':A+'; '+B})[0]==401)
        check('client revocation requires exact current browser origin and CSRF',revoke_client(B,bcsrf,shared,'https://foreign.invalid')[0]==403 and revoke_client(B,'bad',shared)[0]==403 and introspect(Btoken)['active'])
        foreign=revoke_client(A,currentA['csrf'],onlyB)
        unknown=revoke_client(A,currentA['csrf'],'unknown-client-id')
        check('foreign client grant revocation exact unknown and unaffected',foreign[:2]==unknown[:2]==(404,{'error':'client_authorization_not_found'}) and introspect(onlyToken)['active'])
        def exact_family_grants(backend):
            st, registered,_=req('/register',obj={'client_name':'Synthetic exact family '+backend,'redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
            assert st==201
            client=registered['client_id']
            def current(cs):
                st,result,_=req('/account/clients?'+urllib.parse.urlencode({'client':client}),headers={'Cookie':cs})
                assert st==200
                return {f['id']:f for c in result['clients'] for f in c['grant_families']}
            def add(cs):
                before=set(current(cs)); token,rt=exchange(cs,client,alias='Duplicate alias')
                after=current(cs); new=set(after)-before; assert len(new)==1
                ident=new.pop();return ident,token,rt
            def revoke_family(cs,csrf,grant,origin=issuer):
                return account('/account/clients/revoke-family',{'client_id':client,'family_id':grant['id'],'expected_expires_at':grant['expires_at']},cs=cs,csrf=csrf,origin=origin)
            one,t1,r1=add(A);two,t2,r2=add(A);three,t3,r3=add(A);other,t4,r4=add(B)
            grants=current(A);g1,g2,g3=(grants[k] for k in (one,two,three))
            assert all(g['alias']=='Duplicate alias' for g in grants.values())
            check(backend+' independent same-client authorization names and other tenant',len(grants)==3 and len(current(B))==1 and other not in grants)
            assert rename_family(A,currentA['csrf'],client,g1,'Edited only one')[0]==200
            assert current(A)[two]['alias']==current(A)[three]['alias']=='Duplicate alias'
            st,extended,_=extend(A,currentA['csrf'],client,g2);assert st==200
            assert current(A)[one]['expires_at']==g1['expires_at'] and current(A)[three]['expires_at']==g3['expires_at']
            check(backend+' exact-family revoke rejects other account, origin, CSRF and stale expiry',revoke_family(B,bcsrf,g1)[0]==409 and revoke_family(A,'bad',g1)[0]==403 and revoke_family(A,currentA['csrf'],g1,'https://foreign.invalid')[0]==403 and revoke_family(A,currentA['csrf'],g2)[0]==409)
            check(backend+' exact-family revoke removes only selected access and refresh',revoke_family(A,currentA['csrf'],g1)[:2]==(200,{'revoked':True}) and not introspect(t1)['active'] and refresh(r1,client)[0]==400 and set(current(A))=={two,three} and all(introspect(t)['active'] for t in (t2,t3,t4)))
            check(backend+' surviving same-client families independently refresh and repeated revoke is no effect',refresh(r2,client)[0]==200 and refresh(r3,client)[0]==200 and refresh(r4,client)[0]==200 and revoke_family(A,currentA['csrf'],g1)[0]==409 and set(current(A))=={two,three} and set(current(B))=={other})
            assert revoke_client(A,currentA['csrf'],client)[0]==200 and revoke_client(B,bcsrf,client)[0]==200
        exact_family_grants('SQLite')
        pendingB=consent(B,shared)
        issued=consent(B,shared)
        st,_,h=decide(B,issued[0],issued[1]);assert st in (302,303)
        code=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)['code'][0]
        from concurrent.futures import ThreadPoolExecutor
        gate=threading.Barrier(2)
        def race(fn):
            gate.wait(timeout=10);return fn()
        with ThreadPoolExecutor(max_workers=2) as pool:
            extension=pool.submit(race,lambda:extend(B,bcsrf,shared,b_grant))
            revocation=pool.submit(race,lambda:revoke_client(B,bcsrf,shared))
            extension_result=extension.result(timeout=20)
            revocation_result=revocation.result(timeout=20)
        check('concurrent revoke and extension cannot resurrect family',extension_result[0] in (200,409) and revocation_result[:2]==(200,{'revoked':True}))
        check('same shared DCR other account and other client unaffected',introspect(oldA)['active'] and introspect(A2)['active'] and introspect(onlyToken)['active'] and shared in clients(A) and set(clients(B))=={onlyB})
        check('revoked access, refresh, pending consent and already issued code denied',not introspect(Btoken)['active'] and refresh(Brefresh,shared)[0]==400 and decide(B,pendingB[0],pendingB[1])[0] in (400,403) and req('/token',form={'grant_type':'authorization_code','client_id':shared,'redirect_uri':redirect,'resource':resource,'code':code,'code_verifier':issued[3]})[0]==400)
        check('revoked family cannot extend',extend(B,bcsrf,shared,b_grant)[0]==409)
        check('repeated revoke is generic absence',revoke_client(B,bcsrf,shared)[:2]==(404,{'error':'client_authorization_not_found'}))
        anti_matrix(A,currentA['csrf'],shared,A2refresh,'SQLite')
        scalable_clients=scalability_pages(A,currentA['csrf'],B,bcsrf,oldA,'SQLite')
        persisted_alias=next(g for g in clients(A)[shared]['grant_families'] if g['id']==alias_grant['id'])
        check('persist an exact alias before restart/migration',rename_family(A,currentA['csrf'],shared,persisted_alias,'Persistent browser')[:2]==(200,{'renamed':True}))
        persisted_alias={**persisted_alias,'alias':'Persistent browser'}
        if extended_a['id']==persisted_alias['id']: extended_a={**extended_a,'alias':'Persistent browser'}
        deleted_space=None
        if not os.environ.get('AIC_TEST_OLD_CLOUD_BIN'):
            # The mixed-old-node fixture intentionally exercises old binaries;
            # a durable deletion disables rollback to that obsolete version.
            st,temp,_=account(space_path,{'name':'Delete lifecycle fixture'},cs=A,csrf=currentA['csrf']);assert st==200
            deleted_space=temp['id'];p=space_path+'/'+deleted_space
            check('space rename/delete reject other account and invalid CSRF',account(p+'/rename',{'name':'wrong'},cs=B,csrf=bcsrf)[0]==404 and
                  account(p+'/delete',{},cs=B,csrf=bcsrf)[0]==404 and account(p+'/delete',{},cs=A,csrf='wrong')[0]==403)
            check('rename accepts only owner and preserves space ID',account(p+'/rename',{'name':'Renamed lifecycle fixture'},cs=A,csrf=currentA['csrf'])[:2]==(200,{'renamed':True,'id':deleted_space,'name':'Renamed lifecycle fixture'}))
            check('space deletion is exact and idempotent, original space preserved',account(p+'/delete',{},cs=A,csrf=currentA['csrf'])[:2]==(200,{'deleted':True,'id':deleted_space}) and
                  account(p+'/delete',{},cs=A,csrf=currentA['csrf'])[0]==404 and
                  deleted_space not in [s['id'] for s in req(space_path,headers={'Cookie':A})[1]['spaces']] and
                  space in [s['id'] for s in req(space_path,headers={'Cookie':A})[1]['spaces']])
        expired_client=anti_registration([anti_callbacks[0]])
        expired_access,expired_refresh=exchange(A,expired_client,consent(A,expired_client,anti_callbacks[0]))
        stop(proc);proc=None
        # Deliberately age only the disposable synthetic grant, never alter
        # real credentials or the server clock. Test expiry after restore.
        import sqlite3
        with sqlite3.connect(authdb) as fixture_db:
            aged=fixture_db.execute("UPDATE auth_tokens SET expires=? WHERE client_id=?", (int(time.time())-10,expired_client))
            assert aged.rowcount==2
        pg_url=os.environ.get('AIC_TEST_PG_URL')
        if pg_url:
            pg={'AIC_DATABASE_BACKEND':'postgres','AIC_POSTGRES_URL':pg_url,'AIC_POSTGRES_TLS':'disable'}
            env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|pg
            migrated=subprocess.run([str(BIN/'server'),'migrate-sqlite-to-postgres',str(relaydb),str(authdb)],env=env,capture_output=True,text=True,timeout=60)
            assert migrated.returncode==0, migrated.stdout+migrated.stderr
            check('both populated SQLite databases migrate atomically with verified rows','Both PostgreSQL schemas committed and verified' in migrated.stdout)
            repeated=subprocess.run([str(BIN/'server'),'migrate-sqlite-to-postgres',str(relaydb),str(authdb)],env=env,capture_output=True,text=True,timeout=30)
            check('migration refuses existing PostgreSQL data without overwrite',repeated.returncode!=0 and 'target schema already exists' in repeated.stderr)
            tenant={**tenant,**pg}
        proc=launch(tenant)
        check('restart preserves own client revocation and independent grants',not introspect(Btoken)['active'] and set(clients(B))=={onlyB} and shared in clients(A) and introspect(A2)['active'])
        check('extended absolute expiry persisted after restart',extended_a in clients(A)[shared]['grant_families'])
        check('exact OAuth alias persisted after restart/migration',persisted_alias in clients(A)[shared]['grant_families'])
        if deleted_space:
            check('space deletion persisted after restart/migration',deleted_space not in [x['id'] for x in req(space_path,headers={'Cookie':A})[1]['spaces']]
                  and account(space_path+'/'+deleted_space+'/rename',{'name':'Cannot revive'},cs=A,csrf=currentA['csrf'])[0]==404)
        status,capped,_=extend(A,currentA['csrf'],shared,extended_a,90)
        check('90 day extension caps absolute lifetime relative to now',status==200 and capped['expires_at']>extended_a['expires_at'] and capped['expires_at']<=int(time.time())+90*86400)
        backend='PostgreSQL' if pg_url else 'reopened SQLite'
        from operator_console_matrix import PASSWORD as OPERATOR_PASSWORD
        st,op_session,op_head=req('/operator-api/session',obj={'password':OPERATOR_PASSWORD},headers={'Origin':issuer});assert st==200,(st,op_session)
        op_cookie=cookie(op_head,'__Host-aic_operator')
        st,op_audit,_=req('/operator-api/audit',headers={'Cookie':op_cookie});assert st==200
        check(backend+' operator audit survives migration or restart',{'membership','bonus','plan_config','suspend','account_disabled'}<={r['action'] for r in op_audit['entries']})
        assert req('/operator-api/logout',obj={},headers={'Cookie':op_cookie,'Origin':issuer,'X-Aic-Operator-Csrf':op_session['csrf']})[0]==204
        if pg_url:first_google_registration_matrix(backend,shared,[ai['account_id'],bi['account_id']])
        exact_family_grants(backend)
        for path in ('/devices','/device-groups','/account/usage','/account/clients','/account/shared-spaces'):
            check(backend+' exact browser GET session binding '+path,
                  req(path,headers={'Cookie':A,'X-AIC-CSRF':currentA['csrf']})[0]==200
                  and req(path,headers={'Cookie':B,'X-AIC-CSRF':currentA['csrf']})[0]==401
                  and req(path,headers={'Cookie':B,'X-AIC-CSRF':bcsrf})[0]==200
                  and req(path,headers={'Cookie':B})[0]==200)

        mail_before=set(maildir.glob('*.json'))
        restored_recipient='invite-restored@example.invalid'
        st,restored_invite,_=account(invite_path,{'email':restored_recipient,'send_email':True,'locale':'en'},cs=A,csrf=currentA['csrf'])
        assert st==200 and restored_invite['sent']
        capture_invitation(mail_before,restored_recipient,restored_invite['token'],'en')
        check(backend+' actual shared invitation delivery preserves verified database transaction',True)
        check(backend+' expired compatible refresh rejected after durable restore',anti_refresh(expired_refresh,headers=anti_basic(expired_client))[0]==400 and not introspect(expired_access)['active'])
        anti_matrix(A,currentA['csrf'],shared,A2refresh,backend)
        if pg_url:
            oldA,oldRefresh=renew_fixture_access(oldA,oldRefresh,shared,A,old_ai,240)
            A2,A2refresh=renew_fixture_access(A2,A2refresh,shared,A,ai,240)
            scalability_pages(A,currentA['csrf'],B,bcsrf,oldA,'PostgreSQL migrated registry',scalable_clients)
            A2,A2refresh=renew_fixture_access(A2,A2refresh,shared,A,ai,240)
        Btoken,Brefresh=exchange(B,shared)
        check('explicit fresh consent reauthorizes only own account',shared in clients(B) and introspect(Btoken)['active'] and introspect(A2)['active'])
        if pg_url and os.environ.get('AIC_TEST_RUNTIME_FAMILY')=='1':
            A2,A2refresh=renew_fixture_access(A2,A2refresh,shared,A,ai,240)
            oldA,oldRefresh=renew_fixture_access(oldA,oldRefresh,shared,A,old_ai,240)
            onlyToken,onlyRefresh=renew_fixture_access(onlyToken,onlyRefresh,onlyB,B,only_identity,240)

        if pg_url and os.environ.get('AIC_FILE_TRANSFER_AGENT'):
            from file_transfer_matrix import execute as file_transfer_execute
            migrated_transfer_audit=file_transfer_execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,check,proc.pid,label='PostgreSQL',same_account_other=oldA,privacy_inspect=inspect_privacy_result)
            assert prior_transfer_audit['A'].isdisjoint(migrated_transfer_audit['B']) and prior_transfer_audit['B'].isdisjoint(migrated_transfer_audit['A'])
            for account_key in ('A','B'):prior_transfer_audit[account_key].update(migrated_transfer_audit[account_key])
            prior_transfer_audit['A'].update(run_runtime_family('PostgreSQL'))
            if os.environ.get('AIC_TEST_RUNTIME_FAMILY')=='1':
                # The shared relay fixture adds real staged 256MiB transfer
                # cancellation and Finish verification. Freshen ordinary
                # short access tokens through OAuth before that longer run.
                minimum=180 if os.environ.get('AIC_TEST_SHARED_SPACE')=='1' else 120
                A2,A2refresh=renew_fixture_access(A2,A2refresh,shared,A,ai,minimum)
                oldA,oldRefresh=renew_fixture_access(oldA,oldRefresh,shared,A,old_ai,minimum)
                Btoken,Brefresh=renew_fixture_access(Btoken,Brefresh,shared,B,bi,minimum)
                onlyToken,onlyRefresh=renew_fixture_access(onlyToken,onlyRefresh,onlyB,B,only_identity,minimum)

        if pg_url and os.environ.get('AIC_TENANT_RELAY_MATRIX')=='1':
            from tenant_relay_matrix import execute
            # The real PG migration/pagination + routed provider matrix can
            # legitimately exceed the normal short token TTL. Refresh only
            # at logical operation boundaries using the original durable
            # OAuth family; never change TTL or replay a failed operation.
            same_member_family,same_member_refresh=(exchange(B,shared) if os.environ.get('AIC_TEST_SHARED_SPACE')=='1' and os.environ.get('AIC_TEST_SHARED_HTTP')=='1' else (None,None))
            sibling_identity=introspect(same_member_family) if same_member_family else None
            relay_families=[
                [A2,A2refresh,shared,A,ai],
                [Btoken,Brefresh,shared,B,bi],
                [onlyToken,onlyRefresh,onlyB,B,only_identity],
            ]
            if same_member_family:
                primary=introspect(Btoken)
                assert primary['active'] and sibling_identity['active'] and same_member_family!=Btoken
                assert all(primary[k]==sibling_identity[k] for k in ('account_id','client_id','sub','aud'))
                relay_families.append([same_member_family,same_member_refresh,shared,B,sibling_identity])
            def renew_relay_access(include_sibling=True):
                for row in relay_families[:4 if include_sibling else 3]:
                    row[0],row[1]=renew_fixture_access(*row,240)
                return tuple(row[0] for row in relay_families)+(None,)*(4-len(relay_families))
            A2,Btoken,onlyToken,same_member_family=renew_relay_access()
            oldA,oldRefresh=renew_fixture_access(oldA,oldRefresh,shared,A,old_ai,240)
            execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,shared,check,prior_audit_devices=prior_transfer_audit,share_email=email,other_member_token=onlyToken,same_member_family_token=same_member_family,http_connection=BackendConnection if family_proxy else None,renew_access=renew_relay_access,membership_grant=membership_grant)
            (A2,A2refresh),(Btoken,Brefresh),(onlyToken,onlyRefresh)=(tuple(row[:2]) for row in relay_families[:3])
            check('actual native agent WSS and MCP matrix succeeded on PostgreSQL',True)

        if os.environ.get('AIC_TENANT_RELAY_MATRIX')=='1':
            oldA,oldRefresh=renew_fixture_access(oldA,oldRefresh,shared,A,old_ai,90)
            A2,A2refresh=renew_fixture_access(A2,A2refresh,shared,A,ai,90)
            Btoken,Brefresh=renew_fixture_access(Btoken,Brefresh,shared,B,bi,90)
            onlyToken,onlyRefresh=renew_fixture_access(onlyToken,onlyRefresh,onlyB,B,only_identity,90)
            assert all(introspect(token)['active'] for token in (oldA,A2,Btoken,onlyToken))
        check('Google link requires exact Origin/CSRF and current password',account('/account/link/google',{'email':email,'password':password},cs=B,csrf='wrong')[0]==403 and account('/account/link/google',{'email':email,'password':'bad'},cs=B,csrf=bcsrf)[0]==401)
        st,b,h=account('/account/link/google',{'email':email,'password':password},cs=B,csrf=bcsrf)
        check('fresh verified local account can initiate explicit Google link',st==200)
        st,_,h=flow_finish(b['url'],cookie(h,'__Secure-aic_oidc_flow'),linked_subject,B)
        check('Google link succeeds without replacing browser account',st==303 and h['Location']=='/?linked=google' and session(B)['authenticated'])
        check('explicit link never merges existing Google owner',session(A)['authenticated'] and introspect(oldA)['account_id']==ai['account_id'])
        check('local signout invalidates only B browser credential',logout(B)[0]==204 and not session(B)['authenticated'] and session(A)['authenticated'])
        st,_,h=google(linked_subject);check('linked Google subject signs in same email account',st==303)
        linkedB=cookie(h,'__Host-aic_oidc_session')
        linkedToken,linkedRefresh=exchange(linkedB,shared)
        check('linked Google uses B account—not legacy owner',introspect(linkedToken)['account_id']==bi['account_id'])
        localB,_=login(password)
        check('password reset request generic accepted',account('/account/reset/request',{'email':email,'locale':'en'})[:2]==(202,{'accepted':True}))
        reset=wait_mail('reset',known)
        check('password reset GET is harmless',req('/account/reset')[0]==200 and session(localB)['authenticated'])
        check('all exact synthetic OAuth families active immediately before reset',all(introspect(t)['active'] for t in (oldA,A2,Btoken,linkedToken,onlyToken)))
        check('explicit password reset committed',account('/account/reset',{'token':reset,'password':new_password})[:2]==(200,{'completed':True}))
        check('reset invalidates B local/Google sessions and same-account grants only',not session(localB)['authenticated'] and not session(linkedB)['authenticated'] and all(not introspect(t)['active'] for t in (Btoken,linkedToken,onlyToken)) and all(introspect(t)['active'] for t in (oldA,A2)) and session(A)['authenticated'])
        check('B refresh rejected after reset; A grant family survives',refresh(Brefresh,shared)[0]==400 and refresh(linkedRefresh,shared)[0]==400 and refresh(onlyRefresh,onlyB)[0]==400 and refresh(A2refresh,shared)[0]==200)
        check('reset old password denied and link replay denied',account('/account/login',{'email':email,'password':password})[0]==401 and account('/account/reset',{'token':reset,'password':new_password})[0]==400)
        Bnew,_=login(new_password)
        stop(proc);proc=launch(tenant)
        check('capped extension persists after another restart',any(g['id']==extended_a['id'] and g['expires_at']==capped['expires_at'] for g in clients(A)[shared]['grant_families']))
        check('restart preserves independent migrated and email sessions',session(A)['authenticated'] and session(Bnew)['authenticated'] and introspect(oldA)['active'])
        if os.environ.get('AIC_TENANT_BROWSER_MATRIX')=='1':
            from tenant_account_browser import execute as browser_execute
            browser_execute(req,issuer,resource,ca_cert,maildir,check)
        stop(proc);proc=None
        bad=subprocess.run([str(BIN/'server'),addr,str(relaydb)],env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|base,capture_output=True,timeout=12)
        check('migrated stores cannot silently reopen in legacy mode',bad.returncode!=0)
    finally:
        if proc is not None and proc.poll() is None:stop(proc)
        httpd.shutdown();httpd.server_close()
        if family_proxy:family_proxy.close()
