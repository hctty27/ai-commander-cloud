"""Real named HTTPS operator control matrix. All credentials and account data are synthetic."""
import json,time,os,pathlib
PASSWORD="operator synthetic test only password"
# Fixed, publicly known synthetic test vector. Never a deployment credential.
PHC="$argon2id$v=19$m=65536,t=3,p=1$VlbSHvpDO2oOik+BhVpdsA$kxeIEECfx8NmMxG69so82Hx+cdVXCnqGEHf+NDUAFco"

def execute(req,issuer,account_id,user_cookie,mcp_token,check,peer=None,exercise_browser=False):
    second=peer or req
    path='/operator-api'
    st,b,h=req('/operator')
    check('operator page uses a separate route and security headers',st==200 and '运营管理' in b['raw'] and h['Cache-Control']=='no-store' and h['X-Frame-Options']=='DENY')
    check('operator API rejects absent, ordinary user and MCP credentials',
          req(path+'/overview')[0]==401 and req(path+'/overview',headers={'Cookie':user_cookie})[0]==401 and req(path+'/overview',headers={'Authorization':'Bearer '+mcp_token})[0]==401)
    check('operator login rejects foreign Origin or a wrong password',req(path+'/session',obj={'password':PASSWORD},headers={'Origin':'https://foreign.invalid'})[0]==403 and req(path+'/session',obj={'password':'wrong'},headers={'Origin':issuer})[0]==401)
    st,session,h=req(path+'/session',obj={'password':PASSWORD},headers={'Origin':issuer})
    assert st==200,(st,session)
    cookie_line=next(v for v in h.get_all('Set-Cookie') if v.startswith('__Host-aic_operator='))
    cookie=cookie_line.split(';',1)[0]
    check('operator sets independent HTTPS-only eight-hour cookie',all(x in cookie_line for x in ('Path=/','Secure','HttpOnly','SameSite=Strict','Max-Age=28800')))
    auth={'Cookie':cookie};write={**auth,'Origin':issuer,'X-Aic-Operator-Csrf':session['csrf']}
    check('ordinary console does not accept operator session',req('/admin/session',headers=auth)[1]['authenticated'] is False)
    check('operator session usable on actual peer HTTPS process' if peer else 'operator session usable through actual HTTPS',second(path+'/session',headers=auth)[:2]==(200,session))
    if peer:
        for bad in range(3):
            assert (req if bad%2 else second)(path+'/session',obj={'password':'wrong'},headers={'Origin':issuer})[0]==401
        check('operator password attempts share one durable cluster budget',second(path+'/session',obj={'password':'wrong'},headers={'Origin':issuer})[0]==429)

    st,overview,_=second(path+'/overview',headers=auth);assert st==200
    check('overview returns metadata-only aggregate metrics',overview['users']>=2 and 'abuse' in overview and 'online_devices' in overview)
    node=overview['local_node']
    assert {'id','phase','ingress_throttled','relay_payload_bytes_in','relay_payload_bytes_out'}==set(node)
    if peer:
        first=req(path+'/overview',headers=auth)[1]
        check('shared counters agree while local node identity is distinct',
              first['abuse']==overview['abuse'] and first['local_node']['id']!=node['id'] and {first['local_node']['id'],node['id']}<={n['node'] for n in overview['cluster_nodes']})
    st,rows,_=second(path+'/users?q='+account_id,headers=auth);assert st==200
    assert len(rows['users'])==1 and rows['users'][0]['id']==account_id
    check('user search has only bounded minimal identity metadata',set(rows['users'][0])=={'id','created','email','effective_plan','plan','commercial_active','expires_at','devices','suspended','disabled'})
    user_path=path+'/users/'+account_id
    st,detail,_=req(user_path,headers=auth);assert st==200
    mutation={'action':'bonus','calls':17,'reason':'synthetic admin test'}
    check('operator writes require CSRF and exact canonical Origin',
          req(user_path,obj=mutation,headers={**auth,'Origin':issuer})[0]==403 and second(user_path,obj=mutation,headers={**write,'Origin':'https://foreign.invalid'})[0]==403)
    check('invalid quota adjustment and empty reason are rejected',
          req(user_path,obj={**mutation,'calls':-1},headers=write)[0]==400 and second(user_path,obj={**mutation,'reason':''},headers=write)[0]==400)
    original=detail['bonus']
    assert second(user_path,obj=mutation,headers=write)[0]==200
    check('bonus persists to other node without resetting usage' if peer else 'bonus persists without resetting usage',
          req(user_path,headers=auth)[1]['bonus']==17 and req(user_path,headers=auth)[1]['usage']['used']==detail['usage']['used'])
    assert req(user_path,obj={**mutation,'calls':original},headers=write)[0]==200
    revision=detail['membership']['revision']
    expiry=int(time.time())+3600
    grant={'action':'membership','revision':revision,'expires_at':expiry,'reason':'synthetic grant'}
    st,updated,_=second(user_path,obj=grant,headers=write);assert st==200,(st,updated)
    check('operator Pro grant preserves staged activation and updates exact expiry',updated['membership']['plan']=='pro' and updated['membership']['expires_at']==expiry)
    check('stale Pro revision is rejected',req(user_path,obj=grant,headers=write)[0]==409)
    restore={'action':'membership','revision':updated['membership']['revision'],'expires_at':detail['membership']['expires_at'],'reason':'restore fixture membership'}
    assert req(user_path,obj=restore,headers=write)[0]==200
    st,plans,_=second(path+'/plans',headers=auth);assert st==200
    change={'revision':plans['revision'],'free_monthly_limit':plans['free_monthly_limit'],'pro_price_display':plans['pro_price_display'],'reason':'test plan settings'}
    check('plan configuration edits retain activation flag and require revision',
          req(path+'/plans',obj=change,headers=write)[0]==200 and second(path+'/plans',obj=change,headers=write)[0]==409)
    suspend={'action':'suspend','suspended':True,'reason':'test pause'}
    assert second(user_path,obj=suspend,headers=write)[0]==200
    check('pause blocks new calls only and ordinary account remains authenticated',
          req(user_path,headers=auth)[1]['abuse']['suspended'] is True and req('/admin/session',headers={'Cookie':user_cookie})[1]['authenticated'])
    assert req(user_path,obj={**suspend,'suspended':False},headers=write)[0]==200
    disable={'action':'disabled','disabled':True,'reason':'test account disable'}
    assert second(user_path,obj=disable,headers=write)[0]==200
    check('account disable denies existing ordinary browser session',req('/admin/session',headers={'Cookie':user_cookie})[1]['authenticated'] is False)
    check('account disable denies previously issued MCP credential',
          second('/mcp',obj={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}},headers={'Authorization':'Bearer '+mcp_token,'Accept':'application/json, text/event-stream'})[0]==401)
    assert req(user_path,obj={**disable,'disabled':False},headers=write)[0]==200
    check('restoring account retains data and ordinary browser session',second('/admin/session',headers={'Cookie':user_cookie})[1]['authenticated'])
    st,audit,_=second(path+'/audit',headers=auth);assert st==200
    actions={r['action'] for r in audit['entries']}
    check('successful writes have separate atomic audit records',{'membership','bonus','plan_config','suspend','account_disabled'}<=actions)
    assert all('reason' in r and 'before' in r and 'after' in r for r in audit['entries'])
    if exercise_browser:
        from playwright.sync_api import sync_playwright, expect
        with sync_playwright() as playwright:
            for engine in (playwright.chromium,playwright.webkit):
                browser=engine.launch()
                storage_state=None
                for width,height in ((390,844),(320,640),(844,390),(1440,900)):
                    is_mobile=width!=1440
                    context=browser.new_context(ignore_https_errors=True,has_touch=is_mobile,is_mobile=is_mobile,viewport={'width':width,'height':height},storage_state=storage_state,color_scheme='dark' if width in (320,1440) else 'light')
                    page=context.new_page()
                    page.goto(issuer+'/operator')
                    directory=pathlib.Path(os.environ['RUNNER_TEMP'])/'aic-operator-screens' if os.environ.get('RUNNER_TEMP') else None
                    if directory:
                        directory.mkdir(exist_ok=True)
                    def shot(view,full=False):
                        if directory:
                            page.screenshot(path=str(directory/f'{engine.name}-{width}-{view}.png'),full_page=full)
                    def fit():
                        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                    def nav(label):
                        page.get_by_role('button',name=label,exact=True).click()
                    def editor(label,heading):
                        page.get_by_role('button',name=label,exact=True).click()
                        expect(page.locator('#editor')).to_be_visible()
                        expect(page.locator('#edit-title')).to_have_text(heading)
                        fit()
                    def cancel():
                        page.get_by_role('button',name='取消',exact=True).click()
                        expect(page.locator('#editor')).not_to_be_visible()
                    def save(reason):
                        old_content=page.locator('#content').locator(':scope > *').first.element_handle()
                        page.locator('#reason').fill(reason)
                        held=[]
                        pattern="**/operator-api/**"
                        # Migrate from the previous view while saving: hold the
                        # real reload so the success toast and indeterminate
                        # progressbar must coexist without ambiguous live roles.
                        page.route(pattern, lambda route: held.append(route) if route.request.method=='GET' else route.continue_())
                        try:
                            with page.expect_response(lambda r:'/operator-api/' in r.url and r.request.method=='POST') as response:
                                page.get_by_role('button',name='确认变更').click()
                            assert response.value.status==200
                            expect(page.locator('#editor')).not_to_be_visible()
                            expect(page.get_by_role('progressbar',name='加载中…')).to_be_visible()
                            expect(page.locator('#content')).to_have_attribute('aria-busy','true')
                            expect(page.get_by_role('status')).to_have_text('变更已保存')
                            expect(page.locator('#notice')).to_be_visible()
                            page.wait_for_function('(node) => !node.isConnected',arg=old_content)
                            assert len(held)==1
                        finally:
                            for route in held:
                                route.continue_()
                            page.unroute(pattern)
                        expect(page.locator('#content .view-spinner')).not_to_be_visible()
                        expect(page.locator('#notice')).to_have_text('变更已保存')
                        expect(page.locator('#notice')).to_be_visible()
                    if width==390:
                        expect(page.locator('#login')).to_be_visible()
                        fit()
                        shot('login')
                        page.locator('#password').fill(PASSWORD)
                        page.get_by_role('button',name='进入管理后台').click()
                    page.get_by_text('全部用户').wait_for()
                    fit()
                    shot('overview')
                    if is_mobile:
                        assert page.evaluate("getComputedStyle(document.body).touchAction") in ("pan-x pan-y", "pan-y pan-x")
                        assert page.evaluate("document.querySelector('meta[name=viewport]').content") == "width=device-width, initial-scale=1, viewport-fit=cover"
                        assert page.evaluate("""() => {
                          const gesture = new Event('gesturestart', {cancelable:true})
                          window.dispatchEvent(gesture)
                          return gesture.defaultPrevented
                        }""")
                        if engine.name == 'chromium' and width == 390:
                            cdp = context.new_cdp_session(page)
                            for typ, distances in [('touchStart',[-25,25]),('touchMove',[-55,55]),('touchMove',[-90,90]),('touchEnd',[])]:
                                cdp.send('Input.dispatchTouchEvent',{'type':typ,'touchPoints':[{'x':195+dx,'y':250,'id':i} for i,dx in enumerate(distances)]})
                            page.wait_for_timeout(200)
                            assert abs(page.evaluate('window.visualViewport.scale')-1)<0.01
                            page.touchscreen.tap(25,95)
                            page.touchscreen.tap(25,95)
                            page.wait_for_timeout(200)
                            assert abs(page.evaluate('window.visualViewport.scale')-1)<0.01
                        assert page.evaluate("""() => {
                          window.scrollTo(0,500)
                          return window.scrollY > 0
                        }""")
                        page.evaluate('window.scrollTo(0,0)')
                    expect(page.locator('.mobile-nav' if is_mobile else '.desktop-sidebar')).to_be_visible()
                    expect(page.locator('.desktop-sidebar' if is_mobile else '.mobile-nav')).not_to_be_visible()
                    # Hold a user-list response while switching to Plans. The
                    # loading state must replace old controls immediately and
                    # a late result/failure cannot replace the current page.
                    if width in (390,1440):
                        held=[]
                        pattern="**/operator-api/users?*"
                        page.route(pattern,lambda route:held.append(route))
                        nav('用户与会员')
                        expect(page.locator('#content .view-spinner')).to_be_visible()
                        expect(page.locator('#content')).to_have_attribute('aria-busy','true')
                        expect(page.get_by_text('全部用户')).not_to_be_visible()
                        expect(page.locator('#title')).to_have_text('用户与会员')
                        shot('loading')
                        nav('套餐设置')
                        expect(page.get_by_role('heading',name='套餐配置')).to_be_visible()
                        assert len(held)==1
                        held[0].fulfill(status=503,content_type='application/json',body='{"error":"operator_unavailable"}')
                        page.unroute(pattern)
                        page.wait_for_timeout(120)
                        expect(page.get_by_role('heading',name='套餐配置')).to_be_visible()
                        expect(page.locator('#content .view-state')).not_to_be_visible()
                        expect(page.locator('#notice')).not_to_be_visible()
                        held.clear()
                        page.route(pattern,lambda route:held.append(route))
                        nav('用户与会员')
                        expect(page.locator('#content .view-spinner')).to_be_visible()
                        nav('套餐设置')
                        expect(page.get_by_role('heading',name='套餐配置')).to_be_visible()
                        assert len(held)==1
                        held[0].fulfill(content_type='application/json',body='{"users":[],"more":false}')
                        page.unroute(pattern)
                        page.wait_for_timeout(120)
                        expect(page.get_by_role('heading',name='套餐配置')).to_be_visible()
                        # A current request failure offers retry, not a stale
                        # page or a logout; a retry uses the same active route.
                        page.route("**/operator-api/audit?*",lambda route:route.fulfill(status=503,content_type='application/json',body='{"error":"operator_unavailable"}'))
                        nav('操作记录')
                        expect(page.get_by_role('button',name='重试',exact=True)).to_be_visible()
                        expect(page.locator('#content')).not_to_have_attribute('aria-busy','true')
                        page.unroute("**/operator-api/audit?*")
                        page.get_by_role('button',name='重试',exact=True).click()
                        expect(page.locator('.view-state')).not_to_be_visible()
                        nav('概览')
                        expect(page.get_by_text('全部用户')).to_be_visible()
                    nav('用户与会员')
                    page.locator('#search').fill(account_id)
                    page.get_by_role('button',name='搜索').click()
                    expect(page.locator(".mobile-users .user-card" if is_mobile else ".table .row")).to_have_count(1)
                    fit()
                    shot('users')
                    page.get_by_role('button',name='管理',exact=True).click()
                    page.get_by_text('本周期调用').wait_for()
                    fit()
                    shot('account',True)
                    editor('开通 / 延长 Pro','设置 Pro 到期时间')
                    expect(page.locator('#edit-expiry')).to_be_visible()
                    shot('editor')
                    cancel()
                    editor('取消 Pro','立即降级为免费版')
                    cancel()
                    editor('调整额外额度','本周期额外调用额度')
                    expect(page.locator('#edit-calls')).to_be_visible()
                    save('synthetic mobile quota check') if width==390 else cancel()
                    expect(page.get_by_text('本周期调用')).to_be_visible()
                    editor('暂停新调用','暂停新调用')
                    if width==390:
                        save('synthetic mobile pause')
                        expect(page.get_by_role('button',name='恢复新调用')).to_be_visible()
                        editor('恢复新调用','恢复新调用')
                        save('synthetic mobile resume')
                        expect(page.get_by_role('button',name='暂停新调用')).to_be_visible()
                    else:
                        cancel()
                    editor('禁用账号','禁用账号')
                    cancel()
                    nav('套餐设置')
                    expect(page.get_by_role('heading',name='套餐配置')).to_be_visible()
                    fit()
                    shot('plans',True)
                    editor('编辑配置','编辑套餐')
                    expect(page.locator('#edit-limit')).to_be_visible()
                    save('synthetic mobile plan check') if width==390 else cancel()
                    expect(page.get_by_role('heading',name='套餐配置')).to_be_visible()
                    nav('操作记录')
                    expect(page.locator('.audit-item').first).to_be_visible()
                    page.locator('.audit-item summary').first.click()
                    expect(page.locator('.audit-item pre').first).to_be_visible()
                    fit()
                    shot('audit')
                    storage_state=context.storage_state()
                    context.close()
                browser.close()
        check('operator browser desktop/mobile viewports pass Chromium and WebKit',True)
    check('operator logout on peer revokes session everywhere' if peer else 'operator logout revokes session',second(path+'/logout',obj={},headers=write)[0]==204 and req(path+'/overview',headers=auth)[0]==401)
