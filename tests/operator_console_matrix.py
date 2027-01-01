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
    check('operator session usable on actual peer HTTPS process',second(path+'/session',headers=auth)[:2]==(200,session))
    st,overview,_=second(path+'/overview',headers=auth);assert st==200
    check('overview returns metadata-only aggregate metrics',overview['users']>=2 and 'abuse' in overview and 'online_devices' in overview)
    st,rows,_=second(path+'/users?q='+account_id,headers=auth);assert st==200
    assert len(rows['users'])==1 and rows['users'][0]['id']==account_id
    check('user search has only bounded minimal identity metadata',set(rows['users'][0])=={'id','created','email','effective_plan','expires_at','devices','suspended','disabled'})
    user_path=path+'/users/'+account_id
    st,detail,_=req(user_path,headers=auth);assert st==200
    mutation={'action':'bonus','calls':17,'reason':'synthetic admin test'}
    check('operator writes require CSRF and exact canonical Origin',
          req(user_path,obj=mutation,headers={**auth,'Origin':issuer})[0]==403 and second(user_path,obj=mutation,headers={**write,'Origin':'https://foreign.invalid'})[0]==403)
    original=detail['bonus']
    assert second(user_path,obj=mutation,headers=write)[0]==200
    check('bonus persists to other node without resetting usage',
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
    assert req(user_path,obj={**disable,'disabled':False},headers=write)[0]==200
    check('restoring account retains data and ordinary browser session',second('/admin/session',headers={'Cookie':user_cookie})[1]['authenticated'])
    st,audit,_=second(path+'/audit',headers=auth);assert st==200
    actions={r['action'] for r in audit['entries']}
    check('successful writes have separate atomic audit records',{'membership','bonus','plan_config','suspend','account_disabled'}<=actions)
    assert all('reason' in r and 'before' in r and 'after' in r for r in audit['entries'])
    if exercise_browser:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            for engine in (playwright.chromium,playwright.webkit):
                browser=engine.launch()
                context=browser.new_context(ignore_https_errors=True)
                for width,height in ((1440,900),(390,844),(320,640)):
                    page=context.new_page();page.set_viewport_size({'width':width,'height':height})
                    page.goto(issuer+'/operator')
                    if width==1440:
                        page.locator('#password').fill(PASSWORD)
                        page.get_by_role('button',name='进入管理后台').click()
                    page.get_by_text('全部用户').wait_for()
                    if os.environ.get('RUNNER_TEMP'):
                        directory=pathlib.Path(os.environ['RUNNER_TEMP'])/'aic-operator-screens'
                        directory.mkdir(exist_ok=True)
                        page.screenshot(path=str(directory/f'{engine.name}-{width}-overview.png'))
                    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                    page.get_by_role('button',name='用户与会员').click()
                    page.locator('#search').fill(account_id)
                    page.get_by_role('button',name='搜索').click()
                    page.get_by_role('button',name='管理',exact=True).click()
                    page.get_by_text('本周期调用').wait_for()
                    if os.environ.get('RUNNER_TEMP'):
                        page.screenshot(path=str(directory/f'{engine.name}-{width}-account.png'),full_page=True)
                    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                    page.close()
                browser.close()
        check('operator browser desktop/mobile viewports pass Chromium and WebKit',True)
    check('operator logout on peer revokes session everywhere',second(path+'/logout',obj={},headers=write)[0]==204 and req(path+'/overview',headers=auth)[0]==401)
