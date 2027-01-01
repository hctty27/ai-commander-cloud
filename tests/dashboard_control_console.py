"""Real browser console routing, large device list, filters and asynchronous update."""
from pathlib import Path
import json,sys,os
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1]
ORIGIN='https://dashboard.test'
TARGET='11111111-2222-4333-8444-555555555555'
GROUP='22222222-3333-4444-8555-666666666666'
OFFER='11111111-1222-4333-8444-555555555555'
MEMBER_A='33333333-4444-4555-8666-777777777777'
MEMBER_B='44444444-5555-4666-8777-888888888888'
OUT=Path('apple-dashboard-preview');OUT.mkdir(exist_ok=True)

def exercise(browser,locale,width):
    ctx=browser.new_context(locale=locale,viewport={'width':width,'height':850},is_mobile=width<400,has_touch=width<400)
    page=ctx.new_page();errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    rows=[{'id':TARGET,'device_name':'Update workstation','platform':'windows','status':'online','release_version':'v0.4.2','update':{'id':OFFER,'version':'v0.4.3'}}]+[
        {'id':f'00000000-0000-4000-8000-{i:012d}','device_name':f'Node {i:03d}','platform':'linux','status':'online' if i%2 else 'offline','release_version':'v0.4.2'} for i in range(1,1000)]
    state={'spaces':[],'pending':[],'sharing_available':True,'sharing_modes':{TARGET:'owner_managed'},'sharing_gate':True,'member_devices':{},'update':None,'posts':[],'usage':{'used':8200,'reserved':1,'limit':10000,'remaining':1799,'period_start':1787700000,'resets_at':1790378400}}
    memory={'enabled':False,'entitled':True,'revision':0}
    memory_entries=[];memory_rev=0
    def route(r):
        nonlocal memory_rev
        path=r.request.url.removeprefix(ORIGIN)
        if path=='/':return r.fulfill(content_type='text/html',body=(ROOT/'web/index.html').read_text())
        if path.startswith('/assets/'):
            name=path.split('/')[-1];file=ROOT/'web'/name
            if name=='commander-icon.svg':file=ROOT/'assets/ai-commander.svg'
            if file.exists():return r.fulfill(path=str(file))
        if path=='/admin/session':body={'mode':'oidc','authenticated':True,'csrf':'fixture','mock':False,'device_groups':True,'email_login':True,'account_type':'email','monthly_usage':True,'google_link_available':True,'authorized_clients':True,'shared_spaces':True,'device_memory':True}
        elif path=='/account/shared-spaces':
            if r.request.method=='POST':
                assert r.request.headers.get('x-aic-csrf')=='fixture'
                state['spaces'].append({'id':GROUP,'name':r.request.post_data_json['name'],'role':'owner'})
                body={'id':GROUP}
            else:body={'spaces':state['spaces'],'device_sharing_available':state['sharing_available']}
        elif path=='/account/shared-spaces/'+GROUP+'/members':body={'members':[]}
        elif path=='/account/shared-spaces/'+GROUP+'/invite':
            assert r.request.headers.get('x-aic-csrf')=='fixture'
            assert r.request.post_data_json=={'email':'fixture@example.invalid','send_email':True,'locale':'zh-CN' if locale.startswith('zh') else 'en'}
            body={'token':'A'*43,'sent':False,'expires_in':900}
        elif path=='/shared-spaces/'+GROUP+'/device-requests':
            if r.request.method=='POST':
                assert r.request.headers.get('x-aic-csrf')=='fixture'
                assert r.request.post_data_json=={'device_id':TARGET}
                state['pending']=[{'device_id':TARGET,'share_epoch':OFFER,'created':1787700000,'state':'pending_local_consent'}]
                body={'device_id':TARGET,'share_epoch':OFFER,'state':'pending_local_consent','device_sharing_available':state['sharing_available']}
            else:body={'requests':state['pending'],'device_sharing_available':state['sharing_available'],'agent_sharing_modes':state['sharing_modes'],'owner_managed_sharing_available':state['sharing_gate'] and state['sharing_available']}
        elif path=='/shared-spaces/'+GROUP+'/device-requests/cancel':
            assert r.request.headers.get('x-aic-csrf')=='fixture'
            assert r.request.post_data_json=={'device_id':TARGET,'share_epoch':OFFER}
            state['pending']=[];body={'cancelled':True}
        elif path in ('/shared-spaces/'+MEMBER_A+'/devices','/shared-spaces/'+MEMBER_B+'/devices'):
            assert r.request.method=='GET'
            body={'devices':state['member_devices'].get(path.split('/')[2],[]),'device_sharing_available':state['sharing_available']}
        elif path=='/account/device-memory':
            if r.request.method=='POST':
                assert r.request.headers.get('x-aic-csrf')=='fixture'
                data=r.request.post_data_json
                assert data['revision']==memory['revision']
                memory['enabled']=data['enabled'];memory['revision']+=1
            body=memory
        elif path.startswith('/device-memory/'+TARGET):
            if r.request.method=='POST':
                assert r.request.headers.get('x-aic-csrf')=='fixture'
                data=r.request.post_data_json
                assert data['settings_revision']==memory['revision']
                if path.endswith('/verify'):
                    assert memory['enabled'];body={'queued':True}
                else:
                    assert data['revision']==memory_rev
                    if path.endswith('/delete'):
                        memory_entries.clear()
                    else:
                        e=data['entries'][0]
                        memory_entries[:]=[{**e,'id':'fixture-entry','check_state':'note','checked':None,'updated':1798000000}]
                    memory_rev+=1;body={'updated':True,'revision':memory_rev}
            else:
                body={'settings':memory,'revision':memory_rev,'summary':'\n'.join(e['content'] for e in memory_entries),'entries':memory_entries,'next_offset':None}
        elif path=='/account/clients':body={'clients':[]}
        elif path=='/account/usage':body=state['usage']
        elif path=='/devices':body=rows
        elif path=='/device-groups':body={'groups':[{'id':GROUP,'name':'Engineering'}],'memberships':[{'device_id':row['id'],'group_id':GROUP} for row in rows[:60]]}
        elif path=='/device/update':
            state['posts'].append(r.request.post_data_json)
            state['update']=r;return
        elif path=='/device/rename':
            data=r.request.post_data_json
            for d in rows:
                if d['id']==data['device_id']:d['device_name']=data['alias']
            body={'renamed':True,'device_id':data['device_id']}
        else:return r.fulfill(status=404,content_type='application/json',body='{}')
        return r.fulfill(content_type='application/json',body=json.dumps(body))
    page.route('**/*',route);page.goto(ORIGIN+'/')
    expect(page.locator('#app')).to_be_visible()
    expect(page.locator('#summary-total')).to_have_text('1000')
    expect(page.locator('.device-card')).to_have_count(24)
    prefix=f'control-console-{browser.browser_type.name}-{width}-{locale}'
    page.screenshot(path=OUT/(prefix+'-devices.png'),animations='disabled')
    expect(page.locator('#pair-panel')).to_be_hidden()
    expect(page.locator('#connector-panel')).to_be_hidden()
    page.locator('.device-pagination button').last.click()
    expect(page.locator('.device-card')).to_have_count(24)
    page.locator('.device-pagination button').last.click()
    expect(page.locator('.device-card')).to_have_count(24)
    def select_group(group):
        page.locator('#device-group-filter').click()
        page.locator('[role=menuitemradio][data-value="'+group+'"]').click()
    select_group(GROUP)
    expect(page.locator('.device-card')).to_have_count(24)
    select_group('all')
    page.locator('#device-search').fill('Node 125')
    expect(page.locator('.device-card')).to_have_count(1)
    expect(page.locator('.row-name')).to_have_text('Node 125')
    def select_status(value):
        page.locator('#device-status-filter [data-status='+value+']').click()
        expect(page.locator('[data-status='+value+']')).to_have_attribute('aria-pressed','true')
    select_status('offline')
    expect(page.locator('.device-card')).to_have_count(0)
    expect(page.locator('.filter-empty')).to_be_visible()
    select_status('all')
    page.locator('#device-search').fill('')
    page.locator('[data-console-nav=usage]').click()
    expect(page.locator('#usage-content')).to_be_visible()
    expect(page.locator('#usage-used')).to_have_text('8,200')
    expect(page.locator('#usage-warning')).to_be_visible()
    expect(page.locator('#usage-progress')).to_have_attribute('value','82')
    expect(page.locator('#usage-reserved')).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    page.screenshot(path=OUT/(prefix+'-usage.png'),animations='disabled')
    state['usage']={'used':0,'reserved':0,'limit':10000,'remaining':10000,'period_start':1790378400,'resets_at':1792970400}
    expect(page.locator('#usage-used')).to_have_text('0',timeout=10000)
    page.locator('[data-console-nav=devices]').click()
    page.locator('#add-device').click();expect(page.locator('#pair-panel')).to_be_visible()
    page.screenshot(path=OUT/(prefix+'-pair.png'),animations='disabled')
    assert page.locator('dialog[open]').count()==1
    page.keyboard.press('Escape');expect(page.locator('dialog[open]')).to_have_count(0)
    page.locator('[data-console-nav=clients]').click();page.locator('[data-client-tab=connect]').click();expect(page.locator('#connector-panel')).to_be_visible()
    page.screenshot(path=OUT/(prefix+'-clients.png'),animations='disabled')
    state['usage'].update(limit=20000,remaining=20000,membership={'active':True,'plan':'free','effective_plan':'free','expires_at':None,'revision':0,'device_memory':False,'free_monthly_limit':20000,'pro_price_display':'¥19 / month'})
    memory['entitled']=False
    page.locator('[data-console-nav=account]').click();expect(page.locator('.account-panel')).to_be_visible()
    expect(page.locator('.membership-card')).to_be_visible()
    expect(page.locator('.membership-card')).to_contain_text('20,000')
    expect(page.locator('.memory-switch')).to_be_disabled()
    page.screenshot(path=OUT/(prefix+'-free-membership.png'),animations='disabled')
    state['usage'].update(limit=None,remaining=None,membership={**state['usage']['membership'],'plan':'pro','effective_plan':'pro','device_memory':True,'expires_at':1799000000,'revision':1})
    memory['entitled']=True
    page.locator('[data-console-nav=devices]').click()
    page.locator('[data-console-nav=account]').click()
    expect(page.locator('.membership-card')).to_contain_text('Pro')
    expect(page.locator('.memory-switch')).to_be_enabled()
    page.screenshot(path=OUT/(prefix+'-pro-membership.png'),animations='disabled')
    page.screenshot(path=OUT/(prefix+'-account.png'),animations='disabled')
    switch=page.locator('.memory-switch')
    expect(switch).to_have_attribute('aria-checked','false')
    switch.click()
    expect(switch).to_have_attribute('aria-checked','true')

    page.locator('[data-console-nav=clients]').click();expect(page.locator('[data-console-view=clients]')).to_be_visible()
    page.locator('[data-console-nav=devices]').click();expect(page.locator('[data-console-view=devices]')).to_be_visible()
    first_device=page.locator('.device-card').filter(has_text='Update workstation')
    first_device.locator('[data-action=device-menu]').click()
    page.locator('[data-action=memory]').click()
    panel=page.locator('.device-memory-panel')
    expect(panel).to_be_visible()
    panel.get_by_role('button',name='添加' if locale.startswith('zh') else 'Add',exact=True).click()
    panel.locator('form input').first.fill('Synthetic note')
    panel.locator('form textarea').fill('Private context example (not live state)')
    panel.locator('form input').last.fill('/tmp/synthetic-object')
    panel.locator('form button[type=submit]').click()
    expect(panel.locator('.memory-note')).to_have_count(1)
    expect(panel.locator('.memory-summary')).to_contain_text('Private context example')
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    page.screenshot(path=OUT/(prefix+'-memory.png'),animations='disabled')
    panel.get_by_role('button',name='删除' if locale.startswith('zh') else 'Delete',exact=True).click()
    panel.get_by_role('button',name='确认删除' if locale.startswith('zh') else 'Confirm delete',exact=True).click()
    expect(panel.locator('.memory-note')).to_have_count(0)
    page.keyboard.press('Escape')
    expect(panel).to_be_hidden()

    page.goto(ORIGIN+'/#pair');expect(page.locator('#pair-panel')).to_be_visible();page.keyboard.press('Escape')
    page.locator('[data-console-nav=spaces]').click()
    expect(page.locator('#shared-spaces-root')).to_be_visible()
    page.locator('#create-space').click();page.locator('#space-name').fill('Synthetic shared space')
    page.locator('#device-action-confirm').click()
    def select_menu(selector,value):
        page.locator(selector).click()
        page.locator('[role="menuitemradio"][data-value="'+value+'"]').click()
    page.locator('#space-select').click()
    expect(page.locator('[role="menuitemradio"]')).to_have_count(1)
    page.keyboard.press('Escape')
    expect(page.locator('.shared-space-detail h2')).to_have_text('Synthetic shared space')
    page.locator('#invite-member').click();page.locator('#space-email').fill('fixture@example.invalid')
    page.locator('#device-action-confirm').click()
    expect(page.locator('#invite-receipt')).to_have_value('A'*43)
    expect(page.locator('.invite-result small')).to_contain_text('邮件发送未确认' if locale.startswith('zh') else 'Email delivery not confirmed')
    page.locator('#device-action-cancel').click()
    state['sharing_gate']=False
    expect(page.locator('#request-share')).to_be_disabled(timeout=10000)
    expect(page.locator('.availability-note')).to_contain_text('暂时无法添加共享设备' if locale.startswith('zh') else 'New sharing is temporarily unavailable')
    state['sharing_gate']=True
    expect(page.locator('#request-share')).to_be_enabled(timeout=10000)
    page.locator('#request-share').click();select_menu('#share-device',TARGET)
    page.locator('#device-action-confirm').click()
    expect(page.locator('.pending-label')).to_have_count(1)
    shared_row=page.locator('.device-row').filter(has_text='Update workstation')
    expect(shared_row).to_be_visible()
    expect(shared_row.locator('.device-state')).to_contain_text('正在同步' if locale.startswith('zh') else 'Syncing sharing')
    state['sharing_modes']={TARGET:'upgrade_required'}
    expect(shared_row.locator('.device-state')).to_contain_text('请升级 Agent' if locale.startswith('zh') else 'Upgrade Agent',timeout=10000)
    state['sharing_modes']={}
    expect(shared_row.locator('.device-state')).to_contain_text('等待设备连接' if locale.startswith('zh') else 'Waiting for device connection',timeout=10000)
    state['sharing_modes']={TARGET:'owner_managed'}
    state['pending'][0]['state']='approved'
    expect(shared_row.locator('.device-state')).to_contain_text('共享已确认' if locale.startswith('zh') else 'Sharing confirmed',timeout=10000)
    shared_row.locator('button').click()
    expect(page.locator('.space-actions-popover [data-action=revoke-share]')).to_have_text('撤销共享' if locale.startswith('zh') else 'Revoke sharing')
    page.locator('.space-actions-popover [data-action=revoke-share]').click()
    expect(page.locator('dialog[open] .confirm-copy')).to_contain_text('成员将失去' if locale.startswith('zh') else 'Members will lose access')
    page.locator('#device-action-confirm').click()
    expect(shared_row).to_have_count(0)
    page.locator('#request-share').click();select_menu('#share-device',TARGET)
    page.locator('#device-action-confirm').click()
    shared_row.locator('button').click()
    expect(page.locator('.space-actions-popover [data-action=cancel-share]')).to_have_text('取消申请' if locale.startswith('zh') else 'Cancel request')
    page.locator('.space-actions-popover [data-action=cancel-share]').click();page.locator('#device-action-confirm').click()
    expect(shared_row).to_have_count(0)
    state['sharing_available']=False
    page.locator('.refresh-button').click()
    expect(page.locator('.availability-note')).to_be_visible()
    expect(page.locator('#share-device')).to_have_count(0)
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    page.screenshot(path=OUT/(prefix+'-spaces.png'),animations='disabled')
    page.locator('[data-console-nav=devices]').click()
    state['sharing_available']=True
    state['spaces']=[{'id':MEMBER_A,'name':'Member space A','role':'member'},{'id':MEMBER_B,'name':'Member space B','role':'member'}]
    state['member_devices']={
        MEMBER_A:[{'device_id':TARGET,'device_name':'Shared Linux alias','platform':'linux','state':'approved','connection':'unknown'}],
        MEMBER_B:[{'device_id':GROUP,'device_name':'Shared Windows alias','platform':'windows','state':'approved','connection':'confirmed'}],
    }
    page.locator('[data-console-nav=spaces]').click()
    expect(page.locator('#invite-receipt')).to_have_count(0)
    expect(page.locator('#share-device')).to_have_count(0)
    expect(page.locator('.device-row')).to_have_count(1)
    expect(page.locator('.device-row')).to_contain_text('Shared Linux alias')
    expect(page.locator('.device-row')).to_contain_text('连接状态待确认' if locale.startswith('zh') else 'Connection unknown')
    state['member_devices'][MEMBER_A]=[]
    expect(page.locator('.device-row')).to_have_count(0,timeout=10000)
    select_menu('#space-select',MEMBER_B)
    expect(page.locator('.device-row')).to_have_count(1)
    expect(page.locator('.device-row')).to_contain_text('Shared Windows alias')
    expect(page.locator('.device-row')).to_contain_text('连接已确认' if locale.startswith('zh') else 'Connection confirmed')
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    page.screenshot(path=OUT/(prefix+'-member.png'),animations='disabled')

    page.locator('[data-console-nav=devices]').click()
    first=page.locator('.device-card').filter(has_text='Update workstation')
    # A stale completed same-version attempt must not replace the new offer's
    # in-flight spinner while its HTTP request is held.
    rows[0]['update_progress']={'id':'99999999-2222-4333-8444-555555555555','version':'v0.4.3','phase':'busy'}
    first.locator('.device-update').click()
    with page.expect_request(ORIGIN+'/device/update'):
        page.locator('#device-action-confirm').click()
    expect(page.locator('.device-dialog')).to_be_hidden()
    page.locator('#reload').click()
    expect(first.locator('.row-spinner')).to_be_visible()
    page.screenshot(path=OUT/(prefix+'-updating.png'),animations='disabled')
    assert state['posts']==[{'device_id':TARGET,'offer_id':OFFER,'background':True}]
    # While the update HTTP request is still held, another device can open/cancel actions.
    second=page.locator('.device-card').filter(has_text='Node 001')
    second.locator('[data-action=device-menu]').click()
    page.locator('[data-action=rename]').click()
    expect(page.locator('#device-alias-input')).to_be_visible()
    page.locator('#device-action-cancel').click()
    expect(page.locator('.device-dialog')).to_be_hidden()
    assert state['update'] is not None
    rows[0].pop('update')
    state['update'].fulfill(content_type='application/json',body=json.dumps({'status':'requested','version':'v0.4.3'}))
    expect(first.locator('.row-spinner')).to_be_visible()
    rows[0]['release_version']='v0.4.3'
    rows[0]['update_progress']={'id':OFFER,'version':'v0.4.3','phase':'success'}
    expect(first.locator('.update-indicator')).to_have_attribute('data-phase','success',timeout=15000)
    assert len(state['posts'])==1
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    assert not errors,errors
    print('PASS scalable console, async update and independent device action',locale,width,flush=True)
    ctx.close()

if __name__=='__main__':
    with sync_playwright() as p:
        browser=getattr(p,sys.argv[1]).launch(**({'executable_path':os.environ['AIC_TEST_CHROMIUM_BIN'],'args':['--no-sandbox']} if sys.argv[1]=='chromium' and os.environ.get('AIC_TEST_CHROMIUM_BIN') else {}))
        for locale,width in [('en',1440),('zh-CN',390),('zh-CN',320)]:
            exercise(browser,locale,width)
        browser.close()
