"""Dashboard contract. No external site or actual device is contacted."""
from dashboard_installer_locale import ASSETS, CANON, CSP, HTML
import json
from dashboard_browser_runtime import launch,engines as test_engines
from playwright.sync_api import expect, sync_playwright


def scenario(browser, language, width):
    context = browser.new_context(locale=language, viewport={'width': width, 'height': 900})
    page = context.new_page()
    errors, posts = [], []
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    offer = {'id': 'abcdabcd-1234-4123-8123-123456789abc', 'version': 'v0.3.1'}
    device = {'device_name': 'Demo', 'id': 'abcdef01-2345-4678-9012-345678901234',
              'platform': 'linux', 'status': 'online', 'release_version': 'v0.3.0', 'update': offer}
    other = {**device, 'device_name': 'Other', 'id': 'other', 'status': 'offline', 'reconnecting': True}
    legacy = {**device, 'device_name': 'Legacy', 'id': 'legacy', 'platform': 'windows', 'manual_update_version': 'v0.3.3'}
    del legacy['update']

    def route(handler):
        req = handler.request
        path = req.url.removeprefix(CANON)
        if path == '/':
            return handler.fulfill(content_type='text/html', body=HTML, headers={'Content-Security-Policy': CSP})
        if path in ASSETS:
            mime, asset = ASSETS[path]
            return handler.fulfill(content_type=mime, body=asset.read_text())
        if path == '/admin/session':
            body = {'mode': 'oidc', 'authenticated': True, 'csrf': 'synthetic', 'mock': False}
        elif path == '/devices':
            body = [device, other, legacy]
        elif path == '/device/update':
            posts.append((req.method, req.headers.get('x-aic-csrf'), req.post_data_json))
            if len(posts)==1:
                offer['id']='99999999-9999-4999-8999-999999999999'
                return handler.fulfill(status=409,content_type='application/json',body=json.dumps({'error':'update_busy'}))
            body = {'status': 'requested', 'version': offer['version']}
            del device['update']
            if len(posts)==3:
                # Older server may report the authenticated new Agent version
                # but no separate attempt progress receipt.
                device.pop('update_progress',None)
                device['release_version']=offer['version']
            else:
                device['update_progress']={'id':offer['id'],'version':offer['version'],'phase':'updating'}
            return handler.fulfill(status=202,content_type='application/json',body=json.dumps(body))
        else:
            errors.append(path)
            return handler.abort()
        return handler.fulfill(content_type='application/json', body=json.dumps(body))

    page.route('**/*', route)
    page.goto(CANON + '/')
    button = page.locator('.device-update')
    confirm = page.locator('#device-action-confirm')
    expect(button).to_have_count(1)
    reconnect_badge=page.locator('.device-card').filter(has_text='Other').locator('.badge-status')
    expect(reconnect_badge).to_have_text('离线 · 重连中' if language=='zh-CN' else 'Offline · Reconnecting')
    assert not reconnect_badge.evaluate("el=>el.classList.contains('online')")
    expect(page.locator('.device-card').filter(has_text='Legacy').locator('.version-status')).to_have_text('请先从托盘更新至 v0.3.3' if language=='zh-CN' else 'Use the tray to update once to v0.3.3')
    expect(button).to_have_attribute('aria-label','更新至 v0.3.1' if language=='zh-CN' else 'Update to v0.3.1')
    assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1')
    button.click()
    expect(page.locator('dialog[open]')).to_contain_text('Demo')
    page.locator('#device-action-cancel').click()
    expect(confirm).to_have_count(0)
    button.click()
    expect(confirm).to_be_visible()
    # A new authenticated generation invalidates the pending dialog, even
    # if the target version and device ID have not changed.
    offer['id'] = '11111111-1222-4333-8444-555555555555'
    del other['reconnecting']
    expect(confirm).to_have_count(0, timeout=9000)
    expect(reconnect_badge).to_have_text('离线' if language=='zh-CN' else 'Offline')
    assert not posts
    button.click()
    retired=offer['id']
    confirm.evaluate('(b)=>{b.click(); b.click()}')
    expect(page.locator('#message')).to_have_text('设备有任务正在执行，请等待任务结束后手动更新。' if language=='zh-CN' else 'Device has active tasks. Wait and manually retry the update.')
    expect(button).to_have_count(1)
    assert posts == [('POST','synthetic',{'device_id':device['id'],'offer_id':retired,'background':True})]
    # Busy never automatically retries. Reopen the current fresh offer and
    # explicitly confirm only after the simulated active task has ended.
    page.wait_for_timeout(300)
    assert len(posts)==1 and offer['id']!=retired
    button.click()
    expect(confirm).to_be_visible()
    confirm.evaluate('(b)=>{b.click(); b.click()}')
    expect(button).to_have_count(0)
    expect(page.locator('.device-card').filter(has_text='Demo').locator('.update-indicator')).to_contain_text('正在更新' if language=='zh-CN' else 'Updating')
    page.reload()
    expect(page.locator('.device-card').filter(has_text='Demo').locator('.update-indicator')).to_contain_text('正在更新' if language=='zh-CN' else 'Updating')
    assert len(posts)==2
    device['release_version']=offer['version']
    device['update_progress']['phase']='success'
    expect(page.locator('.device-card').filter(has_text='Demo').locator('.update-indicator')).to_contain_text('更新成功' if language=='zh-CN' else 'Updated successfully',timeout=10000)
    assert posts == [('POST','synthetic',{'device_id':device['id'],'offer_id':retired,'background':True}),('POST','synthetic',{'device_id':device['id'],'offer_id':offer['id'],'background':True})]
    if width==320 and language=='en-US':
        # Accepted exact offer + authenticated reported version provides a
        # temporary fallback success; every read must NOT reset its deadline.
        offer.update(id='01234567-1234-4123-8123-0123456789ab',version='v0.3.2')
        device['update']=offer
        page.locator('#reload').click();expect(button).to_be_visible()
        button.click();confirm.click()
        indicator=page.locator('.device-card').filter(has_text='Demo').locator('.update-indicator')
        expect(indicator).to_have_attribute('data-phase','success',timeout=10000)
        page.wait_for_timeout(2700)
        page.locator('#reload').click()
        expect(indicator).to_have_attribute('data-phase','success')
        page.wait_for_timeout(2700)
        page.locator('#reload').click()
        expect(indicator).to_have_count(0)
        assert posts[-1]==('POST','synthetic',{'device_id':device['id'],'offer_id':offer['id'],'background':True}) and len(posts)==3
        print('PASS bounded fallback update success expiry under repeated refresh',browser.browser_type.name,flush=True)
    assert not errors, errors
    context.close()
    print('PASS update UI', browser.browser_type.name, language, width, flush=True)


def compact_mobile_row(browser, language, width):
    """Keep the same card and following row at identical positions across
    every remote update phase, even with long device/group names."""
    from pathlib import Path
    import os
    context=browser.new_context(locale=language, viewport={'width':width,'height':844},has_touch=True,is_mobile=True,reduced_motion='reduce')
    page=context.new_page()
    device={'device_name':'Development workstation with a very long name '+('设备' if language=='zh-CN' else 'alias')*12,
            'id':'abcdef01-2345-4678-9012-345678901234','platform':'linux','status':'online','release_version':'v0.3.0'}
    other={'device_name':'Second workstation','id':'abcdef02-2345-4678-9012-345678901234','platform':'windows','status':'online','release_version':'v0.3.0'}
    offer={'id':'abcdabcd-1234-4123-8123-123456789abc','version':'v0.3.1'}
    group='44444444-0000-4444-8888-000000000001'
    requests=[]
    def route(handler):
        request=handler.request;path=request.url.removeprefix(CANON).split('?')[0]
        if path=='/':return handler.fulfill(content_type='text/html',body=HTML,headers={'Content-Security-Policy':CSP})
        if path in ASSETS:
            mime,asset=ASSETS[path];return handler.fulfill(content_type=mime,body=asset.read_text())
        assert request.method=='GET'
        if path=='/admin/session':body={'mode':'oidc','authenticated':True,'csrf':'synthetic','mock':False,'device_groups':True}
        elif path=='/devices':body=[device,other];requests.append(path)
        elif path=='/device-groups':body={'groups':[{'id':group,'name':'Long-group-name-'+('研发分组' if language=='zh-CN' else 'verylong')*6}],'memberships':[{'device_id':device['id'],'group_id':group}]}
        else:return handler.abort()
        return handler.fulfill(content_type='application/json',body=json.dumps(body))
    page.route('**/*',route)
    page.goto(CANON+'/')
    row=page.locator(f'[data-device="{device["id"]}"]');following=page.locator(f'[data-device="{other["id"]}"]')
    expect(row).to_be_visible();expect(row.locator('.mobile-row-group')).to_be_visible()
    expect(row.locator('.os-icon')).to_have_attribute('aria-label','Linux')
    expect(row.locator('.device-identity small')).not_to_be_visible()
    def measure(label):
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
        # The name and facts are the two visual lines; the two touch targets
        # have distinct columns and cannot overlap.
        name=row.locator('.row-name').bounding_box()
        facts=row.locator('.mobile-device-facts').bounding_box()
        menu=row.locator('[data-action=device-menu]').bounding_box()
        slot=row.locator('.mobile-update-slot').bounding_box()
        assert name['height']<=22 and facts['height']==22
        assert facts['y']>=name['y']+name['height']-1
        assert slot['x']+slot['width']<=menu['x']
        assert menu['height']>=44 and menu['width']>=44
        box=row.bounding_box();second=following.bounding_box()
        size=(round(box['height'],2),round(second['y']-box['y'],2))
        if os.environ.get('AIC_UPDATE_OUT'):
            out=Path(os.environ['AIC_UPDATE_OUT']);out.mkdir(parents=True,exist_ok=True)
            page.screenshot(path=out/f'{width}-{language}-{label}.png',animations='disabled')
        return size
    baseline=measure('normal')
    assert baseline == (72,72.0), (language,width,baseline)
    for phase in ('available','updating','success','busy','unknown','rejected','unavailable','offline','reconnecting','normal'):
        device.pop('update',None);device.pop('update_progress',None);device.pop('update_status_available',None);device.pop('reconnecting',None)
        device['status']='offline' if phase in ('offline','reconnecting') else 'online'
        if phase=='reconnecting':device['reconnecting']=True
        if phase in ('available','busy','unknown','rejected'):device['update']=offer
        if phase in ('updating','success','busy','unknown','rejected'):device['update_progress']={**offer,'phase':phase}
        if phase=='unavailable':device['update_status_available']=False
        before=len(requests)
        page.locator('#reload').click()
        page.wait_for_function("()=>document.querySelector('#reload').getAttribute('aria-busy')==='false'")
        assert len(requests)>before
        if phase=='available':
            expect(row.locator('.device-update')).to_be_visible()
            assert row.locator('.device-update').bounding_box()['height']>=44
            row.locator('.device-update').click();expect(page.locator('dialog[open]')).to_be_visible()
            page.locator('#device-action-cancel').click()
        elif phase=='unavailable':expect(row.locator('.update-status-unknown')).to_be_visible()
        elif phase in ('offline','reconnecting'):
            expect(row.locator('.badge-status')).to_have_attribute('class', 'status badge-status offline')
            expect(row.locator('.version-label')).to_have_text('版本未上报' if language=='zh-CN' else 'Version not reported')
        elif phase=='normal':expect(row.locator('.update-indicator,.device-update,.update-status-unknown')).to_have_count(0)
        else:expect(row.locator(f'.update-indicator[data-phase={"waiting" if phase=="updating" else phase}]')).to_be_visible()
        assert measure(phase)==baseline,(language,width,phase,baseline,measure(phase))
    print('PASS stable mobile update row',browser.browser_type.name,width,language,baseline,flush=True)
    context.close()


if __name__ == '__main__':
    with sync_playwright() as pw:
        for engine in [getattr(pw,name) for name in test_engines(['chromium','webkit'])]:
            browser = launch(engine)
            try:
                scenario(browser, 'zh-CN', 320)
                scenario(browser, 'zh-CN', 390)
                scenario(browser, 'en-US', 320)
                scenario(browser, 'en-US', 1280)
                for width in (320,390):
                    for language in ('zh-CN','en-US'):
                        compact_mobile_row(browser, language, width)
            finally:
                browser.close()
