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


if __name__ == '__main__':
    with sync_playwright() as pw:
        for engine in [getattr(pw,name) for name in test_engines(['chromium','webkit'])]:
            browser = launch(engine)
            try:
                scenario(browser, 'zh-CN', 320)
                scenario(browser, 'zh-CN', 390)
                scenario(browser, 'en-US', 320)
                scenario(browser, 'en-US', 1280)
            finally:
                browser.close()
