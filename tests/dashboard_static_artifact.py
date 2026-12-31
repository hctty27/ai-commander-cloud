"""Actual independently packaged Web files, with a same-origin synthetic API."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import playwright
from dashboard_browser_runtime import launch,engines as test_engines
from playwright.sync_api import expect, sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
ORIGIN = 'https://dashboard.test'
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"


def exercise(browser, output, manifest, width):
    context = browser.new_context(locale='en-US', viewport={'width': width, 'height': 900})
    page = context.new_page()
    page.add_init_script("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{if(window.__failGuideCopy)throw Error('fixture denied');window.__guideCopied=value}}});")
    errors, calls = [], []
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    assets = {asset['path']: asset for asset in manifest['assets']}
    device = {'id': '11111111-2222-4333-8444-555555555555',
              'device_name': 'Static artifact workstation', 'platform': 'windows',
              'status': 'online', 'release_version': 'v0.4.5'}

    def route(handler):
        request = handler.request
        assert request.url.startswith(ORIGIN + '/'), request.url
        path = request.url.removeprefix(ORIGIN)
        calls.append(path)
        if path == '/':
            return handler.fulfill(content_type='text/html', body=(output/'index.html').read_bytes(),
                headers={'Content-Security-Policy': CSP, 'Cache-Control':'no-store'})
        if path in assets:
            asset = assets[path]
            return handler.fulfill(content_type=asset['content_type'],
                body=(output/path.lstrip('/')).read_bytes(),
                headers={'Cache-Control':'public, max-age=31536000, immutable'})
        if path == manifest['same_origin_config']:
            return handler.fulfill(content_type='text/javascript',
                body='Object.assign(document.documentElement.dataset,{"regionalLanguage":"zh-CN","releaseOrigin":"https://install.example","releaseRepository":"example/agent","cloudRepository":"example/cloud"});',
                headers={'Cache-Control':'no-store'})
        if path == '/admin/session':
            value = {'mode':'oidc','authenticated':True,'csrf':'synthetic','mock':False}
        elif path == '/devices':
            value = [device]
        else:
            return handler.fulfill(status=404, content_type='application/json', body='{}')
        return handler.fulfill(content_type='application/json', body=json.dumps(value),
            headers={'Cache-Control':'no-store'})

    page.route('**/*', route)
    page.goto(ORIGIN + '/')
    expect(page.locator('#app')).to_be_visible()
    expect(page.locator('.row-name')).to_have_text(device['device_name'])
    assert page.evaluate('document.documentElement.lang') == 'zh-CN'
    assert page.evaluate('document.documentElement.dataset.cloudRepository') == 'example/cloud'
    assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1')
    assert manifest['same_origin_config'] in calls
    assert '/admin/session' in calls and '/devices' in calls
    assert {path for path in assets if not path.endswith('.svg')}.issubset(calls), calls
    page.locator('[data-console-nav=clients]').click()
    expect(page.locator('#connector-panel')).to_be_visible()
    expect(page.locator('#endpoint')).to_have_value(ORIGIN+'/mcp')
    def choose_client(client):
        if width<768:
            picker=page.locator('#mobile-client-choice')
            expect(picker).to_be_visible()
            picker.select_option(client)
            expect(picker).to_have_value(client)
        else:
            page.locator(f'[data-client-guide={client}]').click()
    assert page.locator('[data-client-guide]').count()==10
    expect(page.locator('[data-client-guide=chatgpt]')).to_have_attribute('aria-pressed','true')
    assert page.locator('#copy-client-prompt').count()==0
    for manual,link in [('gemini','https://gemini.google.com/apps'),('claude-web','https://claude.ai/settings/connectors')]:
        choose_client(manual)
        assert page.locator('#copy-client-prompt').count()==0
        expect(page.locator('.client-guide-top a')).to_have_attribute('href',link)
    choose_client('chatgpt')
    assert page.locator('.client-group').count()==2
    # External-link decoration is a shared SVG, not part of the accessible name.
    link=page.get_by_role('link',name='打开 ChatGPT 插件',exact=True)
    expect(link).to_have_attribute('href','https://chatgpt.com/plugins')
    expect(link.locator('svg[data-icon=external]')).to_have_attribute('aria-hidden','true')
    for client,command in [('claude','claude mcp add'),('opencode','opencode mcp add'),('antigravity','agy mcp add'),('codex','codex mcp add'),('gemini-cli','gemini mcp add'),('workbuddy','streamableHttp')]:
        choice=page.locator(f'[data-client-guide={client}]')
        choose_client(client)
        expect(choice).to_have_attribute('aria-pressed','true')
        expect(page.locator('.guide-command-box pre')).to_contain_text(command)
        page.locator('#copy-client-prompt').click()
        expect(page.locator('#copy-client-prompt')).to_have_text('已复制')
        copied=page.evaluate('window.__guideCopied')
        assert ORIGIN+'/mcp' in copied and command in copied and 'list_devices' in copied and 'mcp:access' in copied
        page.locator('#copy-client-command').click()
        expect(page.locator('#copy-client-command')).to_have_text('已复制')
        assert command in page.evaluate('window.__guideCopied')
    choose_client('other')
    assert page.locator('#copy-client-command').count()==0
    page.locator('#copy-client-prompt').click()
    expect(page.locator('#copy-client-prompt')).to_have_text('已复制')
    assert ORIGIN+'/mcp' in page.evaluate('window.__guideCopied')
    page.evaluate('window.__failGuideCopy=true')
    choose_client('opencode')
    page.locator('#copy-client-prompt').click()
    expect(page.locator('#manual-client-prompt')).to_be_visible()
    assert ORIGIN+'/mcp' in page.locator('#manual-client-prompt').input_value()
    page.evaluate('window.__failGuideCopy=false')
    page.locator('#copy-client-prompt').click()
    expect(page.locator('#manual-client-prompt')).to_have_count(0)
    assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1')
    assert not errors, errors
    context.close()


def main():
    # The pinned Playwright Python image includes its driver Node runtime.
    node = shutil.which('node') or str(pathlib.Path(playwright.__file__).parent/'driver'/'node')
    with tempfile.TemporaryDirectory(prefix='aic-web-artifact-') as temp:
        exact = os.environ.get('AIC_WEB_ARTIFACT_DIR')
        output = pathlib.Path(exact) if exact else pathlib.Path(temp)/'web'
        if not exact:
            subprocess.run([node, str(ROOT/'frontend/scripts/package-static.mjs'), str(output)],
                check=True, cwd=ROOT)
        manifest = json.loads((output/'manifest.json').read_text())
        with sync_playwright() as p:
            for engine in test_engines(['chromium','webkit']):
                browser = launch(getattr(p, engine),headless=True)
                try:
                    for width in [390, 1440]:
                        exercise(browser, output, manifest, width)
                    print('PASS actual packaged Web same-origin browser', engine, flush=True)
                finally:
                    browser.close()


if __name__ == '__main__':
    main()
