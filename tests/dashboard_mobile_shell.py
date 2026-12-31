"""Actual generated mobile console, dedicated edge-to-edge shell acceptance."""
import os, sys
from pathlib import Path
from playwright.sync_api import expect, sync_playwright
from dashboard_browser_runtime import launch
from dashboard_visual_consistency import fixture, mobile_chrome, ORIGIN

OUT=Path(os.getenv('AIC_MOBILE_SHELL_OUT','/tmp/aic-mobile-shell-preview'))
OUT.mkdir(exist_ok=True)

def test(browser, profile, width, height, locale, theme):
    options={**profile, "viewport":{'width':width,'height':height},'screen':{'width':width,'height':height},
                                'locale':locale,'color_scheme':theme,'has_touch':True,'is_mobile':True}
    context=browser.new_context(**options)
    page=context.new_page();errors,external,writes=fixture(page)
    page.goto(ORIGIN+'/')
    expect(page.locator('.mobile-shell')).to_be_visible()
    expect(page.locator('.device-card')).to_have_count(24)
    mobile_chrome(page,(width,height,locale,theme))
    prefix=f'{browser.browser_type.name}-{width}-{locale}-{theme}'
    if width in (390,844):
        page.screenshot(path=OUT/f'{prefix}-top.png')
        page.locator('.mobile-content').evaluate('e=>e.scrollTop=e.scrollHeight')
        page.screenshot(path=OUT/f'{prefix}-bottom.png')
    # Header language picker continues to work when only the middle pane scrolls.
    page.locator('#language-trigger').tap()
    expect(page.locator('#lang-en')).to_be_visible()
    page.keyboard.press('Escape')
    page.locator('[data-console-nav=spaces]').tap()
    expect(page.locator('.device-row')).to_have_count(2)
    assert page.locator('.mobile-content').evaluate('e=>e.scrollTop')==0
    page.locator('[data-console-nav=clients]').tap()
    expect(page.locator('.client-row')).to_have_count(2)
    page.locator('.client-actions-trigger').last.tap()
    expect(page.locator('.client-revoke')).to_be_visible()
    page.keyboard.press('Escape')
    page.locator('[data-console-nav=usage]').tap()
    expect(page.locator('#usage-used')).to_have_text('8,200')
    page.locator('[data-console-nav=account]').tap()
    expect(page.locator('.account-panel')).to_be_visible()
    page.locator('[data-console-nav=devices]').tap()
    expect(page.locator('.device-card')).to_have_count(24)
    # Pinch gesture via the actual Chromium input pipeline; Safari/WebKit's
    # physical gesture recognizer and OS keyboard are not available here.
    if browser.browser_type.name=='chromium' and width==390:
        session=context.new_cdp_session(page)
        center=page.locator('.mobile-content').bounding_box()
        x=center['x']+center['width']/2;y=center['y']+min(240,center['height']/2)
        def dispatch(typ,points):
            session.send('Input.dispatchTouchEvent',{'type':typ,'touchPoints':[{'x':x+dx,'y':y,'id':n} for n,dx in enumerate(points)]})
        dispatch('touchStart',[-25,25]);dispatch('touchMove',[-55,55]);dispatch('touchMove',[-90,90]);dispatch('touchEnd',[])
        page.wait_for_timeout(200)
        assert abs(page.evaluate('window.visualViewport.scale')-1)<0.01
        point=page.locator('.mobile-brand').bounding_box()
        page.touchscreen.tap(point['x']+12,point['y']+20);page.touchscreen.tap(point['x']+12,point['y']+20)
        page.wait_for_timeout(200)
        assert abs(page.evaluate('window.visualViewport.scale')-1)<0.01
    # Emulate viewport reduced by keyboard and browser chrome. This proves
    # actual responsive geometry under resize, not a real iOS software keyboard.
    if width<768:
        page.locator('#device-search').tap()
        assert page.locator('#device-search').evaluate('e=>e===document.activeElement')
        page.set_viewport_size({'width':width,'height':max(300,height-260)})
        page.locator('#device-search').blur()
        page.locator('[data-console-nav=devices]').tap()
        mobile_chrome(page,(width,'reduced-height'))
        page.set_viewport_size({'width':height,'height':width})
        if width<=430 and height<=1100:
            expect(page.locator('.mobile-shell')).to_be_visible()
            page.locator('[data-console-nav=devices]').tap()
            mobile_chrome(page,(width,'orientation'))
    assert not errors and not external and not writes,(errors,external,writes)
    print('PASS mobile in-layout shell, touch/scroll/menu and no browser gesture zoom',prefix,flush=True)
    context.close()

if __name__=='__main__':
    with sync_playwright() as p:
        browser=launch(getattr(p,sys.argv[1]))
        profile=p.devices['iPhone 13' if sys.argv[1]=='webkit' else 'Pixel 7'].copy()
        profile.pop('default_browser_type',None)
        for args in [(320,640,'en','dark'),(390,844,'zh-CN','light'),
                     (430,932,'en','light'),(844,390,'zh-CN','dark')]:
            test(browser,profile,*args)
        browser.close()
