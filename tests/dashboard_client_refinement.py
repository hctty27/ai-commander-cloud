"""Actual rendered client refinement screenshots with synthetic accounts only."""
import json, time, os, sys
from pathlib import Path
from playwright.sync_api import expect,sync_playwright
from dashboard_visual_consistency import fixture as visual_fixture, ORIGIN
from dashboard_browser_runtime import launch
OUT=Path(os.environ.get('AIC_CLIENT_PREVIEW','client-refinement-preview'));OUT.mkdir(exist_ok=True)

def run(browser,w,h,locale,theme):
 ctx=browser.new_context(viewport={'width':w,'height':h},screen={'width':w,'height':h},locale=locale,color_scheme=theme,has_touch=w<768,is_mobile=w<768,reduced_motion='reduce');p=ctx.new_page();errors,external,writes=visual_fixture(p)
 now=int(time.time());clients=[]
 for i,(n,alias) in enumerate([('ChatGPT','个人助手'),('Claude Code','开发工作台'),('Codex','代码研发'),('Gemini',None),('OpenCode',None)]):
  redirect=f'https://fixture.invalid/callback/{i}';clients.append({'client_id':f'fixture-client-{i}','client_name_unverified':n,'active_redirect_uris':[redirect],'authorized_at':now-86400,'expires_at':now+86400*(7+i),'grant_families':[{'id':chr(65+i)*43+'=','redirect_uri':redirect,'expires_at':now+86400*(7+i),'alias':alias}]})
 p.route(ORIGIN+'/account/clients',lambda r:r.fulfill(content_type='application/json',body=json.dumps({'clients':clients})))
 p.goto(ORIGIN+'/');p.locator('[data-console-nav=clients]').click();expect(p.locator('.client-instance')).to_have_count(5)
 assert p.locator('.client-brand-mark svg').count()==5
 assert p.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
 if w in (1440,390):p.screenshot(path=OUT/f'authorized-{w}-{theme}.png',animations='disabled')
 p.locator('.client-actions-trigger').first.click();expect(p.locator('.client-actions-menu')).to_be_visible();p.keyboard.press('Escape')
 p.locator('[data-client-tab=connect]').click();expect(p.locator('#endpoint')).to_have_value(ORIGIN+'/mcp')
 if w in (1440,390):p.screenshot(path=OUT/f'connect-{w}-{theme}.png',animations='disabled')
 (p.locator('#mobile-client-choice').select_option('claude') if w<768 else p.locator('[data-client-guide=claude]').click());expect(p.locator('#copy-client-prompt')).to_be_visible();assert p.locator('.guide-command-box pre').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
 p.locator('[data-console-nav=devices]').click();p.locator('#add-device').click();expect(p.locator('#install-command')).to_be_visible();assert p.locator('#install-command').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
 assert p.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
 if w in (1440,390):p.screenshot(path=OUT/f'pairing-{w}-{theme}.png',animations='disabled')
 # All device rows remain solid: no per-row compositor filter.
 p.keyboard.press('Escape')
 assert p.locator('.device-card').first.evaluate("e=>[e,...e.querySelectorAll('*')].every(n=>{const st=getComputedStyle(n); return (st.backdropFilter||st.webkitBackdropFilter||'none')==='none'})")
 assert not errors and not external and not writes,(errors,external,writes);print('PASS',w,h,locale,theme,flush=True);ctx.close()
if __name__=='__main__':
 with sync_playwright() as pw:
  b=launch(getattr(pw,sys.argv[1] if len(sys.argv)>1 else 'chromium'))
  for args in [(1440,900,'zh-CN','light'),(390,844,'zh-CN','dark'),(320,640,'en','light'),(1024,768,'en','dark')]:run(b,*args)
  b.close()
