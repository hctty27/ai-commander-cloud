"""Optional local executable override; CI continues to run pinned Chromium and WebKit."""
import os
def launch(engine, **kwargs):
    binary=os.getenv('AIC_TEST_CHROMIUM_BIN')
    if engine.name=='chromium' and binary:
        kwargs.update(executable_path=binary,args=list(set(kwargs.get('args',[])+['--no-sandbox'])))
    return engine.launch(**kwargs)
def engines(default):
    requested=os.getenv('AIC_TEST_BROWSER_ENGINE')
    return [x for x in default if x==requested] if requested else default
