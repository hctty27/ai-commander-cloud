"""Two actual named TLS Cloud nodes, PostgreSQL, scoped NATS ACL, HAProxy,
and a native signed Agent using the isolated inert handoff fixture."""
import os,time,uuid
from pathlib import Path

def exercise(req,peer_req,gateway_req,ah,bh,device,owner,rpc,completed,control_a,control_b,root,check):
    target=os.environ['AIC_TEST_SIGNED_UPDATE_VERSION']
    owner_a=control_a('status')['connections']==1
    assert owner_a != (control_b('status')['connections']==1)
    local,remote=(req,peer_req) if owner_a else (peer_req,req)
    def row(request):
        status,body,_=request('/devices',headers=ah)
        assert status==200
        return next(d for d in body if d['id']==device)
    def wait(predicate):
        until=time.monotonic()+20
        while time.monotonic()<until:
            if predicate():return
            time.sleep(.1)
        raise AssertionError('web update state did not converge')
    wait(lambda: row(local).get('update_status_available') and row(remote).get('update_status_available') and row(local).get('update')==row(remote).get('update') and row(local).get('update',{}).get('version')==target)
    offer=row(local)['update']
    check('both direct TLS ingresses and HAProxy see same live signed offer',row(remote)['update']==row(gateway_req)['update']==offer)
    payload={'device_id':device,'offer_id':offer['id'],'background':True}
    assert remote('/device/update',obj=payload,headers=bh)[0]==404
    assert remote('/device/update',obj=payload,headers={**ah,'X-AIC-CSRF':'invalid'})[0] in (401,403)
    assert remote('/device/update',obj={**payload,'offer_id':str(uuid.uuid4())},headers=ah)[0]==409
    check('foreign owner, invalid CSRF and random stale offer cannot forward',not (root.parent/'handoff').exists())
    pending=rpc(remote,owner,'start_process',{'deviceId':device,'command':'sleep 3','timeout_ms':4000})
    assert pending.get('structuredContent',{}).get('call_id')
    result=remote('/device/update',obj=payload,headers=ah)
    check('active native call rejects actual remote update as busy',result[:2]==(409,{'error':'update_busy'}))
    assert not completed(remote,owner,pending).get('isError',False)
    wait(lambda:row(remote).get('update',{}).get('id') not in (None,offer['id']))
    fresh=row(remote)['update']
    payload['offer_id']=fresh['id']
    stage=Path(os.environ['AIC_TEST_BUSY_STAGE_ROOT']).resolve()
    assert stage.is_relative_to(Path(os.environ['RUNNER_TEMP']).resolve()) and not (stage/'.git').exists()
    started=stage/'download-started';resume=stage/'download-resume'
    started.unlink(missing_ok=True);resume.unlink(missing_ok=True)
    try:
        result=remote('/device/update',obj=payload,headers=ah)
        check('remote ingress accepts exact native signed update',result[:2]==(202,{'status':'requested','version':target}))
        wait(started.exists)
        expected={'id':fresh['id'],'version':target,'phase':'updating'}
        wait(lambda:all(row(r).get('update_progress')==expected for r in (req,peer_req,gateway_req)))
        check('browser refresh and alternate ingress retain exact in-flight signed update',True)
        duplicate=local('/device/update',obj=payload,headers=ah)
        check('repeat same offer on another ingress returns existing attempt',duplicate[:2]==(202,{'status':'requested','version':target}))
        assert not (root.parent/'handoff').exists()
    finally:
        resume.touch()
    wait(lambda:(root.parent/'handoff').exists())
    check('native signed handoff marker matches exact offer once', (root.parent/'handoff').read_text()==fresh['id'])
    # Synthetic marker is not actual installation; no false success.
    check('accepted handoff never invents installed target version',all(row(r).get('release_version')!=target and row(r).get('update_progress',{}).get('phase')!='success' for r in (req,peer_req,gateway_req)))
