"""Actual named HTTPS/PG/TLS NATS/native receiver fault tests (debug fixture only).
No real credentials or user filesystem. Each marker and pairing is synthetic.
"""
from concurrent.futures import ThreadPoolExecutor
import os, pathlib, time, uuid, subprocess


def wait(predicate, seconds=12):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        value=predicate()
        if value:return value
        time.sleep(.035)
    raise AssertionError('forward fault fixture timed out')


def controls(directory, tool, mode):
    for name in ('arrived','finished','release'):
        (directory/name).unlink(missing_ok=True)
    assert not (directory/'next').exists()
    (directory/'next').write_text(f'{tool}:{mode}')


def call_id(directory, value):
    recorded=uuid.UUID((directory/'arrived').read_text())
    assert value['structuredContent']['call_id']==str(recorded), value
    return str(recorded)


def exercise(req,peer_req,rpc,completed,owner,sibling,foreign,device,root,prefix,agent,env,gateway,control_a,control_b,check,directory):
    assert directory.is_dir() and gateway and control_a and control_b
    path=root/'forward-exact-once.txt';path.write_text('')
    def invoke(tool,args,token=owner):return rpc(peer_req,token,tool,{'deviceId':device,**args})
    def write(content):return invoke('write_file',{'path':str(path),'content':content+'\n','mode':'append'})
    for mode,marker in [('drop_after','lost-reply-once'),('duplicate_after','duplicate-delivery-once')]:
        controls(directory,'write_file',mode)
        result=write(marker);assert (directory/'finished').exists()
        cid=call_id(directory,result)
        assert not result.get('isError'),result
        final=completed(peer_req,owner,result)
        assert not final.get('isError'),final
        assert path.read_text().splitlines().count(marker)==1
        for ingress in (req,peer_req):
            own=rpc(ingress,owner,'get_tool_result',{'call_id':cid})
            assert own['structuredContent']['status']=='completed'
            for token in (sibling,foreign):
                assert rpc(ingress,token,'get_tool_result',{'call_id':cid}).get('isError')
        check('lost NATS reply exact once with same recovered logical call ID: '+mode,True)
    controls(directory,'write_file','drop_before')
    absent=write('must-not-run');cid=call_id(directory,absent)
    assert absent.get('isError') and absent['structuredContent']['status']=='uncertain'
    assert rpc(peer_req,owner,'get_tool_result',{'call_id':cid}).get('isError')
    assert 'must-not-run' not in path.read_text()
    check('transport timeout before admission on still-live fence stays uncertain and is never replayed',True)
    controls(directory,'start_process','drop_after')
    slow=invoke('start_process',{'command':f'sleep 8; printf "long-call-once\\n" >> {path} && printf long-call-once', 'timeout_ms':10000})
    cid=call_id(directory,slow)
    assert not slow.get('isError') and slow['structuredContent']['status'] in ('pending','executing','completed'),slow
    final=completed(peer_req,owner,slow);assert not final.get('isError'),final
    # Native process start has an independent 3s wait cap. A recovered
    # original result can correctly be a running PID; never replay it.
    pid=final.get('structuredContent',{}).get('pid');assert pid,final
    output=''
    end=time.monotonic()+15
    while time.monotonic()<end:
        result=completed(peer_req,owner,invoke('read_process_output',{'pid':pid,'timeout_ms':1000}))
        assert not result.get('isError',False),result
        import json
        output+=json.dumps(result)
        if 'long-call-once' in output:break
    assert 'long-call-once' in output,output[-1000:]
    assert path.read_text().splitlines().count('long-call-once')==1
    check('long native command survives missing admission reply and completes once through retained call ID',True)
    # Hold the original NATS envelope before admission. Move the *same*
    # paired native connection to peer B, then release the stale envelope.
    # The source can retarget exactly once with the original logical ID.
    controls(directory,'write_file','hold_before')
    original_pair=(prefix/'os-user-pair.json').read_bytes()
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(write,'retarget-once')
            wait(lambda:(directory/'arrived').exists())
            original_id=(directory/'arrived').read_text()
            gateway.admin_state('a','drain')
            agent.terminate();agent.wait(timeout=10)
            wait(lambda:control_a('status')['connections']==0)
            agent=subprocess.Popen([str(prefix/'agent'),'remote','--resume-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            wait(lambda:control_b('status')['connections']==1)
            # A live socket alone is not the committed ready-route fence.
            import json
            wait(lambda:any(item['id']==device and item['status']=='online' for item in json.loads(rpc(peer_req,owner,'list_devices',{})['content'][0]['text'])))
            (directory/'release').write_text('1')
            result=future.result(timeout=25)
            final=completed(peer_req,owner,result)
            check('stale original envelope admitted only once after fenced reconnect',not final.get('isError') and path.read_text().splitlines().count('retarget-once')==1)
            stable=rpc(peer_req,owner,'get_tool_result',{'call_id':original_id})
            assert stable['structuredContent']['call_id']==original_id and stable['structuredContent']['status']=='completed',stable
        gateway.admin_state('a','ready')
        agent.terminate();agent.wait(timeout=10)
        wait(lambda:control_b('status')['connections']==0)
        agent=subprocess.Popen([str(prefix/'agent'),'remote','--resume-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        wait(lambda:control_a('status')['connections']==1)
        assert (prefix/'os-user-pair.json').read_bytes()==original_pair
    except BaseException:
        gateway.admin_state('a','ready')
        if agent.poll() is None:
            agent.terminate();agent.wait(timeout=10)
        raise
    return agent


def revoke_inflight(req,peer_req,rpc,owner,client,device,root,check,directory):
    controls(directory,'write_file','hold_before')
    path=root/'forward-revoked.txt'
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(rpc,peer_req,owner,'write_file',{'deviceId':device,'path':str(path),'content':'must-not-run','mode':'append'})
        wait(lambda:(directory/'arrived').exists())
        assert peer_req('/revoke',form={'token':owner,'client_id':client})[0]==200
        (directory/'release').write_text('1')
        result=future.result(timeout=25)
        check('revoked exact bearer before deferred broker admission never executes',result.get('isError') and not path.exists())
