"""Raw shared HTTP data-plane proof on two actual named HTTPS Cloud nodes.
Only synthetic clients, verified temporary CA, native temporary roots, private
loopback peer routes. Credentials and bytes are never printed in diagnostics.
"""
import concurrent.futures
import contextlib
import hashlib
import http.client
from http.client import HTTPException
import json
import math
import statistics
import os
import secrets
import shutil
import ssl
import subprocess
import threading
import time
import urllib.parse
import uuid

CHUNK = 1024 * 1024


def execute(req, peer_req, issuer, ca, ah, bh, owner, member, member_sibling,
            rpc, check, *, a_device, a_root, b_device, b_root, main,
            sibling_space, create_space, add_device, remove_member, listing,
            usage, wait, http_connections, pg_probe=None, new_http_family=None,
            mixed_copy=None, old_cloud_peer=None, renew_access=None, cloud_memory=None, inspect_access=None):
    assert os.environ.get('AIC_TEST_SHARED_HTTP') == '1'
    assert member_sibling and len(http_connections) == 2
    origin = urllib.parse.urlsplit(issuer)
    assert origin.scheme == 'https' and origin.hostname == 'localhost'
    assert origin.port and not origin.path and not origin.query and not origin.fragment
    tls = ssl.create_default_context(cafile=str(ca))
    requests = (req, peer_req)

    # PostgreSQL proof is restricted to the disposable synthetic cluster DB.
    # Inspect only the new metadata schema and its exact current receipt/route
    # join; never print receipt JSON, capability, actor bearer, path or bytes.
    pg = urllib.parse.urlsplit(os.environ['AIC_TEST_CLUSTER_PG_URL'])
    mixed_old_only=os.environ.get('AIC_TEST_CLUSTER_MIXED_OLD_ONLY')=='1'
    assert pg.hostname in ('localhost','127.0.0.1') and pg.path == ('/aic_cluster_http_mixed' if mixed_old_only else '/aic_cluster_http')
    database=pg.path[1:]
    assert pg.username and pg.password and pg.port
    pg_env = dict(os.environ, PGPASSWORD=urllib.parse.unquote(pg.password))
    def query(sql,expected_error=None):
        if shutil.which('psql'):
            command = ['psql','-X','-q','-At','-h',pg.hostname,'-p',str(pg.port),'-U',pg.username,'-d',database,'-c',sql]
        else:
            container = os.environ.get('AIC_TEST_PG_CONTAINER')
            assert container and all(c in '0123456789abcdef' for c in container), 'disposable PostgreSQL query unavailable'
            command = ['docker','exec','-e','PGPASSWORD',container,'psql','-X','-q','-At','-h','127.0.0.1',
                       '-U',pg.username,'-d',database,'-c',sql]
        result = subprocess.run(command,env=pg_env,capture_output=True,text=True,timeout=15)
        if expected_error:
            assert result.returncode != 0 and expected_error in result.stderr, 'exact synthetic guard rejection missing'
            return ''
        assert result.returncode == 0, 'synthetic metadata query failed'
        return result.stdout.strip()

    metadata_schema = set(query("SELECT column_name FROM information_schema.columns WHERE table_schema='aic_cluster' AND table_name='transfer_http_bindings'").splitlines())
    check('cluster shared raw registry contains only immutable routing and receipt metadata',
          metadata_schema == {'transfer_id','owner_id','space_id','member_epoch','share_epoch',
                              'receipt_id','consent_digest','direction','closed_at'})
    def exact_metadata(value, device, space, direction):
        for identifier in (value['transfer_id'],device,space,main[2]):uuid.UUID(identifier)
        assert direction in ('upload','download')
        raw = query("SELECT json_build_object('digest',b.consent_digest,'receipt',c.receipt_json) "
                    "FROM aic_cluster.transfer_routes t JOIN aic_cluster.transfer_http_bindings b ON b.transfer_id=t.id "
                    "JOIN aic_cluster.device_routes d ON d.device_id=t.device_id AND d.account_id=b.owner_id "
                    "AND d.node_id=t.node_id AND d.generation=t.generation AND d.fence=t.fence "
                    "JOIN aic_auth.shared_space_members m ON m.space_id=b.space_id AND m.account_id=t.account_id AND m.epoch=b.member_epoch "
                    "JOIN aic_auth.shared_space_device_requests r ON r.space_id=b.space_id AND r.device_id=t.device_id "
                    "AND r.owner_account_id=b.owner_id AND r.share_epoch=b.share_epoch AND r.revoked IS NULL "
                    "JOIN aic_auth.shared_space_device_consents c ON c.share_epoch=b.share_epoch AND c.receipt_id=b.receipt_id "
                    f"WHERE t.id='{value['transfer_id']}' AND t.account_id='{main[2]}' AND t.device_id='{device}' AND b.space_id='{space}' "
                    f"AND b.direction='{direction}' AND b.owner_id<>t.account_id AND b.closed_at IS NULL AND t.retired_at IS NULL AND d.ready")
        assert raw, 'exact actor/owner/receipt/route metadata not found'
        row = json.loads(raw)
        assert row['digest'] == hashlib.sha256(row['receipt'].encode()).hexdigest(), 'durable receipt digest mismatch'
        if pg_probe: pg_probe(value,device,space,direction)

    def actor_tool(node, name, args, token=None):
        return rpc(requests[node], member if token is None else token, name, args)

    def status(grant, node=1, token=None):
        result = actor_tool(node, 'file_transfer_status', {'transferId': grant['transfer_id']}, token)
        if result.get('isError', False):
            return None
        return json.loads(result['content'][0]['text'])

    def phase(grant, expected, node=1, token=None):
        end = time.monotonic() + 60
        while time.monotonic() < end:
            value = status(grant, node, token)
            assert value is not None, 'exact actor transfer status disappeared'
            if value['phase'] == expected:
                return value
            assert value['phase'] not in ('failed', 'cancelled', 'commit_uncertain',
                                         'interrupted', 'completed', 'ready'), (
                value['phase'], value.get('failure'))
            time.sleep(.1)
        raise AssertionError('shared raw HTTP phase deadline')

    def grant(node, device, path, name, space=None, token=None):
        args = {'deviceId': device, 'path': str(path)}
        if space is not None:
            args['spaceId'] = space
        result = actor_tool(node, name, args, token)
        assert not result.get('isError', False), 'exact shared HTTP admission refused'
        value = json.loads(result['content'][0]['text'])
        uuid.UUID(value['transfer_id'])
        assert value['authorization_scheme'] == 'Bearer'
        assert value['transfer_capability_header'] == 'X-AIC-Transfer-Capability'
        assert 'authorization_header' not in value and value['transfer_capability']
        return value

    def data_path(value, upload=False):
        url = value['upload_url' if upload else 'download_url']
        parsed = urllib.parse.urlsplit(url)
        assert parsed.scheme == 'https' and parsed.netloc == origin.netloc
        assert parsed.path == '/file-transfer/' + ('upload/' if upload else 'download/') + value['transfer_id']
        assert not parsed.query and not parsed.fragment and parsed.username is None
        return parsed.path

    def headers(value, token=None):
        return [('Authorization', 'Bearer ' + (member if token is None else token)),
                ('X-AIC-Transfer-Capability', value['transfer_capability'])]

    def open_request(node, value, upload, fields, length=None, timeout=20, path_override=None):
        conn = http_connections[node](origin.hostname, origin.port, context=tls, timeout=timeout)
        conn.putrequest('POST' if upload else 'GET', path_override or data_path(value, upload))
        conn.putheader('Connection', 'close')
        if upload:
            conn.putheader('Content-Type', 'application/octet-stream')
            conn.putheader('Content-Length', str(length))
        for key, val in fields:
            conn.putheader(key, val)
        conn.endheaders()
        return conn

    def http(node, value, upload, fields, payload=b'', path_override=None):
        conn = open_request(node, value, upload, fields, len(payload) if upload else None, path_override=path_override)
        try:
            if upload and payload:
                conn.send(payload)
            response = conn.getresponse()
            body = response.read(4 * CHUNK + 4096)
            assert response.getheader('Cache-Control') == 'no-store'
            if response.status != 404 or not response.getheader('Content-Type', '').startswith('application/json'):
                assert response.getheader('X-Content-Type-Options') == 'nosniff'
            return response.status, body, response.headers
        finally:
            conn.close()

    def rejected_fields(value):
        cap = value['transfer_capability']
        return [
            [], [('Authorization', 'AICTransfer ' + cap)],
            [('Authorization', 'Bearer ' + member)],
            [('Cookie', bh['Cookie']), ('X-AIC-Transfer-Capability', cap)],
            [('Cookie', ah['Cookie']), ('X-AIC-Transfer-Capability', cap)],
            headers(value, owner), headers(value, member_sibling),
            headers(value, 'invalid-synthetic-bearer'),
            [('Authorization', 'Bearer ' + member),
             ('X-AIC-Transfer-Capability', secrets.token_urlsafe(32))],
            headers(value) + [('Authorization', 'Bearer ' + member)],
            headers(value) + [('X-AIC-Transfer-Capability', cap)],
        ]

    def denies_bytes(node, value, upload, fields, payload=b''):
        code, body, _ = http(node, value, upload, fields, payload)
        concealed = body in (b'', b'Not Found')
        if not concealed and body.startswith(b'{'):
            concealed = json.loads(body) == {'error': 'transfer unavailable'}
        assert code == 404 and concealed, 'inexact HTTP authority was not concealed'

    def denied_status(value, token):
        return all(actor_tool(node, action, {'transferId': value['transfer_id']}, token).get('isError', False)
                   for node in (0, 1) for action in ('file_transfer_status', 'cancel_file_transfer'))

    def cancel_ready(value,node,token,fields):
        # A ready download deliberately retains a non-migratable spool and
        # permits further Range reads. Once this fixture has finished every
        # byte assertion, use the exact actor to close its own ready lease;
        # never force a cluster guard or rely on expiry during later drain.
        result=actor_tool(node,'cancel_file_transfer',{'transferId':value['transfer_id']},token)
        assert not result.get('isError',False)
        closed=json.loads(result['content'][0]['text'])
        assert closed['phase']=='cancelled'
        for ingress in (0,1):
            denies_bytes(ingress,value,False,fields+[('Range','bytes=0-255')])

    def owner_used():
        result = actor_tool(0, 'get_monthly_usage', {}, owner)
        assert not result.get('isError', False)
        return json.loads(result['content'][0]['text'])['used']

    def audit_complete(space, device, operation):
        st, data, _ = req(space[1]+'/audit', headers=ah)
        return st == 200 and any(row['actor_account_id'] == space[2] and row['device_id'] == device
            and row['tool'] == operation and row['outcome'] == 'completed'
            and set(row) == {'id', 'actor_account_id', 'device_id', 'tool', 'outcome', 'created'}
            for row in data['rows'])

    def fresh_access():
        nonlocal owner, member, member_sibling
        if renew_access is not None:
            owner, member, member_sibling = renew_access()
    def benchmark(dl,large,total,retained,samples_count):
        # Same-host samples, not a production benchmark. Alternate the same
        # shared and personal ready grant/file/ingress. Report nearest
        # rank P95 latency, median latency and measured throughput; no
        # production inference. Stream hashes in bounded 1MiB reads.
        def measure_download(value, fields, mode, index, token):
            # A broad DB transaction estimate includes heartbeat/janitor and
            # unrelated fixture statements; it is not an exact gate counter.
            pg_before=int(query("SELECT xact_commit FROM pg_stat_database WHERE datname=current_database()"))
            peak={};cpu_begin={};cpu_end={}
            def sample_memory():
                if cloud_memory is not None:
                    for node,(rss,ticks) in cloud_memory().items():
                        peak[node]=max(peak.get(node,0),rss)
                        cpu_begin.setdefault(node,ticks);cpu_end[node]=ticks
            sample_memory()
            began = time.monotonic()
            conn = open_request(0, value, False, fields, timeout=30)
            measured = hashlib.sha256()
            size = 0
            response_code,declared=None,None
            def failure(reason):
                active=inspect_access(token) if inspect_access is not None else {}
                left=max(0,active.get('exp',0)-int(time.time())) if active else None
                ident=str(uuid.UUID(value['transfer_id']))
                route=query("SELECT (t.retired_at IS NULL)::text||':'||coalesce(r.ready::text,'missing')||':'||coalesce((r.expires_at>clock_timestamp())::text,'missing') "
                            "FROM aic_cluster.transfer_routes t LEFT JOIN aic_cluster.device_routes r ON r.device_id=t.device_id AND r.generation=t.generation AND r.fence=t.fence "
                            f"WHERE t.id='{ident}'")
                return ('benchmark raw response',reason,mode,index,response_code,declared,size,round(time.monotonic()-began,3),active.get('active'),left,route)
            try:
                response = conn.getresponse()
                response_code=response.status
                declared=response.getheader('Content-Length')
                if response_code!=200 or declared!=str(total):
                    raise AssertionError(failure('header'))
                while True:
                    part = response.read(CHUNK)
                    if not part: break
                    size += len(part); measured.update(part); sample_memory()
            except (OSError,HTTPException) as exc:
                raise AssertionError(failure(type(exc).__name__)) from None
            finally:
                conn.close()
            assert size == total, failure('body_size')
            elapsed=time.monotonic()-began
            sample_memory()
            pg_after=int(query("SELECT xact_commit FROM pg_stat_database WHERE datname=current_database()"))
            cpu={node:round((cpu_end[node]-cpu_begin[node])/os.sysconf('SC_CLK_TCK'),3) for node in cpu_begin if node in cpu_end}
            return measured.hexdigest(),elapsed,size/CHUNK/elapsed,peak,cpu,max(0,pg_after-pg_before)

        fresh_access()
        personal = actor_tool(0, 'download_device_file', {'deviceId': b_device, 'path': str(large)}, owner)
        assert not personal.get('isError', False), 'personal HTTP benchmark admission refused'
        personal = json.loads(personal['content'][0]['text'])
        phase(personal, 'ready', 1, owner)
        zero_hash = hashlib.sha256()
        for _ in range(total // CHUNK):
            zero_hash.update(b'\0' * CHUNK)
        zero_hash.update(b'\0' * (total % CHUNK))
        expected_hash=zero_hash.hexdigest()
        timings={'shared':[],'personal':[]}
        for index in range(samples_count):
            for mode in (('shared','personal') if index%2==0 else ('personal','shared')):
                fresh_access()
                value,token=(dl,member) if mode=='shared' else (personal,owner)
                state=status(value,1,token)
                assert state and state['phase']=='ready', ('benchmark phase',mode,index,(state or {}).get('phase'))
                # The normal status API renews only when the old capability is
                # near expiry; use that returned capability, never stale bytes.
                if mode=='shared' and state.get('transfer_capability'):value['transfer_capability']=state['transfer_capability']
                if mode=='personal' and state.get('authorization_header'):value['authorization_header']=state['authorization_header']
                fields=headers(value,token) if mode=='shared' else [('Authorization',value['authorization_header'])]
                actual,elapsed,rate,peak,cpu,db_transactions=measure_download(value,fields,mode,index,token)
                assert actual==expected_hash, ('32 MiB exact benchmark hash',mode,index)
                timings[mode].append((elapsed,rate,peak))
                print('MEASURE exact 32MiB sample',mode,index+1,'seconds',round(elapsed,3),'MiB/s',round(rate,2),'Cloud RSS MiB',{k:round(v/1024,2) for k,v in peak.items()},'Cloud CPU seconds',cpu,'approx DB committed transactions',db_transactions,flush=True)
                # Keep exact original sibling grant live under its own capability;
                # validity here is an independent check, not a benchmark sample.
                for retained_grant,retained_payload in retained:
                    retained_state=status(retained_grant,1,member)
                    assert retained_state and retained_state['phase']=='ready', 'benchmark sibling grant unexpectedly missing'
                    if retained_state.get('transfer_capability'):retained_grant['transfer_capability']=retained_state['transfer_capability']
                    code,body,_=http(0,retained_grant,False,headers(retained_grant)+[('Range','bytes=0-255')])
                    assert code==206 and body==retained_payload[:256]
        for mode,samples in timings.items():
            elapsed=sorted(x[0] for x in samples);rates=[x[1] for x in samples]
            print('MEASURE same-host 32MiB HTTP download',mode,'n',len(samples),
                  'P50 seconds',round(statistics.median(elapsed),3),'P95 seconds',round(elapsed[math.ceil(.95*len(elapsed))-1],3),
                  'P50 MiB/s',round(statistics.median(rates),2),'raw seconds',[round(x,3) for x in elapsed],
                  'sampled peak Cloud RSS MiB', {node:round(max(x[2].get(node,0) for x in samples)/1024,2) for node in ('a','b')}
                  if all(x[2] for x in samples) else 'unavailable',flush=True)
        check('32 MiB cross-node shared and personal HTTP download each exact SHA in matched samples',
              all(len(x)==samples_count for x in timings.values()))
        fresh_access()
        cancel_ready(personal,1,owner,[('Authorization',personal['authorization_header'])])
        check('fixture closes its completed personal benchmark download and old link no longer serves bytes',True)
    # Local-only Python harness selection, never passed to the Cloud child.
    # The full hosted matrix always runs all security assertions and 3 samples.
    if os.environ.get('AIC_TEST_HTTP_BENCHMARK_ONLY')=='1':
        assert os.environ.get('GITHUB_ACTIONS')!='true' and os.environ.get('AIC_TEST_CLUSTER_LOCAL_COPY')=='1' and os.environ.get('AIC_TEST_CLUSTER_SHARED_ONLY')=='1'
        fresh_access()
        large=b_root/'cluster-fresh-benchmark.bin'
        total=32*CHUNK+19
        with large.open('wb') as f:f.truncate(total)
        dl=grant(0,b_device,large,'download_device_file',main[0])
        phase(dl,'ready',1)
        benchmark(dl,large,total,[],1)
        fresh_access()
        cancel_ready(dl,1,member,headers(dl))
        return

    # Model the exact legacy v0.5.0 registry writer, not a running old
    # Cloud process. Its INSERT and private endpoint publication omit the
    # additive column; validate SQL compatibility on real PostgreSQL and
    # exercise new native routes on both real TLS Cloud nodes. The old row
    # owns no device/transient/transfer routes and cannot forward any data.
    # The independent debug cluster deliberately exercises a whole-space
    # deletion before this fixture. A tombstone forbids an obsolete writer
    # from joining: model a synthetic peer that supports deletion but not
    # shared HTTP in that case. The release-native cluster still exercises
    # the exact old INSERT followed by the actual published old process.
    deletion_compatible = query('SELECT count(*) FROM aic_auth.shared_space_deletions') != '0'
    result_compatible=query('SELECT count(*) FROM aic_cluster.retained_result_routes WHERE expires_at>clock_timestamp()')!='0'
    if old_cloud_peer is not None:
        assert mixed_old_only and not deletion_compatible and not result_compatible, 'actual obsolete Cloud must run in fresh mixed-version fixture without live moved results or deletion tombstones'
    assert mixed_copy is not None
    legacy = str(uuid.uuid4())
    legacy_source = a_root / 'cluster-legacy-metadata-proof.txt'
    legacy_payload = b'synthetic rolling mixed-version availability proof'
    legacy_source.write_bytes(legacy_payload)
    legacy_target = a_root / 'cluster-legacy-metadata-denied.bin'
    def legacy_live(expected):
        assert query(f"SELECT phase||':'||shared_http_v1::text FROM aic_cluster.nodes "
                     f"WHERE id='{legacy}' AND expires_at>clock_timestamp()") == expected + ':false'
    def renew_legacy():
        assert query(f"UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()+INTERVAL '30 seconds' "
                     f"WHERE id='{legacy}' AND phase IN ('starting','ready','draining') "
                     "AND expires_at>clock_timestamp() RETURNING id") == legacy
    def refuse_mixed(expected):
        renew_legacy(); legacy_live(expected)
        before = usage()['used']
        assert usage()['reserved'] == 0
        count = query('SELECT count(*) FROM aic_cluster.transfer_http_bindings')
        for node in (0, 1):
            for name, path in (('prepare_file_upload', legacy_target), ('download_device_file', legacy_source)):
                result = actor_tool(node, name, {'deviceId': a_device, 'path': str(path), 'spaceId': main[0]})
                assert result.get('isError', False) and 'cluster nodes are updating' in result['content'][0]['text']
        legacy_live(expected)
        check('legacy registry '+expected+' blocks shared HTTP grants on both real ingress nodes without reservation or mutation',
              not legacy_target.exists() and usage()['used'] == before and usage()['reserved'] == 0
              and query('SELECT count(*) FROM aic_cluster.transfer_http_bindings') == count)
    legacy_stop=threading.Event(); heartbeat_errors=[]; heartbeat=None
    def heartbeat_legacy():
        while not legacy_stop.wait(5):
            try:renew_legacy()
            except Exception as exc:
                heartbeat_errors.append(type(exc).__name__)
                return
    try:
        cols='id,phase,expires_at,protocol_epoch'
        vals=f"'{legacy}','starting',clock_timestamp()+INTERVAL '30 seconds',1"
        if deletion_compatible:
            cols+=',shared_space_delete_v1';vals+=',TRUE'
        if result_compatible:
            # An actual moved result still exists: prove the new rollback
            # safety trigger rejects a pre-handoff-capability incarnation.
            query(f"INSERT INTO aic_cluster.nodes({cols}) VALUES({vals}) RETURNING id",expected_error='obsolete Cloud cannot join while a handed-off result is retained')
            check('live handed-off result prevents obsolete Cloud registration',True)
            # The remaining fixture models a peer with retained-result
            # capability but without shared HTTP, not the truly obsolete binary.
            cols+=',retained_result_handoff_v1';vals+=',TRUE'
        assert query(f"INSERT INTO aic_cluster.nodes({cols}) VALUES({vals}) RETURNING id") == legacy
        heartbeat=threading.Thread(target=heartbeat_legacy,daemon=True);heartbeat.start()
        refuse_mixed('starting')
        # Old exact publication shape, synthetic non-routable fixture peer.
        assert query(f"UPDATE aic_cluster.nodes SET http_endpoint='127.0.0.1:65534' WHERE id='{legacy}' "
                     "AND phase='starting' AND http_endpoint IS NULL RETURNING id") == legacy
        assert query(f"UPDATE aic_cluster.nodes SET phase='ready' WHERE id='{legacy}' AND phase='starting' "
                     "AND expires_at>clock_timestamp() RETURNING id") == legacy
        refuse_mixed('ready')
        renew_legacy()
        # Existing personal raw data still traverses the opposite actual TLS
        # peer, with only the existing personal transfer capability header.
        result = actor_tool(1, 'download_device_file', {'deviceId': a_device, 'path': str(legacy_source)}, owner)
        assert not result.get('isError', False)
        personal = json.loads(result['content'][0]['text'])
        phase(personal, 'ready', 0, owner)
        code, body, _ = http(1, personal, False, [('Authorization', personal['authorization_header'])])
        legacy_live('ready')
        check('mixed legacy registry preserves actual personal cross-node raw download',
              code == 200 and body == legacy_payload)
        cancel_ready(personal,0,owner,[('Authorization',personal['authorization_header'])])
        check('fixture closes exact personal legacy-registry ready download before later drain',True)
        renew_legacy()
        mixed_copy()
        legacy_live('ready')
        renew_legacy()
        assert query(f"UPDATE aic_cluster.nodes SET phase='draining' WHERE id='{legacy}' "
                     "AND phase IN ('ready','draining') AND expires_at>clock_timestamp() RETURNING id") == legacy
        refuse_mixed('draining')
        legacy_stop.set();heartbeat.join(timeout=20)
        assert not heartbeat.is_alive() and not heartbeat_errors
        # No owned routes exist on this synthetic incarnation; exact old
        # stop update is safe. No deletion or expiry spoof of real nodes.
        assert query(f"SELECT count(*) FROM aic_cluster.device_routes WHERE node_id='{legacy}'") == '0'
        assert query(f"UPDATE aic_cluster.nodes SET phase='stopped',expires_at=clock_timestamp() WHERE id='{legacy}' "
                     "AND phase='draining' AND expires_at>clock_timestamp() RETURNING id") == legacy
        check('legacy metadata retired; following actual raw grants prove new-only admission resumes',
              query(f"SELECT phase FROM aic_cluster.nodes WHERE id='{legacy}'") == 'stopped')
    finally:
        legacy_stop.set()
        if heartbeat is not None:heartbeat.join(timeout=20)
        # Test failure cannot leave a synthetic live node blocking unrelated
        # fixture cleanup. Never mutate a real node row.
        query(f"UPDATE aic_cluster.nodes SET phase='stopped',expires_at=clock_timestamp() WHERE id='{legacy}'")

    if old_cloud_peer is not None:
        # A real published v0.5.0 process joins the new schema and same TLS
        # NATS cluster. A pre-existing new grant must not disclose data via
        # an older ingress which does not forward the second header.
        existing = grant(1,a_device,legacy_source,'download_device_file',main[0])
        phase(existing,'ready',0)
        wait(lambda: usage()['reserved']==0)
        # Explicitly exercise both new web mutation gates while a real
        # signed obsolete Cloud is live; verify old-compatible behavior
        # remains available until it drains.
        st,temporary,_=req('/account/shared-spaces',obj={'name':'Mixed cluster lifecycle fixture'},headers=ah)
        assert st==200
        temporary_path='/account/shared-spaces/'+temporary['id']
        share_path='/shared-spaces/'+main[0]+'/device-requests'
        assert all(ingress(share_path,headers=ah)[1]['owner_managed_sharing_available'] for ingress in requests)
        with old_cloud_peer() as (old_req,old_connection,old_id):
            uuid.UUID(old_id)
            for ingress in requests:
                st,current,_=ingress(share_path,headers=ah)
                assert st==200 and current['owner_managed_sharing_available'] is False
                assert ingress(share_path,obj={'device_id':a_device},headers=ah)[:2]==(409,{'error':'owner_managed_sharing_upgrade_required'})
                assert ingress(temporary_path+'/delete',obj={},headers=ah)[:2]==(409,{'error':'shared_space_upgrade_pending'})
            check('real mixed-version Cloud denies new owner-managed sharing and deletion without changing existing grants',True)
            assert query(f"SELECT phase||':'||shared_http_v1::text FROM aic_cluster.nodes WHERE id='{old_id}' "
                         "AND expires_at>clock_timestamp() AND http_endpoint IS NOT NULL") == 'ready:false'
            before=usage()['used']; count=query('SELECT count(*) FROM aic_cluster.transfer_http_bindings')
            for ingress in requests:
                for name,path in (('prepare_file_upload',legacy_target),('download_device_file',legacy_source)):
                    result=rpc(ingress,member,name,{'deviceId':a_device,'path':str(path),'spaceId':main[0]})
                    assert result.get('isError',False) and 'cluster nodes are updating' in result['content'][0]['text']
            old_result=rpc(old_req,member,'prepare_file_upload',{'deviceId':a_device,'path':str(legacy_target),'spaceId':main[0]})
            assert old_result.get('isError',False) and 'not supported in clustered mode' in old_result['content'][0]['text']
            check('actual signed v0.5.0 peer denies new shared raw grants throughout mixed cluster without target mutation',
                  not legacy_target.exists() and usage()['used']==before and usage()['reserved']==0
                  and query('SELECT count(*) FROM aic_cluster.transfer_http_bindings')==count)
            # Old ingress must not disclose the previously admitted data even
            # with both headers: old proxy sends only the legacy bearer.
            old_conn=old_connection(origin.hostname,origin.port,context=tls,timeout=15)
            try:
                old_conn.request('GET',data_path(existing),headers=dict(headers(existing)))
                response=old_conn.getresponse();body=response.read(65536)
                assert response.status in (401,403,404) and legacy_payload not in body
            finally:old_conn.close()
            check('actual old Cloud ingress cannot expose a new shared dual-header transfer',True)
            # Personal download over the actual old ingress retains the old
            # one-header path and exact bytes; existing shared D2D works too.
            result=rpc(old_req,owner,'download_device_file',{'deviceId':a_device,'path':str(legacy_source)})
            assert not result.get('isError',False)
            personal=json.loads(result['content'][0]['text']);phase(personal,'ready',0,owner)
            old_conn=old_connection(origin.hostname,origin.port,context=tls,timeout=15)
            try:
                old_conn.request('GET',data_path(personal),headers={'Authorization':personal['authorization_header']})
                response=old_conn.getresponse();assert response.status==200 and response.read(65536)==legacy_payload
            finally:old_conn.close()
            check('actual legacy ingress preserves personal raw download',True)
            cancel_ready(personal,0,owner,[('Authorization',personal['authorization_header'])])
            check('fixture closes exact old-ingress personal ready download before old peer drain',True)
            mixed_copy(old_req,'actual')
        check('actual v0.5.0 peer sealed by its own operator before new grants resume',
              query(f"SELECT phase FROM aic_cluster.nodes WHERE id='{old_id}'")=='stopped')
        # The previously admitted download was never replayed or mutated.
        # Cancel exact lease after old peer retires, then new actual grants.
        cancel_ready(existing,0,member,headers(existing))
        assert all(ingress(share_path,headers=ah)[1]['owner_managed_sharing_available'] for ingress in requests)
        assert req(temporary_path+'/delete',obj={},headers=ah)[:2]==(200,{'deleted':True,'id':temporary['id']})
        check('after obsolete node drains, both new web mutation capabilities resume',True)
    if mixed_old_only:
        assert old_cloud_peer is not None
        return

    # Both nodes host distinct real native devices. A has two consent epochs;
    # omitting spaceId MUST be denied, not guessed by the ingress.
    baseline, physical_owner_before = usage()['used'], owner_used()
    ambiguous = a_root / 'cluster-raw-http-ambiguous.bin'
    for node in (0, 1):
        assert actor_tool(node, 'prepare_file_upload',
                          {'deviceId': a_device, 'path': str(ambiguous)}).get('isError', False)
    check('cluster shared raw HTTP exact space ambiguity denied before quota or target mutation',
          not ambiguous.exists() and usage()['used'] == baseline and usage()['reserved'] == 0)

    # Each direction creates a fresh transfer; first bytes arrive through
    # the non-owning node, second contiguous range through the coordinator.
    retained = []
    for coordinator, device, native_root in ((0, a_device, a_root), (1, b_device, b_root)):
        ingress = 1 - coordinator
        payload = os.urandom(2 * CHUNK + 37)
        half = len(payload) // 2
        target = native_root / f'cluster-shared-http-upload-{coordinator}.bin'
        up = grant(ingress, device, target, 'prepare_file_upload', main[0])
        for node in (coordinator, ingress):
            for invalid in rejected_fields(up):
                denies_bytes(node, up, True, invalid, b'x')
            assert http(node, up, True, headers(up), b'x',
                        path_override=data_path(up, True)+'?fixture=1')[0] == 404
            assert http(node, up, False, headers(up),
                        path_override='/file-transfer/download/'+up['transfer_id'])[0] == 404
            assert denied_status(up, owner) and denied_status(up, member_sibling)
            before = status(up, node)
            assert before['phase'] == 'waiting_upload' and before['bytes_transferred'] == 0
        assert not target.exists()
        exact_metadata(up, device, main[0], 'upload')
        h = headers(up)
        ok, body, _ = http(ingress, up, True, h + [('Content-Range', f'bytes 0-{half-1}/{len(payload)}')], payload[:half])
        assert ok == 202 and json.loads(body)['offset'] == half and not target.exists()
        # Replay, gap, inconsistent total, and malformed range must not
        # mutate staged bytes or consume more usage. Retry valid next range.
        for node in (coordinator, ingress):
            for start, total in ((0, len(payload)), (half+1, len(payload)), (half, len(payload)+1)):
                code, _, _ = http(node, up, True, h + [('Content-Range', f'bytes {start}-{start}/{total}')], b'x')
                assert code == 409
            assert http(node, up, True, h + [('Content-Range', 'not-a-range')], b'x')[0] == 400
            assert status(up, node)['bytes_transferred'] == half and not target.exists()
        duplicate = [('Content-Range', f'bytes {half}-{half}/{len(payload)}')]*2
        assert http(ingress, up, True, h+duplicate, b'x')[0] == 400
        next_range = [('Content-Range', f'bytes {half}-{len(payload)-1}/{len(payload)}')]
        # Closing a truncated, authenticated cross-node request must restore
        # the prior exact checkpoint rather than silently consume its bytes.
        conn = open_request(ingress, up, True, h+next_range, len(payload)-half)
        try:
            conn.send(payload[half:half+65536])
            wait(lambda: (status(up, coordinator) or {}).get('bytes_transferred', 0) > half)
        finally:
            conn.close()
        wait(lambda: ((status(up, ingress) or {}).get('phase') == 'waiting_upload'
                      and (status(up, coordinator) or {}).get('bytes_transferred') == half))
        assert not target.exists()
        # Two small contending continuations are still one accepted
        # range; a one-byte request cannot mask a conflict as transport loss
        # while the peer is rejecting a large still-sending body.
        one_range = [('Content-Range', f'bytes {half}-{half}/{len(payload)}')]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = [pool.submit(http, node, up, True, h+one_range, payload[half:half+1])
                       for node in (coordinator, ingress)]
            replies = [f.result(timeout=30) for f in results]
        assert sorted(r[0] for r in replies) == [202,409], 'shared raw concurrent range duplicated or lost'
        assert json.loads(next(r[1] for r in replies if r[0] == 202))['offset'] == half+1
        assert status(up, coordinator)['bytes_transferred'] == half+1
        final_range = [('Content-Range', f'bytes {half+1}-{len(payload)-1}/{len(payload)}')]
        ok, body, _ = http(coordinator, up, True, h+final_range, payload[half+1:])
        assert ok == 202 and json.loads(body)['offset'] == len(payload)
        completed = phase(up, 'completed', ingress)
        digest = hashlib.sha256(payload).hexdigest()
        check(f'cluster shared HTTP upload to node {coordinator} cross-ingress contiguous ranges exact SHA',
              target.read_bytes() == payload and completed['sha256'] == digest and completed['size'] == len(payload))
        replay_code = http(ingress, up, True, h, b'x')[0]
        unchanged = target.read_bytes() == payload
        assert replay_code in (404, 409) and unchanged, ('completed shared upload replay', replay_code, unchanged)

        dl = grant(ingress, device, target, 'download_device_file', main[0])
        phase(dl, 'ready', coordinator)
        exact_metadata(dl, device, main[0], 'download')
        for node in (coordinator, ingress):
            for invalid in rejected_fields(dl):
                denies_bytes(node, dl, False, invalid + [('Range', 'bytes=100-299')])
            assert denied_status(dl, owner) and denied_status(dl, member_sibling)
            code, body, rh = http(node, dl, False, headers(dl) + [('Range', 'bytes=100-299')])
            assert code == 206 and body == payload[100:300] and rh['Content-Range'] == f'bytes 100-299/{len(payload)}'
            code, body, rh = http(node, dl, False, headers(dl) + [('Range', f'bytes={len(payload)}-')])
            assert code == 416 and rh['Content-Range'] == f'bytes */{len(payload)}'
            assert http(node, dl, False, headers(dl)+[('Range','bytes=0-10'),('Range','bytes=0-10')])[0] == 416
            assert http(node, dl, False, headers(dl), path_override=data_path(dl)+'?fixture=1')[0] == 404
            assert http(node, dl, True, headers(dl), path_override='/file-transfer/upload/'+dl['transfer_id'])[0] == 404
        began = time.monotonic()
        code, body, _ = http(ingress, dl, False, headers(dl))
        elapsed = time.monotonic() - began
        print("MEASURE same-host shared clustered raw download node", coordinator, "MiB/s", round(len(payload) / CHUNK / elapsed, 2), flush=True)
        check(f'cluster shared HTTP download from node {coordinator} both ingress exact range and full SHA',
              code == 200 and body == payload and hashlib.sha256(body).hexdigest() == digest)
        wait(lambda: audit_complete(main, device, 'file_transfer.http_upload') and audit_complete(main, device, 'file_transfer.http_download'))
        retained.append((dl, payload))
    wait(lambda: usage()['used'] == baseline + 4 and usage()['reserved'] == 0)
    check('four cluster shared HTTP transfers charged actual actor once, not physical owner or range requests',
          usage()['used'] == baseline + 4 and owner_used() == physical_owner_before)

    # Exercise actual native route renewal concurrently with repeated HTTP
    # authority transactions. Small bounded ranges retain real SQL/HTTPS
    # behavior without changing production heartbeat or transfer timers.
    def deadlocks():
        return int(query("SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()"))
    def heartbeat_snapshot():
        for device in (a_device,b_device):uuid.UUID(device)
        rows = query("SELECT device_id||':'||extract(epoch FROM expires_at)::text FROM aic_cluster.device_routes "
                     f"WHERE device_id IN ('{a_device}','{b_device}') AND ready ORDER BY device_id")
        result = {line.split(':',1)[0]:float(line.split(':',1)[1]) for line in rows.splitlines()}
        assert set(result)=={a_device,b_device}
        return result
    def owner_read():
        result=actor_tool(1,'read_file',{'deviceId':a_device,'path':str(legacy_source)},owner)
        deadline=time.monotonic()+15
        while (result.get('structuredContent') or {}).get('status') in ('pending','executing') and time.monotonic()<deadline:
            result=actor_tool(1,'get_tool_result',{'call_id':result['structuredContent']['call_id']},owner)
        matched=legacy_payload.decode() in json.dumps(result)
        if result.get('isError',False) or not matched:
            # Only fixed classifications; never print native bytes, token,
            # request path or unsanitized payload. Keep the original failure.
            details=json.dumps(result).lower()
            categories=('authorization','timeout','deadline','quota','unavailable','disconnect','offline','device','pending','executing','failed','result')
            access=inspect_access(owner) if inspect_access is not None else {}
            print('Synthetic independent owner read failure', {'is_error':bool(result.get('isError',False)), 'exact_payload':matched,
                  'categories':[category for category in categories if category in details],
                  'access_active':access.get('active'), 'access_seconds_remaining':max(0,access.get('exp',0)-int(time.time())) if access else None},flush=True)
        assert not result.get('isError',False) and matched
    @contextlib.contextmanager
    def unaffected_pressure(label):
        # Keep one independently admitted shared download reading both actual
        # ingress routes throughout the revocation/heartbeat stress. Only
        # fixed status/byte-equality diagnostics escape the test.
        value,payload=retained[1]
        token=member
        finished=threading.Event();started=threading.Event();errors=[];successful=[]
        def worker():
            index=0
            try:
                while not finished.is_set():
                    start=(index*4093)%(len(payload)-4096)
                    code,body,_=http(index%2,value,False,headers(value,token)+[('Range',f'bytes={start}-{start+4095}')])
                    matched=body==payload[start:start+4096]
                    if code!=206 or not matched:
                        errors.append((code,matched));return
                    successful.append(True);started.set();index+=1
                    if finished.wait(.025):break
            except (OSError,HTTPException,AssertionError) as exc:
                errors.append((type(exc).__name__,False))
            finally:started.set()
        thread=threading.Thread(target=worker,daemon=True);thread.start()
        try:
            assert started.wait(30) and successful and not errors, ('sibling pressure start',errors)
            yield successful
        finally:
            finished.set();thread.join(timeout=35)
        assert not thread.is_alive() and successful and not errors, ('sibling pressure',label,errors)
        owner_read()
        print('PASS uninterrupted independent shared range and physical owner read during',label,'samples',len(successful),flush=True)
    fresh_access()
    deadlock_baseline=deadlocks()
    stress_target=a_root/'cluster-shared-http-heartbeat-stress.bin'
    stress_payload=os.urandom(32*16384+19)
    stress=grant(1,a_device,stress_target,'prepare_file_upload',main[0])
    initial_heartbeat=heartbeat_snapshot()
    started=time.monotonic()
    with unaffected_pressure('continuous upload and native route heartbeats') as samples:
        for index,offset in enumerate(range(0,len(stress_payload),16384)):
            part=stress_payload[offset:offset+16384]
            code,body,_=http(index%2,stress,True,headers(stress)+[('Content-Range',f'bytes {offset}-{offset+len(part)-1}/{len(stress_payload)}')],part)
            assert code==202 and json.loads(body)['offset']==offset+len(part), ('heartbeat concurrent range',code,index)
            # Actual operations span two heartbeat intervals even on a very
            # fast runner; keep data requests active, not synthetic PG writes.
            if index<32:time.sleep(max(0,started+(index+1)*.35-time.monotonic()))
        final=phase(stress,'completed',1)
        assert final['sha256']==hashlib.sha256(stress_payload).hexdigest() and stress_target.read_bytes()==stress_payload
        later_heartbeat=heartbeat_snapshot()
        check('continuous shared raw upload and download overlap both exact real route heartbeat renewals',
              min(later_heartbeat[k]-initial_heartbeat[k] for k in initial_heartbeat)>0 and len(samples)>=2)
    assert deadlocks()==deadlock_baseline, 'PostgreSQL deadlock during real raw heartbeat traffic'

    # A newly minted, distinct synthetic OAuth family may rotate its own
    # token without borrowing any primary-family or owner credential. The
    # new token of that same family must access its exact original grant;
    # revoke this family via the real issuer and deny subsequent bytes.
    if new_http_family:
        extra, rotate, revoke, introspect = new_http_family()
        try:
            family_dl = grant(1, a_device, a_root / 'cluster-shared-http-upload-0.bin',
                              'download_device_file', main[0], extra)
            phase(family_dl, 'ready', 0, extra)
            assert denied_status(family_dl, member)
            fresh = rotate()
            assert introspect(fresh)['active']
            code, body, _ = http(1, family_dl, False, headers(family_dl, fresh) + [('Range', 'bytes=0-255')])
            assert code == 206 and body == retained[0][1][:256]
            # If the issuer invalidates the prior access token on rotation,
            # the old bearer must no longer be able to read this range.
            if not introspect(extra)['active']:
                for node in (0, 1):
                    denies_bytes(node, family_dl, False, headers(family_dl, extra))
            family_target=a_root/'cluster-shared-http-family-revoked.bin'
            family_payload=retained[0][1]
            family_up=grant(1,a_device,family_target,'prepare_file_upload',main[0],fresh)
            family_conn=open_request(1,family_up,True,headers(family_up,fresh)+[
                ('Content-Range',f'bytes 0-{len(family_payload)-1}/{len(family_payload)}')],len(family_payload))
            try:
                half=len(family_payload)//2;family_conn.send(family_payload[:half])
                wait(lambda:(status(family_up,0,fresh) or {}).get('bytes_transferred',0)>0)
                with unaffected_pressure('exact OAuth family revoke during upload and sibling download'):
                    revoke()
                    assert not introspect(fresh)['active']
                    try:
                        family_conn.send(family_payload[half:])
                        response=family_conn.getresponse();assert response.status!=202
                        response.read()
                    except (OSError,HTTPException):pass
                    for node in (0,1):
                        denies_bytes(node,family_dl,False,headers(family_dl,fresh))
                        denies_bytes(node,family_up,True,headers(family_up,fresh),b'x')
                    # A revoked bearer may be refused before MCP JSON-RPC.
                    # Query the still-authorized primary only and keep its
                    # exact original ready range unchanged.
                    denied_other=denied_status(family_dl,member)
                    primary_active=introspect(member).get('active',False)
                    primary_ready=(status(retained[0][0],0) or {}).get('phase')=='ready'
                    primary_code,primary_body,_=http(0,retained[0][0],False,headers(retained[0][0])+[('Range','bytes=0-255')])
                    primary_matches=primary_body==retained[0][1][:256]
                    assert denied_other and primary_active and primary_ready and primary_code==206 and primary_matches, (
                        'exact family revoke isolation',denied_other,primary_active,primary_ready,primary_code,primary_matches)
                    check('fresh token of same exact HTTP family works; revoked family cannot retrieve bytes',True)
                    check('revoked exact OAuth family interrupts active upload without native commit',
                          not family_target.exists() and denied_status(family_up,member))
            finally:family_conn.close()
        finally:
            revoke()

    # Fresh per-space consent and member epoch, independent from the four
    # original live grants. Revoke during an incomplete body across nodes.
    revoked = create_space('Synthetic clustered raw HTTP member revoke')
    add_device(revoked, a_device, a_root, peer_req)
    target = a_root / 'cluster-shared-http-revoked.bin'
    up = grant(1, a_device, target, 'prepare_file_upload', revoked[0])
    payload = retained[0][1]
    half = len(payload) // 2
    conn = open_request(1, up, True, headers(up) + [('Content-Range', f'bytes 0-{len(payload)-1}/{len(payload)}')], len(payload))
    try:
        conn.send(payload[:half])
        wait(lambda: (status(up, 0) or {}).get('bytes_transferred', 0) > 0)
        with unaffected_pressure('exact member revoke during upload'):
            remove_member(revoked, peer_req)
            try:
                conn.send(payload[half:])
                response = conn.getresponse()
                assert response.status != 202
                response.read()
            except (OSError, HTTPException):
                pass
    finally:
        conn.close()
    for node in (0, 1):
        denies_bytes(node, up, True, headers(up), b'x')
    check('cross-node membership revoke cancels stalled upload without native commit or retained actor status',
          not target.exists() and denied_status(up, member))

    # A large response exercises actual streaming with an unread socket
    # backlog. Already queued bytes are allowed, but the peer must terminate
    # rather than deliver the whole file after the exact share is withdrawn.
    stream_space = create_space('Synthetic clustered raw HTTP device withdrawal')
    add_device(stream_space, b_device, b_root, req)
    large = b_root / 'cluster-shared-http-large.bin'
    total = 32 * CHUNK + 19
    with large.open('wb') as f:
        f.truncate(total)
    dl = grant(0, b_device, large, 'download_device_file', stream_space[0])
    phase(dl, 'ready', 1)

    benchmark(dl,large,total,retained,3)
    fresh_access()
    conn = open_request(0, dl, False, headers(dl), timeout=15)
    read = 0
    try:
        response = conn.getresponse()
        assert response.status == 200 and int(response.getheader('Content-Length')) == total
        first = response.read(65536)
        assert first == b'\0' * len(first) and len(first) == 65536
        read = len(first)
        row = next(row for row in stream_space[3] if row[1] == b_device)
        with unaffected_pressure('exact device withdrawal during streaming'):
            assert req(row[0] + '/cancel', obj={'device_id': b_device, 'share_epoch': row[2]}, headers=ah)[0] == 200
            try:
                while read < total:
                    part = response.read(CHUNK)
                    if not part: break
                    read += len(part)
            except (OSError, HTTPException):
                pass
    finally:
        conn.close()
    for node in (0, 1):
        denies_bytes(node, dl, False, headers(dl) + [('Range', 'bytes=0-255')])
    check('cross-node device withdrawal terminates active HTTP stream and denies new ranges and status',
          0 < read < total and denied_status(dl, member))
    # The original independent main-space range remains available.
    for dl, payload in retained:
        code, body, _ = http(0, dl, False, headers(dl) + [('Range', 'bytes=0-255')])
        assert code == 206 and body == payload[:256]
    wait(lambda: usage()['reserved'] == 0)
    check('real raw transfer heartbeat/revocation pressure produced no new PostgreSQL deadlocks',deadlocks()==deadlock_baseline)
    check('revoked HTTP grants preserve other shared receipts and physical owner scope',
          a_device in listing(req, owner) and b_device in listing(peer_req, owner)
          and main[0] in {s['id'] for s in listing(req, member)[a_device]['shared_spaces']}
          and sibling_space[0] in {s['id'] for s in listing(peer_req, member)[a_device]['shared_spaces']})
    fresh_access()
    for value,_ in retained:
        cancel_ready(value,0,member,headers(value))
    check('fixture closes completed independent shared ready downloads before later rolling handoff',True)
