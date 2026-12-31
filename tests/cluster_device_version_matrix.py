"""Verify identical live version metadata through two real TLS Cloud nodes.

Uses only byte-pinned signed Linux Agents already staged by the release-native
workflow, actual synthetic pairings and the existing disposable HAProxy. No
production device, identity, credential or database is used.
"""
import hashlib, json, os, pathlib, re, select, subprocess, tempfile, time, uuid


def exercise(req, peer_req, rpc, owner, foreign, ah, bh, issuer, ca, gateway,
             control_a, control_b, check, share_email):
    assert gateway and os.environ.get('AIC_TEST_CLUSTER_ROUTE') == '1'
    assert issuer.startswith('https://localhost:')
    assert share_email
    binaries = [(pathlib.Path(os.environ['AIC_TEST_VERSIONED_AGENT_BIN']).resolve(), 'v0.5.2'),
                (pathlib.Path(os.environ['AIC_TEST_CURRENT_VERSIONED_AGENT_BIN']).resolve(), 'v0.5.1')]
    for binary, version in binaries:
        assert subprocess.check_output([str(binary), 'version'], text=True).strip() == 'AI Commander ' + version
    # The released Agents are deliberately ordinary, non-fixture binaries.
    env = {k: v for k, v in os.environ.items() if not k.startswith('AIC_')} | {'AIC_TLS_CA': str(ca)}
    agents, pairings = {}, []
    def until(predicate):
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if predicate(): return
            time.sleep(.1)
        raise AssertionError('actual cluster version fixture timeout')
    def table(ingress, headers):
        status, rows, _ = ingress('/devices', headers=headers)
        assert status == 200 and isinstance(rows, list)
        return {row['id']: row for row in rows}
    def member_listing(ingress):
        result = rpc(ingress, foreign, 'list_devices', {})
        assert not result.get('isError', False)
        return {row['id']: row for row in json.loads(result['content'][0]['text'])}
    def assert_same(expected, hosts, shared_device=None):
        # v0.5.5 publishes exact authenticated update observations, including
        # known/no-offer, from the ready device holder to both ingress nodes.
        # Wait for the independently stamped route metadata, but do not infer
        # capability from the version or accept a stale/unknown observation.
        assert set(expected) == hosts[0] | hosts[1] and not hosts[0] & hosts[1]
        def updates_ready(ingress):
            rows = table(ingress, ah)
            return all(rows.get(device, {}).get('update_status_available') is True for device in expected)
        until(lambda: all(updates_ready(ingress) for ingress in (req, peer_req)))
        updates = []
        for ingress in (req, peer_req):
            rows = table(ingress, ah)
            actual = {device: rows.get(device, {}).get('release_version') for device in expected}
            assert actual == expected, (actual, expected)
            assert all(rows[device]['status'] == 'online' for device in expected)
            assert all(rows[device]['update_status_available'] is True for device in expected)
            updates.append({device:(rows[device].get('update'),rows[device].get('manual_update_version')) for device in expected})
            result = rpc(ingress, owner, 'list_devices', {})
            assert not result.get('isError', False)
            devices = {row['id']: row for row in json.loads(result['content'][0]['text'])}
            assert all(devices[device]['app_version'] == version for device, version in expected.items())
            assert not set(expected) & set(table(ingress, bh))
            foreign_rows = member_listing(ingress)
            assert set(expected) & set(foreign_rows) == ({shared_device} if shared_device else set())
            if shared_device:
                assert foreign_rows[shared_device]['ownership'] == 'shared'
                assert foreign_rows[shared_device]['app_version'] == expected[shared_device]
                assert 'group_id' not in foreign_rows[shared_device]
        assert updates[0] == updates[1], updates
    def stop_agent(device):
        process = agents.pop(device, None)
        if process and process.poll() is None:
            process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
    def start_agent(device, prefix):
        assert device not in agents
        agents[device] = subprocess.Popen([str(prefix/'agent'), 'remote', '--run-os-user', '--prefix', str(prefix)],
                                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def online(ingress, expected):
        rows = table(ingress, ah)
        return all(rows.get(device, {}).get('status') == 'online' and
                   rows[device].get('release_version') == version for device, version in expected.items())
    def offline(devices):
        return all(all(table(ingress, ah).get(d, {}).get('status') == 'offline' for d in devices)
                   for ingress in (req, peer_req))
    def connections(a, b):
        return control_a('status')['connections'] == a and control_b('status')['connections'] == b
    with tempfile.TemporaryDirectory(prefix='aic-cluster-release-observation-') as path:
        root = pathlib.Path(path)
        root.chmod(0o700)
        assert connections(0, 0)
        expected = {}
        space_path = device_requests = epoch = shared_device = member_id = None
        try:
            for index in range(5):
                binary, version = binaries[index >= 3]
                install_root = root / str(index)
                install_root.mkdir(mode=0o700)
                prefix = install_root / 'install'
                installed = subprocess.run([str(binary), 'install', '--prefix', str(prefix), '--sha256',
                    hashlib.sha256(binary.read_bytes()).hexdigest(), '--relay', issuer, '--root', str(install_root),
                    '--name', f'cluster-release-fixture-{index}', '--access-mode', 'os-user',
                    '--confirm-os-user-access', '--allow-remote-https'], env=env, capture_output=True, timeout=30)
                assert installed.returncode == 0, 'published Agent version fixture installation rejected'
                pair = subprocess.Popen([str(prefix/'agent'), 'remote', '--pair-os-user', '--prefix', str(prefix)],
                                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
                try:
                    data = b''
                    deadline = time.monotonic() + 25
                    codes = []
                    while time.monotonic() < deadline:
                        readable, _, _ = select.select([pair.stdout], [], [], max(0, deadline-time.monotonic()))
                        assert readable and pair.poll() is None, 'signed version pair ended early'
                        data += os.read(pair.stdout.fileno(), 4096)
                        codes = re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$', data, re.MULTILINE)
                        if codes: break
                    assert len(codes) == 1
                    code = codes[0].decode()
                    assert peer_req('/device/verify', obj={'user_code': code}, headers=ah)[0] == 200
                    assert peer_req('/device/approve', obj={'user_code': code}, headers=ah)[0] == 200
                    pair.communicate(timeout=25)
                    assert pair.returncode == 0
                finally:
                    if pair.poll() is None: pair.kill(); pair.wait(timeout=5)
                device = json.loads((prefix/'os-user-pair.json').read_text())['device_id']
                uuid.UUID(device)
                pairings.append((device, prefix, (prefix/'os-user-pair.json').read_bytes()))
                expected[device] = version
                start_agent(device, prefix)
            until(lambda: connections(5, 0) and online(req, expected) and online(peer_req, expected))
            assert_same(expected, (set(expected), set()))
            check('actual signed Agents 5/0 cluster REST and MCP versions match both ingress nodes, foreign tenant excluded', True)
            # Share one exact stamped v0.5.2 device to the synthetic second
            # account through the existing actual no-prompt native protocol.
            # No sibling device, private groups, or version can leak.
            shared_device, shared_prefix, _ = pairings[0]
            st, body, _ = peer_req('/account/shared-spaces', obj={'name':'Version observation fixture'}, headers=ah)
            assert st == 200
            space_id = body['id']; space_path = '/account/shared-spaces/' + space_id
            st, invite, _ = req(space_path+'/invite', obj={'email':share_email}, headers=ah)
            assert st == 200
            assert peer_req('/account/shared-spaces/accept', obj={'token':invite['token']}, headers=bh)[0] == 200
            members = req(space_path+'/members', headers=ah)[1]['members']
            assert len(members) == 1
            member_id = members[0]['account_id']
            device_requests = '/shared-spaces/' + space_id + '/device-requests'
            st, body, _ = peer_req(device_requests, obj={'device_id':shared_device}, headers=ah)
            assert st == 200
            epoch = body['share_epoch']
            from shared_owner_managed import await_owner_managed_receipt
            await_owner_managed_receipt(shared_prefix, space_id, epoch, until)
            until(lambda: all(shared_device in member_listing(ingress) for ingress in (req,peer_req)))
            assert_same(expected, (set(expected),set()), shared_device)
            check('actual shared signed device version visible on both nodes only to the exact authorized member', True)
            # Keep three exact sockets on A. Reconnect the shared v0.5.2 and
            # one v0.5.1 Agent through B; the approved receipt persists.
            moving = {pairings[0][0], pairings[-1][0]}
            for d in moving: stop_agent(d)
            until(lambda: connections(3, 0) and offline(moving))
            for ingress in (req, peer_req):
                rows = table(ingress, ah)
                assert all('release_version' not in rows[d] and rows[d]['update_status_available'] is False for d in moving)
                mcp = {r['id']: r for r in json.loads(rpc(ingress, owner, 'list_devices', {})['content'][0]['text'])}
                assert all(mcp[d]['app_version'] is None for d in moving)
            check('disconnected signed devices never expose an old current version on either node', True)
            gateway.admin_state('a', 'drain')
            try:
                for d, prefix, pair_bytes in pairings:
                    if d in moving:
                        assert (prefix/'os-user-pair.json').read_bytes() == pair_bytes
                        start_agent(d, prefix)
                until(lambda: connections(3, 2) and online(req, expected) and online(peer_req, expected))
            finally: gateway.admin_state('a', 'ready')
            until(lambda: all(shared_device in member_listing(ingress) for ingress in (req,peer_req)))
            assert_same(expected, (set(expected)-moving, moving), shared_device)
            assert all((prefix/'os-user-pair.json').read_bytes() == original for _, prefix, original in pairings)
            check('actual signed Agents 3/2 cluster REST and MCP versions match across reconnect and both ingress nodes', True)
            assert req(device_requests+'/cancel',obj={'device_id':shared_device,'share_epoch':epoch},headers=ah)[0] == 200
            epoch = None
            until(lambda: all(shared_device not in member_listing(ingress) for ingress in (req,peer_req)))
            assert_same(expected, (set(expected)-moving, moving))
            check('exact sharing withdrawal removes version visibility for member, not owner', True)
        finally:
            if epoch and device_requests:
                req(device_requests+'/cancel',obj={'device_id':shared_device,'share_epoch':epoch},headers=ah)
            if member_id and space_path:
                req(space_path+'/remove',obj={'account_id':member_id},headers=ah)
            for device in tuple(agents): stop_agent(device)
            for device, _, _ in pairings:
                req('/device/revoke', obj={'device_id': device}, headers=ah)
        until(lambda: connections(0, 0))
        for ingress in (req, peer_req): assert not set(expected) & set(table(ingress, ah))
        check('signed version fixture removes only its own disposable devices', True)
