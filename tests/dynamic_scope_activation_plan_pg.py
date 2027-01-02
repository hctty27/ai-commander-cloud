#!/usr/bin/env python3
"""Disposable PostgreSQL CI preflight; no production DSN accepted."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
assert os.environ.get('PGDATABASE')=='scope_fixture'
assert os.environ.get('PGHOST')=='127.0.0.1'
assert os.environ.get('PGUSER')=='scope_fixture'

def sql(text):
    return subprocess.run(['psql','-X','-w','-q','-A','-t','-v','ON_ERROR_STOP=1','-c',text],check=True,capture_output=True,text=True).stdout.strip()

def verify(expected, blockers=(), standalone=False):
    args=[sys.executable,str(ROOT/'scripts/plan_dynamic_scope_activation.py'),'--postgres']
    if standalone: args.append('--postgres-standalone')
    result=subprocess.run(args,capture_output=True,text=True,check=False)
    data=json.loads(result.stdout)
    assert result.returncode==expected,(data,result.stderr)
    assert data['activation_authorized'] is False
    assert data['data_preconditions_clear'] is (expected==0)
    assert all(name in data.get('blocking_checks',[]) for name in blockers),data

sql('CREATE SCHEMA aic_auth; CREATE SCHEMA aic_relay; SET search_path=aic_auth; CREATE TABLE local_accounts(id TEXT PRIMARY KEY); CREATE TABLE tenant_oidc_identities(issuer TEXT,subject TEXT,PRIMARY KEY(issuer,subject)); CREATE TABLE account_credential_schema(id BIGINT PRIMARY KEY,version BIGINT); INSERT INTO account_credential_schema VALUES(1,1);'+''.join((ROOT/'src/storage/sql'/f).read_text() for f in ('shared_spaces.sql','shared_space_scoped_static.sql','shared_space_scope_mode.sql')))
sql('CREATE TABLE aic_relay.remote_calls(id TEXT PRIMARY KEY,created BIGINT NOT NULL,status TEXT NOT NULL,record_json TEXT NOT NULL)')
verify(0,standalone=True)
verify(2)  # missing cluster schema is never accepted implicitly
sql("CREATE SCHEMA aic_cluster; CREATE TABLE aic_cluster.nodes(id TEXT PRIMARY KEY,phase TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL); CREATE TABLE aic_cluster.dispatches(id TEXT PRIMARY KEY,phase TEXT NOT NULL); CREATE TABLE aic_cluster.transfer_routes(id TEXT PRIMARY KEY,retired_at TIMESTAMPTZ); CREATE TABLE aic_cluster.transfer_sinks(id TEXT PRIMARY KEY,retired_at TIMESTAMPTZ)")
verify(0)
verify(2,('cluster_schema_present',),standalone=True)
sql("INSERT INTO aic_cluster.nodes VALUES('node','ready',clock_timestamp()+interval '10 minutes'); INSERT INTO aic_cluster.dispatches VALUES('task','admitted'); INSERT INTO aic_cluster.transfer_routes VALUES('x',NULL); INSERT INTO aic_cluster.transfer_sinks VALUES('y',NULL); INSERT INTO aic_relay.remote_calls VALUES('call',1,'running','{}'); SET search_path=aic_auth; INSERT INTO local_accounts VALUES ('owner'); INSERT INTO shared_spaces VALUES ('space','owner','Room',1,'epoch'); INSERT INTO shared_space_device_requests VALUES ('space','d','owner','share',1,NULL); INSERT INTO shared_space_device_revocations VALUES ('share','space','d','owner','Room',NULL,1)")
verify(2,('live_cluster_nodes','admitted_dispatches','active_transfer_routes','active_transfer_sinks','active_remote_calls','active_legacy_spaces','active_requests','pending_device_revocations'))
assert sql("SELECT (SELECT count(*) FROM aic_auth.shared_spaces)+(SELECT count(*) FROM aic_cluster.nodes)+(SELECT count(*) FROM aic_relay.remote_calls)")=='3'
print('PostgreSQL activation preflight standalone, clustered, blocked and read-only PASS')
