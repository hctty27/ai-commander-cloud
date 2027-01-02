#!/usr/bin/env python3
"""Read-only planner must fail closed; never mutates either offline copy."""
from pathlib import Path
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def hash_file(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def verify(auth, relay, expected, blockers=()):
    before=(hash_file(auth),hash_file(relay))
    proc=subprocess.run([sys.executable,str(ROOT/'scripts/plan_dynamic_scope_activation.py'),
        '--sqlite-auth',str(auth),'--sqlite-relay',str(relay)],capture_output=True,text=True,check=False)
    result=json.loads(proc.stdout)
    assert proc.returncode==expected,(proc.returncode,result,proc.stderr)
    assert result['activation_authorized'] is False
    assert result['data_preconditions_clear'] is (expected==0)
    assert all(key in result.get('blocking_checks',[]) for key in blockers),result
    assert before==(hash_file(auth),hash_file(relay))

with tempfile.TemporaryDirectory() as tmp:
    auth,relay=Path(tmp)/'auth.db',Path(tmp)/'relay.db'
    with sqlite3.connect(auth) as db:
        db.executescript('CREATE TABLE local_accounts(id TEXT PRIMARY KEY); CREATE TABLE tenant_oidc_identities(issuer TEXT,subject TEXT,PRIMARY KEY(issuer,subject)); CREATE TABLE account_credential_schema(id INTEGER PRIMARY KEY,version INTEGER); INSERT INTO account_credential_schema VALUES (1,1);')
        for f in ('shared_spaces.sql','shared_space_scoped_static.sql','shared_space_scope_mode.sql'):
            db.executescript((ROOT/'src/storage/sql'/f).read_text())
    with sqlite3.connect(relay) as db:
        db.execute('CREATE TABLE remote_calls(id TEXT PRIMARY KEY,created INTEGER NOT NULL,status TEXT NOT NULL,record_json TEXT NOT NULL)')
    verify(auth,relay,0)
    with sqlite3.connect(auth) as db:
        db.executescript("INSERT INTO local_accounts VALUES ('owner'),('member'); INSERT INTO shared_spaces VALUES ('space','owner','Room',1,'epoch'); INSERT INTO shared_space_device_requests VALUES ('space','d','owner','share',1,NULL); INSERT INTO shared_space_device_revocations VALUES ('share','space','d','owner','Room',NULL,1); INSERT INTO shared_space_member_runtime_revocations VALUES ('share','space','d','owner','member','me','{}',1);")
    with sqlite3.connect(relay) as db:
        db.execute("INSERT INTO remote_calls VALUES ('call',1,'running','{}')")
    verify(auth,relay,2,('active_legacy_spaces','active_requests','pending_device_revocations','pending_member_revocations','active_remote_calls'))
    with sqlite3.connect(auth) as db:
        db.execute('DROP TABLE shared_space_scope_mode')
    verify(auth,relay,2)
    verify(auth,auth,2)
print('activation preflight read-only clean, blocked, malformed and same-file checks PASS')
