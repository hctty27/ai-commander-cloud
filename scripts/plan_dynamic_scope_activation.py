#!/usr/bin/env python3
"""Read-only operator preflight for an independently reviewed dynamic rollout.

No activation command, deletion, login or credential handling. Counts only.
Run with the service stopped and the original durable files backed up. The
current draft production binary intentionally refuses mode 3; a green plan
is not authorization to activate it.
"""
import argparse
import json
import sqlite3
from pathlib import Path

AUTH_CHECKS = {
    'credential_schema': 'SELECT version FROM account_credential_schema WHERE id=1',
    'activation_markers': 'SELECT count(*) FROM shared_space_scope_mode',
    'active_legacy_spaces': 'SELECT count(*) FROM shared_spaces s WHERE NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)',
    'active_requests': 'SELECT count(*) FROM shared_space_device_requests WHERE revoked IS NULL',
    'active_scope_instances': 'SELECT count(*) FROM shared_space_scoped_instances WHERE revoked IS NULL',
    'pending_device_revocations': 'SELECT count(*) FROM shared_space_device_revocations',
    'pending_member_revocations': 'SELECT count(*) FROM shared_space_member_runtime_revocations',
}
RELAY_CHECKS = {
    'active_remote_calls': "SELECT count(*) FROM remote_calls WHERE status NOT IN ('completed','failed','interrupted')",
}

def counts(path, queries):
    uri = Path(path).resolve(strict=True).as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        return {name: int(db.execute(sql).fetchone()[0]) for name, sql in queries.items()}

def assess(values):
    return [name for name, value in values.items() if value != (1 if name == 'credential_schema' else 0)]

def sqlite_plan(auth, relay):
    if Path(auth).resolve() == Path(relay).resolve():
        raise ValueError('auth and relay must be distinct files')
    return counts(auth, AUTH_CHECKS) | counts(relay, RELAY_CHECKS)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sqlite-auth',required=True)
    parser.add_argument('--sqlite-relay',required=True)
    args=parser.parse_args()
    try:
        values=sqlite_plan(args.sqlite_auth,args.sqlite_relay)
        blockers=assess(values)
        print(json.dumps({'mode':'read-only','counts':values,'blocking_checks':blockers,'data_preconditions_clear':not blockers,'activation_authorized':False},indent=2))
        return 0 if not blockers else 2
    except (OSError, sqlite3.Error, ValueError, TypeError, IndexError):
        print(json.dumps({'mode':'read-only','data_preconditions_clear':False,'activation_authorized':False,'error':'schema or input unavailable; no changes made'}))
        return 2

if __name__=='__main__':
    raise SystemExit(main())
