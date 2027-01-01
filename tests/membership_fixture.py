"""Direct grant setup for disposable native compatibility fixtures only.
Operator API tests separately exercise authenticated lifecycle mutations.
"""
import os, pathlib, sqlite3, subprocess, time, urllib.parse, uuid

def grant(account, expiry, pg_url=None, relaydb=None, activate=True, free_limit=None):
    assert str(uuid.UUID(account)) == account
    assert isinstance(expiry,int)
    assert free_limit is None or isinstance(free_limit,int) and 0<free_limit<=20000
    statement = ("INSERT INTO {prefix}tenant_owners(account_id) VALUES('{account}') ON CONFLICT(account_id) DO NOTHING; INSERT INTO {prefix}account_membership(account_id,plan,expires_at,revision) "
                 "VALUES('{account}','pro',{expiry},1) ON CONFLICT(account_id) DO UPDATE SET "
                 "plan='pro',expires_at=excluded.expires_at,revision=account_membership.revision+1")
    if pg_url:
        parsed=urllib.parse.urlsplit(pg_url)
        assert parsed.scheme in ('postgresql','postgres') and parsed.hostname in ('localhost','127.0.0.1')
        env=dict(os.environ,PGHOST=parsed.hostname,PGPORT=str(parsed.port or 5432),
                 PGUSER=urllib.parse.unquote(parsed.username or ''),PGPASSWORD=urllib.parse.unquote(parsed.password or ''),
                 PGDATABASE=urllib.parse.unquote(parsed.path.removeprefix('/')),PGSSLMODE='disable')
        container=os.environ.get('AIC_TEST_PG_CONTAINER')
        command=['psql','-X','-Atq','-v','ON_ERROR_STOP=1']
        if container:
            command=['docker','exec','-e','PGPASSWORD','-e','PGSSLMODE',container,'psql','-X','-Atq','-v','ON_ERROR_STOP=1','-h','127.0.0.1','-p','5432','-U',env['PGUSER'],'-d',env['PGDATABASE']]
        result=subprocess.run(command+['-c',('UPDATE aic_relay.membership_config SET active=1 WHERE id=1; ' if activate else '')+(f'UPDATE aic_relay.membership_config SET free_monthly_limit={free_limit} WHERE id=1; ' if free_limit is not None else '')+statement.format(prefix='aic_relay.', account=account,expiry=expiry)],env=env,capture_output=True,text=True,timeout=30)
        assert result.returncode==0,'disposable PostgreSQL membership fixture grant failed'
    else:
        assert relaydb and pathlib.Path(relaydb).is_file()
        assert pathlib.Path(relaydb).is_relative_to(pathlib.Path('/tmp'))
        with sqlite3.connect(relaydb,timeout=10) as conn:
            if activate:conn.execute('UPDATE membership_config SET active=1 WHERE id=1')
            if free_limit is not None:conn.execute('UPDATE membership_config SET free_monthly_limit=? WHERE id=1',(free_limit,))
            for query in statement.format(prefix='',account=account,expiry=expiry).split('; '):conn.execute(query)
