"""CI-only integration test against a disposable MariaDB fixture."""
import datetime as dt
import os
import sqlite3
import tempfile
from pathlib import Path
from native_db_capture import capture, mariadb
from native_accounts import AccountState

OWNER='00000000-0000-4000-8000-000000000001'
AGENT='00000000-0000-4000-8000-000000000002'
USER='00000000-0000-4000-8000-000000000003'

# Never run this script on a real panel. It only creates tables in an empty
# disposable database and refuses an existing panel schema.
assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('IRANPRO_DISPOSABLE_FIXTURE')=='1', 'CI fixture only'
assert not mariadb('SHOW TABLES;').strip(), 'fixture database must be empty'
mariadb(f"""
CREATE TABLE admin_user (id INT PRIMARY KEY,uuid CHAR(36),name VARCHAR(80),mode VARCHAR(30),parent_admin_id INT,deleted BOOLEAN,can_add_admin BOOLEAN,spent_traffic BIGINT,password VARBINARY(128)) ENGINE=InnoDB;
CREATE TABLE user (id INT PRIMARY KEY,uuid CHAR(36),name VARCHAR(80),added_by INT,enable BOOLEAN,deleted BOOLEAN,current_usage BIGINT,usage_limit BIGINT,package_days INT,start_date DATE,quota_free_traffic BIGINT,extra_params TEXT) ENGINE=InnoDB;
CREATE TABLE domain (id INT PRIMARY KEY,domain VARCHAR(80)) ENGINE=InnoDB;
INSERT INTO admin_user VALUES(1,'{OWNER}','owner','super_admin',1,0,1,333,0x00FF09),(2,'{AGENT}','agent','agent',1,0,0,777,NULL);
INSERT INTO user VALUES(1,'{USER}','fixture',2,1,0,9007199254740993,9007199254740994,5,'2026-12-25',4321,'{{"fixture":true}}');
INSERT INTO domain VALUES (1,'example.test');
""")
with tempfile.TemporaryDirectory() as d:
    dest=Path(d)/'state'
    r=capture(dest)
    assert r['ok'] and r['users']==1 and r['admins']==2 and r['domains']==1
    p=dest/'native-state.sqlite3'
    assert p.stat().st_mode & 0o077==0
    with sqlite3.connect(p) as c:
        state=AccountState(c)
        user=state.visible_users(AGENT,dt.date(2026,12,30))[0]
        assert user['uuid']==USER and user['usage_bytes']==9007199254740993 and user['active']
        assert 'extra_params' in [r[0] for r in c.execute("SELECT name FROM columns WHERE table_name='user'")]
        assert 'spent_traffic' in [r[0] for r in c.execute("SELECT name FROM columns WHERE table_name='admin_user'")]
        assert any('00FF09' in r[0] for r in c.execute("SELECT values_hex FROM records WHERE table_name='admin_user'"))
assert mariadb('SELECT COUNT(*) FROM user;').strip()=='1'
print('MariaDB native capture fixture OK')
