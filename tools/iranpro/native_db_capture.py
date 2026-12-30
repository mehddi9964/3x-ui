#!/usr/bin/env python3
"""Private logical capture of all MariaDB rows for a future independent backend.

Does not install, import, migrate schema, mutate MariaDB or switch traffic.
The output is a private SQLite staging database, NOT a runnable 3x-ui database.
Only transactional InnoDB tables and simple SQL identifiers are supported.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

NAME = re.compile(r'^[A-Za-z0-9_]{1,64}$')
DB = 'hiddifypanel'
MAX_CAPTURE = 512 * 1024 * 1024
META = """SELECT c.TABLE_NAME, c.COLUMN_NAME, c.COLUMN_TYPE, c.IS_NULLABLE,
c.ORDINAL_POSITION, t.ENGINE FROM information_schema.COLUMNS AS c
JOIN information_schema.TABLES AS t ON c.TABLE_SCHEMA=t.TABLE_SCHEMA AND c.TABLE_NAME=t.TABLE_NAME
WHERE c.TABLE_SCHEMA='hiddifypanel' AND t.TABLE_TYPE='BASE TABLE'
ORDER BY c.TABLE_NAME, c.ORDINAL_POSITION;"""
DDL = '''CREATE TABLE columns (table_name TEXT NOT NULL, ordinal INTEGER NOT NULL,
name TEXT NOT NULL, sql_type TEXT NOT NULL, nullable INTEGER NOT NULL,
PRIMARY KEY(table_name,ordinal), UNIQUE(table_name,name));
CREATE TABLE records (table_name TEXT NOT NULL, ordinal INTEGER NOT NULL,
values_hex TEXT NOT NULL CHECK(json_valid(values_hex)), PRIMARY KEY(table_name,ordinal));
CREATE TABLE table_counts (table_name TEXT PRIMARY KEY, row_count INTEGER NOT NULL,
sha256 TEXT NOT NULL);'''


def ident(s):
    if not isinstance(s,str) or not NAME.fullmatch(s):
        raise ValueError('unsupported_identifier')
    return '`' + s + '`'


def schema(text):
    tables = {}
    for line in text.splitlines():
        t,c,typ,nullable,ordinal,engine = line.split('\t')
        ident(t); ident(c)
        if engine.lower() != 'innodb' or nullable not in ('YES','NO') or not typ:
            raise ValueError('unsupported_schema')
        cols = tables.setdefault(t,[])
        if int(ordinal) != len(cols)+1 or any(x[0]==c for x in cols):
            raise ValueError('bad_column_order')
        cols.append((c,typ,nullable=='YES'))
    if not {'user','admin_user','domain'} <= tables.keys():
        raise ValueError('missing_required_tables')
    return tables


def capture_sql(tables):
    queries = ['SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ;',
               'START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;']
    for t, cols in tables.items():
        table = ident(t)
        values = ','.join('HEX(CAST('+ident(c)+' AS BINARY))' for c,_,_ in cols)
        queries.append(f"SELECT '{t}', 'record', JSON_ARRAY({values}) FROM {table};")
        queries.append(f"SELECT '{t}', 'count', COUNT(*) FROM {table};")
    queries.append('COMMIT;')
    return '\n'.join(queries)+'\n'


def mariadb(sql, out=None):
    args = ['mariadb','--batch','--raw','--skip-column-names','--skip-auto-rehash',
            '-u','root','--database='+DB]
    proc = subprocess.run(args,input=sql.encode(),stdout=out if out is not None else subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=300,check=True)
    return None if out is not None else proc.stdout.decode('utf-8')


def normalize(raw, cols):
    vals = json.loads(raw)
    if not isinstance(vals,list) or len(vals)!=len(cols):
        raise ValueError('row_width')
    for v, (_,_,nullable) in zip(vals,cols):
        if v is None:
            if not nullable: raise ValueError('unexpected_null')
        elif not isinstance(v,str) or not re.fullmatch(r'(?:[0-9A-F]{2})*',v):
            raise ValueError('invalid_hex')
    return json.dumps(vals,separators=(',',':'),ensure_ascii=True)


def store_rows(conn, tables, lines):
    conn.executescript(DDL)
    counters = dict.fromkeys(tables,0)
    declared = {}
    for t,cols in tables.items():
        conn.executemany('INSERT INTO columns VALUES(?,?,?,?,?)',
                         [(t,i,c,typ,nullable) for i,(c,typ,nullable) in enumerate(cols,1)])
    for line in lines:
        t,kind,raw = line.rstrip('\n').split('\t',2)
        if t not in tables or t in declared:
            raise ValueError('unexpected_table_or_row_after_count')
        if kind=='record':
            counters[t]+=1
            row=normalize(raw,tables[t])
            conn.execute('INSERT INTO records VALUES (?,?,?)',(t,counters[t],row))
        elif kind=='count':
            if not raw.isdigit() or int(raw)!=counters[t]:
                raise ValueError('count_mismatch')
            declared[t]=int(raw)
        else:
            raise ValueError('unknown_record_kind')
    if declared!=counters:
        raise ValueError('incomplete_capture')
    for t,n in counters.items():
        digest=hashlib.sha256()
        for (row,) in conn.execute('SELECT values_hex FROM records WHERE table_name=? ORDER BY values_hex',(t,)):
            digest.update(row.encode('ascii')+b'\n')
        conn.execute('INSERT INTO table_counts VALUES(?,?,?)',(t,n,digest.hexdigest()))
    conn.commit()
    if conn.execute('PRAGMA integrity_check').fetchone()!=('ok',):
        raise ValueError('sqlite_integrity')
    return counters


def capture(directory):
    os.umask(0o077)
    root=Path(directory)
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    path=root/'native-state.sqlite3'
    finished=False
    try:
        tables=schema(mariadb(META))
        with tempfile.TemporaryFile(dir=root) as raw:
            mariadb(capture_sql(tables),raw)
            if raw.tell()>MAX_CAPTURE:
                raise ValueError('capture_exceeds_limit')
            if schema(mariadb(META))!=tables:
                raise ValueError('schema_changed')
            raw.seek(0)
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
            conn=sqlite3.connect(path)
            try:
                counts=store_rows(conn,tables,(line.decode('ascii') for line in raw))
            finally:
                conn.close()
        finished=True
        return {'ok':True,'tables':len(counts),'rows':sum(counts.values()),
                'users':counts['user'],'admins':counts['admin_user'],'domains':counts['domain'],
                'stage_only':True,'safe_to_cutover':False}
    finally:
        if not finished:
            for name in ('native-state.sqlite3','native-state.sqlite3-journal','native-state.sqlite3-wal','native-state.sqlite3-shm'):
                (root/name).unlink(missing_ok=True)
            root.rmdir()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('new_private_directory')
    args=p.parse_args()
    try:
        r=capture(args.new_private_directory)
    except (OSError,ValueError,TypeError,sqlite3.Error,subprocess.SubprocessError):
        r={'ok':False,'error':'capture_failed','safe_to_cutover':False}
    print(json.dumps(r,indent=2))
    return 0 if r['ok'] else 1

if __name__=='__main__':
    sys.exit(main())
