#!/usr/bin/env python3
"""Private shadow import. Does not read/write any live panel database or service."""
import argparse
import collections
import decimal
import json
import os
from pathlib import Path
import sqlite3
import sys
import hashlib

from hiddify_preflight import audit

ALL_SECTIONS = ("childs", "users", "domains", "proxies", "proxy_templates",
                "custom_proxies", "tags", "tag_links", "outbounds", "server_ips",
                "tls_store", "admin_users", "hconfigs")
MAX_SOURCE = 128 * 1024 * 1024

SCHEMA = """
CREATE TABLE snapshot (id INTEGER PRIMARY KEY CHECK(id=1), sha256 TEXT NOT NULL, raw BLOB NOT NULL);
CREATE TABLE records (
 section TEXT NOT NULL, ordinal INTEGER NOT NULL,
 payload TEXT NOT NULL CHECK(json_valid(payload)),
 PRIMARY KEY (section, ordinal)
);
CREATE TABLE admins (
 uuid TEXT PRIMARY KEY, parent_uuid TEXT REFERENCES admins(uuid) DEFERRABLE INITIALLY DEFERRED,
 role TEXT NOT NULL CHECK(role IN ('super_admin','agent')), ordinal INTEGER NOT NULL UNIQUE
);
CREATE TABLE users (
 uuid TEXT PRIMARY KEY, owner_uuid TEXT NOT NULL REFERENCES admins(uuid),
 ordinal INTEGER NOT NULL UNIQUE, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 deleted INTEGER NOT NULL CHECK(deleted IN (0,1)), active_at_backup INTEGER NOT NULL CHECK(active_at_backup IN (0,1)),
 CHECK(deleted=0 OR (enabled=0 AND active_at_backup=0))
);
CREATE INDEX users_owner ON users(owner_uuid);
"""

def decode(raw):
    return json.loads(raw, parse_float=decimal.Decimal)

def checked_data(raw):
    data = decode(raw)
    report = audit(data)
    if not report.get("ok"):
        raise ValueError("preflight failed")
    if set(data) != set(ALL_SECTIONS):
        raise ValueError("unsupported backup sections")
    for section in ALL_SECTIONS:
        if not isinstance(data[section], list) or not all(isinstance(r, dict) for r in data[section]):
            raise ValueError("invalid records")
    parents = {a["uuid"]: a.get("parent_admin_uuid") for a in data["admin_users"]}
    # Hiddify may represent its owner as self-parent. Reject other cycles.
    for start in parents:
        seen = set()
        cur = start
        while cur is not None:
            if cur in seen:
                raise ValueError("admin hierarchy cycle")
            seen.add(cur)
            nxt = parents[cur]
            if nxt == cur:
                break
            cur = nxt
    return data, report

def stage(source, root):
    root = Path(root)
    with open(source, "rb") as f:
        raw = f.read(MAX_SOURCE + 1)
    if len(raw) > MAX_SOURCE:
        raise ValueError("backup exceeds bound")
    data, report = checked_data(raw)
    # A unique, new private directory only. Never reuse or overwrite target files.
    os.mkdir(root, 0o700)
    dbpath = root / "shadow.sqlite3"
    conn = None
    finished = False
    try:
        fd = os.open(dbpath, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        conn = sqlite3.connect(dbpath)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(SCHEMA)
        conn.execute("BEGIN")
        sha = hashlib.sha256(raw).hexdigest()
        conn.execute("INSERT INTO snapshot VALUES (1, ?, ?)", (sha, raw))
        # SQLite JSON extraction preserves the original exact snapshot separately
        # and the full record content, including secret fields, in private storage.
        for section in ALL_SECTIONS:
            conn.execute("INSERT INTO records SELECT ?, CAST(key AS INTEGER), value FROM json_each(?, ?)",
                         (section, raw.decode("utf-8"), "$."+section))
        conn.executemany("INSERT INTO admins VALUES (?,?,?,?)", [
            (a["uuid"], a.get("parent_admin_uuid"), a["mode"], i)
            for i,a in enumerate(data["admin_users"])
        ])
        conn.executemany("INSERT INTO users VALUES (?,?,?,?,?,?)", [
            (u["uuid"], u["added_by_uuid"], i, u["enable"], u["deleted"], u["is_active"])
            for i,u in enumerate(data["users"])
        ])
        for section in ALL_SECTIONS:
            rows = conn.execute("SELECT payload FROM records WHERE section=? ORDER BY ordinal", (section,))
            if [decode(r[0]) for r in rows] != data[section]:
                raise ValueError("record roundtrip mismatch")
        if conn.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("foreign key mismatch")
        exact = conn.execute("SELECT raw FROM snapshot WHERE id=1").fetchone()[0]
        if exact != raw:
            raise ValueError("snapshot mismatch")
        conn.commit()
        if conn.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("integrity check failed")
        finished = True
        return {"ok": True, "stage_only": True, "safe_to_cutover": False,
                "sections_verified": len(ALL_SECTIONS),
                "records_verified": sum(len(data[s]) for s in ALL_SECTIONS),
                "user_states": report["user_states"], "owners": report["owners"],
                "source_preserved_byte_for_byte": True}
    finally:
        if conn is not None:
            conn.close()
        if not finished:
            for name in ("shadow.sqlite3", "shadow.sqlite3-journal", "shadow.sqlite3-wal", "shadow.sqlite3-shm"):
                try:
                    (root / name).unlink()
                except FileNotFoundError:
                    pass
            root.rmdir()

def visible_user_ids(conn, actor_uuid):
    """Shadow authorization reference only. Caller must authenticate actor first.
    No password or session implementation. Never expose this directly as an API.
    """
    actor = conn.execute("SELECT role FROM admins WHERE uuid=?", (actor_uuid,)).fetchone()
    if actor is None:
        return set()
    if actor[0] == "super_admin":
        rows = conn.execute("SELECT uuid FROM users WHERE deleted=0")
    else:
        rows = conn.execute("""
        WITH RECURSIVE scope(uuid) AS (
          SELECT uuid FROM admins WHERE uuid=?
          UNION SELECT a.uuid FROM admins a JOIN scope s ON a.parent_uuid=s.uuid
        )
        SELECT u.uuid FROM users u JOIN scope s ON u.owner_uuid=s.uuid WHERE u.deleted=0
        """, (actor_uuid,))
    return {r[0] for r in rows}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup")
    parser.add_argument("new_private_directory")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = stage(args.backup, args.new_private_directory)
    except (OSError, sqlite3.Error, ValueError, UnicodeError, KeyError, TypeError, RecursionError):
        # Never log backup content, filenames, SQL parameters, or private credentials.
        result = {"ok": False, "error": "shadow_import_failed", "safe_to_cutover": False}
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
