import datetime as dt
import json
import sqlite3
import unittest
from native_db_capture import store_rows
from native_accounts import AccountState

OWNER='00000000-0000-4000-8000-000000000001'
AGENT='00000000-0000-4000-8000-000000000002'
AGENT2='00000000-0000-4000-8000-000000000003'
U1='00000000-0000-4000-8000-000000000004'
U2='00000000-0000-4000-8000-000000000005'
U3='00000000-0000-4000-8000-000000000006'
COLS={'admin_user':'id uuid name mode parent_admin_id deleted can_add_admin'.split(),
      'user':'id uuid name added_by enable deleted current_usage usage_limit package_days start_date'.split(),
      'domain':['id']}
TABLES={k:[(c,'fixture',True) for c in cols] for k,cols in COLS.items()}
ADMINS=[[1,OWNER,'owner','super_admin',1,0,1],[2,AGENT,'agent','agent',1,0,0],[3,AGENT2,'agent2','agent',1,0,0]]
USERS=[[1,U1,'a',2,1,0,123,123,5,'2026-12-25'],[2,U2,'b',3,1,0,124,123,5,None],[3,U3,'deleted',2,0,1,0,123,5,None]]

def fixture(admins=ADMINS,users=USERS):
    c=sqlite3.connect(':memory:')
    vals={ 'admin_user':admins,'user':users,'domain':[] }
    rows=[]
    for t,rs in vals.items():
        for r in rs:rows.append(t+'\trecord\t'+json.dumps([None if v is None else str(v).encode().hex().upper() for v in r]))
        rows.append(t+'\tcount\t'+str(len(rs)))
    store_rows(c,TABLES,rows)
    return c

class AccountTests(unittest.TestCase):
    def test_scoped_exact_quotas_and_expiry(self):
        with fixture() as c:
            s=AccountState(c)
            now=dt.date(2026,12,30)
            self.assertEqual(len(s.visible_users(OWNER,now)),2)
            a=s.visible_users(AGENT,now)
            self.assertEqual([x['uuid'] for x in a],[U1])
            self.assertTrue(a[0]['active'])
            self.assertEqual(a[0]['remaining_days'],0)
            self.assertEqual(a[0]['usage_bytes'],123)
            self.assertFalse(s.visible_users(AGENT2,now)[0]['active'])
            self.assertFalse(s.visible_users(AGENT,now+dt.timedelta(days=1))[0]['active'])
            with self.assertRaises(PermissionError):s.visible_users(U1,now)
    def test_hierarchy_and_missing_owner_fail(self):
        for aa in ([ADMINS[0],[2,AGENT,'a','agent',3,0,0],[3,AGENT2,'b','agent',2,0,0]], ADMINS[:2]):
            with fixture(aa) as c,self.assertRaises(ValueError):AccountState(c)
