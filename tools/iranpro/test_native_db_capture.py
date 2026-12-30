import sqlite3
import unittest
from native_db_capture import schema, capture_sql, store_rows, normalize

META='''admin_user\tid\tint\tNO\t1\tInnoDB
admin_user\tsecret\tvarbinary(100)\tYES\t2\tInnoDB
domain\tid\tint\tNO\t1\tInnoDB
user\tid\tint\tNO\t1\tInnoDB
user\tquota_free_traffic\tbigint\tYES\t2\tInnoDB'''
ROWS=['admin_user\trecord\t["31","00FF09"]','admin_user\tcount\t1','domain\tcount\t0',
      'user\trecord\t["32",null]','user\trecord\t["33","3432"]','user\tcount\t2']

class CaptureTests(unittest.TestCase):
    def test_reads_transactional_tables_only(self):
        q=capture_sql(schema(META))
        self.assertIn('WITH CONSISTENT SNAPSHOT, READ ONLY',q)
        self.assertIn('HEX(CAST(`quota_free_traffic` AS BINARY))',q)
        self.assertIn('HEX(CAST(`secret` AS BINARY))',q)
        self.assertNotIn('UPDATE ',q)
    def test_exact_values_and_counts(self):
        with sqlite3.connect(':memory:') as c:
            r=store_rows(c,schema(META),ROWS)
            self.assertEqual(r,{'admin_user':1,'domain':0,'user':2})
            self.assertEqual(c.execute("SELECT values_hex FROM records WHERE table_name='admin_user'").fetchone()[0],'["31","00FF09"]')
            self.assertEqual(c.execute("SELECT values_hex FROM records WHERE table_name='user' AND ordinal=1").fetchone()[0],'["32",null]')
    def test_missing_and_wrong_counts_are_rejected(self):
        for rows in (ROWS[:-1],ROWS[:-1]+['user\tcount\t1'],ROWS+['user\trecord\t["32",null]']):
            with sqlite3.connect(':memory:') as c,self.assertRaises(ValueError):
                store_rows(c,schema(META),rows)
    def test_bad_values_are_rejected(self):
        for raw in ('[null,null]','["A",null]','["aa",null]','["31"]','["31",5]'):
            with self.assertRaises(ValueError):
                normalize(raw,schema(META)['user'])
    def test_nontransactional_and_unsafe_names(self):
        for meta in (META.replace('InnoDB','MyISAM'),META.replace('quota_free_traffic','danger`name'),META.replace('domain\tid\tint\tNO\t1\tInnoDB\n','')):
            with self.assertRaises(ValueError):
                schema(meta)
    def test_digest_independent_of_row_order(self):
        with sqlite3.connect(':memory:') as a,sqlite3.connect(':memory:') as b:
            store_rows(a,schema(META),ROWS)
            store_rows(b,schema(META),ROWS[:3]+[ROWS[4],ROWS[3],ROWS[5]])
            self.assertEqual(a.execute('SELECT * FROM table_counts ORDER BY table_name').fetchall(),b.execute('SELECT * FROM table_counts ORDER BY table_name').fetchall())
