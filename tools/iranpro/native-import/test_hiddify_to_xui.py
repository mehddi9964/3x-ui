import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from hiddify_to_xui import convert, create_bundle
from apply_xui_import import apply,bundle,Api

OWNER='00000000-0000-4000-8000-000000000001'
AGENT='00000000-0000-4000-8000-000000000002'
U='00000000-0000-4000-8000-000000000003'
D='00000000-0000-4000-8000-000000000004'


def backup():
    return {'admin_users':[{'uuid':OWNER,'mode':'super_admin','parent_admin_uuid':OWNER},{'uuid':AGENT,'mode':'agent','parent_admin_uuid':OWNER}],
            'users':[{'uuid':U,'added_by_uuid':AGENT,'name':'fixture','deleted':False,'enable':True,'current_usage_GB':1.25,'usage_limit_GB':3,'package_days':5,'start_date':'2026-12-25','mode':'no_reset'},
                     {'uuid':D,'added_by_uuid':OWNER,'deleted':True,'enable':False}],
            'domains':[{'domain':'example.test'}],'proxies':[{'proto':'vless','enable':True}], 'proxy_templates':[], 'custom_proxies':[], 'outbounds':[], 'hconfigs':[], 'tls_store':[]}


def rendered():
    return {'inbounds':[{'tag':'in-vless','protocol':'vless','port':19001,'listen':'127.0.0.1','settings':{'decryption':'none','clients':[{'id':U,'email':'fixture-user'}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/fixture'}}}]}


class FakeAPI:
    def __init__(self):self.ib=[];self.clients=[];self.writes=0
    def call(self,m,path,data=None):
        if path=='inbounds/list':return self.ib
        if path=='clients/export':return self.clients
        self.writes+=1
        if path=='inbounds/add':
            row={**data,'id':len(self.ib)+1};self.ib.append(row);return row
        if path=='clients/import':
            rows=json.loads(data['data'])
            for i in rows:self.clients.append(i)
            return {'created':len(rows),'skipped':[]}
        raise AssertionError(path)


class ImportTests(unittest.TestCase):
    def test_native_client_conversion(self):
        c,idx,ib,r=convert(backup(),'UTC',rendered());self.assertEqual(len(c),1)
        self.assertEqual(c[0]['client']['id'],U);self.assertEqual(c[0]['client']['subId'],U)
        self.assertEqual(c[0]['client']['group'],AGENT);self.assertEqual(c[0]['client']['totalGB'],3*1024**3)
        self.assertEqual(c[0]['traffic']['down'],1342177280);self.assertEqual(idx[0]['inbound_indices'],[0]);self.assertFalse(ib[0]['enable'])
        self.assertEqual(c[0]['client']['expiryTime'],int(dt.datetime(2026,12,31,tzinfo=dt.timezone.utc).timestamp()*1000))
        self.assertEqual(r['deleted_retained_only'],1)
    def test_native_apply_and_refuse_nonempty_target(self):
        c,idx,ib,_=convert(backup(),'UTC',rendered());a=FakeAPI()
        r=apply(a,c,ib,idx);self.assertTrue(r['ok']);self.assertEqual(r['native_clients_attached'],1)
        before=a.writes
        with self.assertRaises(ValueError):apply(a,c,ib,idx)
        self.assertEqual(a.writes,before)
    def test_unmapped_and_deleted_clients_fail(self):
        for k in (D,OWNER):
            x=rendered();x['inbounds'][0]['settings']['clients'][0]['id']=k
            with self.assertRaises(ValueError):convert(backup(),'UTC',x)
    def test_backup_only_never_invents_inbounds(self):
        c,idx,ib,r=convert(backup(),'UTC');self.assertEqual(ib,[]);self.assertEqual(c[0]['inboundIds'],[]);self.assertEqual(r['clients_with_rendered_attachment'],0)
    def test_private_bundle_roundtrip(self):
        with tempfile.TemporaryDirectory() as root:
            source=Path(root)/'test.json';source.write_text(json.dumps(backup()));dest=Path(root)/'out'
            create_bundle(source,dest,'UTC');c,ib,idx=bundle(dest);self.assertEqual(c[0]['client']['id'],U)
            self.assertEqual((dest/'hiddify-original.json').read_bytes(),source.read_bytes())
            (dest/'native-clients.json').write_text('[]')
            with self.assertRaises(ValueError):bundle(dest)
    def test_reject_remote_or_hiddify_target(self):
        for url in ('http://example.test:19090/panel/api','http://127.0.0.1:9000/panel/api','http://127.0.0.1:19090/../../panel/api'):
            with self.assertRaises(ValueError):Api(url,'token')
