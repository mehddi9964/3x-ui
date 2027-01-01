import os, tempfile, subprocess, unittest, time, copy
from pathlib import Path
from unittest.mock import patch
import auto_peer as a

class Auto(unittest.TestCase):
    def test_key_validation(self):
        good='https://panel.example.com/secret/admin/iranpro-tunnel-pair/#p'+'0'*16+'.'+'1'*64
        self.assertEqual(a.safe_url(good).hostname,'panel.example.com')
        for bad in [good.replace('https:','http:'),good.replace('/secret/','/../'),good.replace('panel.example.com','localhost'),good.replace('panel.example.com','user@panel.example.com'),good.replace('/#','/?key=1#')]:
            with self.assertRaises(ValueError):a.safe_url(bad)
    def test_ranking(self):
        rows={'ws':dict(https_ok=True,successes=5,attempts=5,rtt_ms=100,download_mbps=20,upload_mbps=15),'h2':dict(https_ok=True,successes=4,attempts=5,rtt_ms=130,download_mbps=5,upload_mbps=5),'h3':dict(https_ok=False,successes=5,rtt_ms=1,download_mbps=999,upload_mbps=999)}
        self.assertEqual(a.rank(rows),['ws','h2'])
        rows['ws']['download_mbps']=None
        self.assertEqual(a.rank(rows),['h2'])
        rows['h2']['https_ok']=False
        self.assertEqual(a.rank(rows),[])
    def test_native_route_udp_only_if_verified_direct(self):
        stored={'inbound_id':'1','inbound_port':'443','inbound_tag':'in-443','relay':27800,'lane_ports':{'ws':27801},'egress':'direct'}
        with patch.object(a,'ROOT',Path('/tmp/p0000000000000001')):
            r=a.desired_route(stored,'ws',{'ws':{'udp_ok':True}})
            self.assertEqual(r['relay_port'],27801)
            self.assertTrue(r['udp'])
            self.assertFalse(a.desired_route(stored,'ws',{'ws':{'udp_ok':False}})['udp'])
            stored['egress']='core-outbound-psiphon-de'
            self.assertFalse(a.desired_route(stored,'ws',{'ws':{'udp_ok':True}})['udp'])
    def test_relay_failclosed(self):
        r=a.ChoiceRouter([27801,27802,27803]);r.order=[27801,27803,27802]
        self.assertEqual(r.available(),[])
        r.mark(27803);r.internet[27803]=True
        self.assertEqual(r.available(),[27803])
        r.live[27803]=time.monotonic()-40
        self.assertEqual(r.available(),[])
    @unittest.skipUnless(os.environ.get('XRAY_BIN'),'native core required')
    def test_generated_three_core_configs(self):
        core=Path(os.environ['XRAY_BIN']).resolve()
        with tempfile.TemporaryDirectory() as td,patch.object(a,'ROOT',Path(td)),patch.object(a,'CORE',core):
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=ir.example.com','-keyout',td+'/key.pem','-out',td+'/cert.pem'],check=True,capture_output=True)
            for index,mode in enumerate(a.MODES):
                lane=a.generate(mode,'ir.example.com',28080 if mode=='ws' else 28443,27801+index)
                old=copy.deepcopy(lane)
                old['config']['inbounds'][1]['settings']['udp']=False
                old['config']['routing']['rules'][0]['network']='tcp'
                a.upgrade_lane(mode,old)
                self.assertEqual(old,lane)
                self.assertTrue(lane['config']['inbounds'][1]['settings']['udp'])
                p=Path(td)/'config.json';a.write(p,lane['config'])
                r=subprocess.run([str(core),'run','-test','-c',str(p)],capture_output=True,text=True)
                self.assertEqual(r.returncode,0,r.stdout+r.stderr)
if __name__=='__main__':unittest.main()
