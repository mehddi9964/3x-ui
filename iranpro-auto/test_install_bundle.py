"""Offline regression tests: no root, no network, no real installation."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
REPO=HERE.parent
# The file is in iranpro-auto/ in the repository.
BOOTSTRAP=REPO/'install-iranpro.sh'
if not BOOTSTRAP.exists():BOOTSTRAP=HERE/'install-iranpro.sh'
COMMIT='a'*40
TAG='iranpro-'+COMMIT

class Installer(unittest.TestCase):
    def fixture(self,root,arch,*,bad_digest=False,bad_member=False,wrong_commit=False,missing_arch=False):
        archive=root/'bundle.tar.gz'
        with tarfile.open(archive,'w:gz') as tar:
            paths=['x-ui/x-ui','x-ui/bin/xray-linux-'+arch,'x-ui/bin/geoip.dat',
                   'x-ui/bin/geosite.dat','x-ui/x-ui.sh','x-ui/x-ui.service.debian',
                   'x-ui/iranpro-auto/install.sh','x-ui/iranpro-auto/auto_peer.py',
                   'x-ui/iranpro-auto/monitor.py','x-ui/iranpro-auto/peer_router.py',
                   'x-ui/iranpro-auto/iranpro-auto-peer@.service','x-ui/COMMIT',
                   'x-ui/iranpro-installer.sh']
            if bad_member:paths.append('x-ui/../../escape')
            for path in paths:
                value=((('b'*40 if wrong_commit else COMMIT)+'\n').encode()
                       if path.endswith('/COMMIT') else b'fixture\n')
                obj=tarfile.TarInfo(path);obj.size=len(value)
                tar.addfile(obj,io.BytesIO(value))
        digest=hashlib.sha256(archive.read_bytes()).hexdigest()
        assets=[{'name':f'iranpro-xui-linux-{a}.tar.gz','state':'uploaded','digest':'sha256:'+('0'*64 if bad_digest else digest),
                 'browser_download_url':f'https://github.com/mehddi9964/3x-ui/releases/download/{TAG}/iranpro-xui-linux-{a}.tar.gz'}
                for a in ('amd64','arm64') if not (missing_arch and a!=arch)]
        release={'tag_name':TAG,'published_at':'2027-01-01T00:00:00Z','draft':False,'prerelease':False,'assets':assets}
        (root/'releases.json').write_text(json.dumps([release]))
        mock=root/'bin';mock.mkdir()
        (mock/'curl').write_text('''#!/bin/bash
set -eu
dest="${@: -1}"
url="${@: -3:1}"
case "$url" in
  https://api.github.com/*) cp "$FIXTURE/releases.json" "$dest" ;;
  https://github.com/*) cp "$FIXTURE/bundle.tar.gz" "$dest" ;;
  *) exit 99 ;;
esac
''')
        (mock/'uname').write_text('#!/bin/bash\necho '+('x86_64' if arch=='amd64' else 'aarch64')+'\n')
        for p in mock.iterdir():p.chmod(0o755)
        return dict(os.environ,PATH=str(mock)+':'+os.environ['PATH'],FIXTURE=str(root))

    def test_select_both_architectures(self):
        for arch in ('amd64','arm64'):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as td:
                env=self.fixture(Path(td),arch)
                r=subprocess.run(['bash',str(BOOTSTRAP),'--check-only'],env=env,capture_output=True,text=True)
                self.assertEqual(r.returncode,0,r.stdout+r.stderr)
                self.assertIn(f'({arch})',r.stdout)
                self.assertIn('IRANPRO BUNDLE VERIFIED',r.stdout)

    def test_reject_bad_bundles(self):
        for bad in ('bad_digest','bad_member','wrong_commit','missing_arch'):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as td:
                env=self.fixture(Path(td),'amd64',**{bad:True})
                r=subprocess.run(['bash',str(BOOTSTRAP),'--check-only'],env=env,capture_output=True,text=True)
                self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
                self.assertNotIn('IRANPRO BUNDLE VERIFIED',r.stdout)

    def test_generated_script(self):
        from prepare_installer import prepare
        source=REPO/'install.sh'
        if not source.exists():source=HERE/'upstream-install.sh'
        candidate=prepare(source.read_text())
        self.assertIn('bash "$xui_folder/iranpro-auto/install.sh" "$xui_folder/bin/xray-linux-$(arch)"',candidate)
        self.assertNotIn('https://github.com/MHSanaei/3x-ui/releases/download/${tag_version}/x-ui-linux-',candidate)
        subprocess.run(['bash','-n'],input=candidate,text=True,check=True)
        with self.assertRaises(ValueError):prepare('invalid upstream source')

if __name__=='__main__':unittest.main()
