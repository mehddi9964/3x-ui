#!/usr/bin/env python3
"""Apply converted clients and disabled inbounds to an EMPTY local 3x-ui instance.
Native API operations are not transactional as a group. On failure, stop and
inspect the new instance; never retry against a populated database.
This does not modify Hiddify, start VPN inbounds, or change DNS/HAProxy.
"""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import os
import re
import sys
from urllib.parse import urlsplit

LIMIT=128*1024*1024
FILES={'hiddify-original.json','native-clients.json','native-inbounds.json','native-ownership.json','domain-proxy-review.json','report.json'}


def bundle(path):
    p=Path(path)
    if not p.is_dir() or p.stat().st_mode & 0o077:raise ValueError('bundle_not_private')
    m=json.loads((p/'sha256.json').read_text())
    if set(m) not in (FILES, FILES|{'xray-original.json'}):raise ValueError('invalid_manifest')
    arr={}
    for name,digest in m.items():
        fp=p/name
        if fp.is_symlink() or not fp.is_file() or fp.stat().st_mode & 0o077 or fp.stat().st_size>LIMIT:raise ValueError('file_invalid')
        raw=fp.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError('digest_mismatch')
        if name.startswith('native-'):arr[name]=json.loads(raw)
    return arr['native-clients.json'],arr['native-inbounds.json'],arr['native-ownership.json']


class Api:
    def __init__(self,url,token):
        p=urlsplit(url)
        if p.scheme!='http' or p.hostname!='127.0.0.1' or p.port in (None,80,443,9000) or p.username or p.password or p.query or p.fragment or not re.fullmatch(r'/(?:[A-Za-z0-9_-]+/)*panel/api/?',p.path):raise ValueError('use_separate_loopback_api')
        if not token or len(token)>4096 or any(ord(x)<33 or ord(x)>126 for x in token):raise ValueError('invalid_token')
        self.port=p.port;self.base=p.path.rstrip('/')+'/';self.token=token
    def call(self,method,path,data=None):
        c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=120)
        try:
            h={'Authorization':'Bearer '+self.token,'Accept':'application/json'}
            body=None if data is None else json.dumps(data,separators=(',',':'),ensure_ascii=False).encode()
            if body is not None:h['Content-Type']='application/json'
            c.request(method,self.base+path,body=body,headers=h)
            r=c.getresponse();raw=r.read(LIMIT+1)
            if r.status!=200 or len(raw)>LIMIT:raise ValueError('native_http_error')
            v=json.loads(raw)
            if v.get('success') is not True:raise ValueError('native_api_rejected')
            return v.get('obj')
        finally:c.close()


def apply(api,clients,inbounds,ownership):
    if not isinstance(clients,list) or not isinstance(inbounds,list) or not isinstance(ownership,list):raise ValueError('bad_bundle')
    if len(clients)!=len(ownership) or not clients:raise ValueError('ownership_count')
    for c,u in zip(clients,ownership):
        if c['client']['email']!=u['email'] or c['client']['id']!=u['uuid'] or c['client']['group']!=u['owner'] or c.get('inboundIds')!=[] or any(type(i) is not int or not 0<=i<len(inbounds) for i in u['inbound_indices']):raise ValueError('invalid_ownership')
    if any(x.get('enable') is not False for x in inbounds):raise ValueError('inbounds_must_be_disabled')
    a=api.call('GET','inbounds/list');b=api.call('GET','clients/export')
    if a not in ([],None) or b not in ([],None):raise ValueError('target_must_be_empty')
    ids=[]
    for row in inbounds:
        obj=api.call('POST','inbounds/add',row)
        if not isinstance(obj,dict) or type(obj.get('id')) is not int or obj['id']<=0 or obj.get('enable') is not False or obj['id'] in ids:raise ValueError('inbound_result_unverified')
        ids.append(obj['id'])
    outgoing=[]
    for c,u in zip(clients,ownership):outgoing.append({**c,'inboundIds':[ids[i] for i in u['inbound_indices']]})
    obj=api.call('POST','clients/import',{'data':json.dumps(outgoing,separators=(',',':'))})
    if not isinstance(obj,dict) or obj.get('created')!=len(outgoing) or obj.get('skipped'):raise ValueError('native_import_incomplete')
    actual=api.call('GET','clients/export')
    if not isinstance(actual,list) or len(actual)!=len(outgoing):raise ValueError('native_count_mismatch')
    byemail={x['client'].get('email'):x for x in actual}
    for item in outgoing:
        expected=item['client'];row=byemail.get(expected['email']) or {};v=row.get('client',{})
        if not v or v.get('id')!=expected['id'] or v.get('subId')!=expected['subId'] or v.get('totalGB')!=expected['totalGB'] or v.get('expiryTime')!=expected['expiryTime'] or v.get('enable')!=expected['enable']:
            raise ValueError('native_identity_or_quota_mismatch')
        if sorted(row.get('inboundIds') or [])!=sorted(item['inboundIds']):raise ValueError('native_attachment_mismatch')
        traffic=row.get('traffic') or {}
        if int(traffic.get('up',0))+int(traffic.get('down',0))!=item['traffic']['down']:raise ValueError('native_usage_mismatch')
    return {'ok':True,'native_clients':len(actual),'disabled_inbounds':len(ids),'native_clients_attached':sum(bool(x['inboundIds']) for x in outgoing),'production_cutover_verified':False}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('bundle');p.add_argument('--api-root',required=True);p.add_argument('--apply-to-empty-instance',action='store_true',required=True)
    a=p.parse_args()
    try:r=apply(Api(a.api_root,os.environ.get('IRANPRO_XUI_TOKEN','')),*bundle(a.bundle))
    except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException):r={'ok':False,'error':'native_import_not_verified','note':'Inspect isolated target before any retry; source is untouched.'}
    print(json.dumps(r,indent=2));return 0 if r['ok'] else 1
if __name__=='__main__':sys.exit(main())
