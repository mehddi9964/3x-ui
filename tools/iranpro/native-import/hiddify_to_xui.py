#!/usr/bin/env python3
"""Convert a Hiddify JSON backup to the native 3x-ui Clients import format.

The native artifact is usable in Clients > Import, or through apply_xui_import.py.
Deleted users are retained only in the private source backup. All original records,
including admin ownership, domains, templates and keys, are retained privately.
An optional rendered Xray JSON produces disabled, native Inbound import payloads;
Hiddify templates alone do not define executable listener configuration.
"""
import argparse
import collections
import datetime as dt
import decimal
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid
from zoneinfo import ZoneInfo

MAX_BYTES=128*1024*1024
GIB=1024**3
SUPPORTED={'vless','vmess','trojan'}


def uid(v):
    if not isinstance(v,str) or str(uuid.UUID(v))!=v:raise ValueError('invalid_uuid')
    return v


def gb_bytes(v):
    d=decimal.Decimal(str(v))*GIB
    if not d.is_finite() or d<0 or d>2**63-1:raise ValueError('invalid_quota')
    return int(d.to_integral_value(rounding=decimal.ROUND_HALF_EVEN))


def expiry(u,tz):
    days=u['package_days']
    if type(days) is not int or days<0:raise ValueError('invalid_duration')
    if u.get('start_date'):
        start=dt.date.fromisoformat(u['start_date'])
        # Hiddify considers remaining_days == 0 active through that date.
        end=start+dt.timedelta(days=days+1)
        return int(dt.datetime.combine(end,dt.time.min,tzinfo=tz).timestamp()*1000)
    # Native 3x-ui's negative expiry is a deferred duration.
    return -days*86400000


def validate(data):
    sections=('users','admin_users','domains','proxies','proxy_templates','custom_proxies','outbounds','hconfigs','tls_store')
    if not isinstance(data,dict) or not all(isinstance(data.get(s),list) and all(isinstance(r,dict) for r in data[s]) for s in sections):raise ValueError('invalid_backup_sections')
    admins={}
    for a in data['admin_users']:
        k=uid(a['uuid'])
        if k in admins or a.get('mode') not in ('agent','admin','super_admin'):raise ValueError('invalid_admin')
        admins[k]=a
    if not any(a['mode']=='super_admin' for a in admins.values()):raise ValueError('missing_super_admin')
    for k in admins:
        seen=set();cur=k
        while cur is not None:
            if cur in seen or cur not in admins:raise ValueError('invalid_admin_hierarchy')
            seen.add(cur);p=admins[cur].get('parent_admin_uuid')
            if p==cur:
                if admins[cur]['mode']!='super_admin':raise ValueError('invalid_self_parent')
                break
            cur=p
    users={}
    for u in data['users']:
        k=uid(u['uuid'])
        if k in users or k in admins or u.get('added_by_uuid') not in admins or type(u.get('deleted')) is not bool or type(u.get('enable')) is not bool:
            raise ValueError('invalid_user')
        users[k]=u
    return admins,users


def render_inbounds(rendered,users):
    if not isinstance(rendered,dict) or not isinstance(rendered.get('inbounds'),list):raise ValueError('invalid_rendered_config')
    rows=[]; attachments=collections.defaultdict(list); details={}; unsupported=collections.Counter(); tags=set(); ports=set()
    for inbound in rendered['inbounds']:
        protocol=inbound.get('protocol'); s=inbound.get('settings') or {}
        if protocol not in SUPPORTED:
            unsupported['non_client_or_unsupported']+=1;continue
        clients=s.get('clients')
        if not isinstance(clients,list) or not clients:raise ValueError('missing_rendered_clients')
        tag=inbound.get('tag'); port=inbound.get('port'); listen=inbound.get('listen','')
        if not isinstance(tag,str) or not tag or tag in tags or type(port) is not int or not 1<=port<=65535 or (listen,port) in ports:raise ValueError('invalid_rendered_listener')
        tags.add(tag);ports.add((listen,port))
        # No guessing of passwords, client IDs, or routing; only exact UUID matches.
        index=len(rows)
        for c in clients:
            k=c.get('password') if protocol=='trojan' else c.get('id')
            if k not in users or users[k]['deleted']:raise ValueError('unmapped_rendered_client')
            email=c.get('email') or k
            if not isinstance(email,str) or not email or len(email)>128:raise ValueError('invalid_rendered_email')
            if k in details and details[k]['email']!=email:raise ValueError('conflicting_client_emails')
            d=details.setdefault(k,{'email':email})
            for field in ('flow','security','reverse'):
                if field in c and c[field] is not None:
                    if field in d and d[field]!=c[field]:raise ValueError('conflicting_client_settings')
                    d[field]=c[field]
            if index in attachments[k]:raise ValueError('duplicate_inbound_client')
            attachments[k].append(index)
        settings=dict(s);settings['clients']=[]
        rows.append({'remark':tag,'tag':tag,'port':port,'listen':listen,'protocol':protocol,'enable':False,
                     'settings':json.dumps(settings,separators=(',',':')),
                     'streamSettings':json.dumps(inbound.get('streamSettings') or {},separators=(',',':')),
                     'sniffing':json.dumps(inbound.get('sniffing') or {},separators=(',',':')),
                     'trafficReset':'never','expiryTime':0,'total':0,'up':0,'down':0})
    return rows,attachments,details,dict(unsupported)


def convert(data,tz,rendered=None):
    admins,users=validate(data); tz=ZoneInfo(tz); warnings=collections.Counter()
    rows,attachments,details,unsupported=render_inbounds(rendered,users) if rendered is not None else ([],{}, {},{})
    native=[]; index=[]; seen_email=set()
    for k,u in users.items():
        if u['deleted']:continue
        usage=gb_bytes(u['current_usage_GB']);cap=gb_bytes(u['usage_limit_GB']);e=expiry(u,tz)
        mode=u.get('mode','no_reset'); reset={'no_reset':'never','daily':'daily','weekly':'weekly','monthly':'monthly'}.get(mode)
        if reset is None:raise ValueError('unsupported_reset_mode')
        # Calendar schedules in 3x-ui differ from the Hiddify start-date cycle.
        if reset!='never':warnings['reset_schedule_requires_review']+=1
        enabled=u['enable']
        if cap==0 or (e==0 and not u.get('start_date')):
            enabled=False;warnings['zero_limit_or_duration_disabled']+=1
        fields=details.get(k,{})
        email=fields.get('email',k)
        if email in seen_email:raise ValueError('duplicate_native_email')
        seen_email.add(email)
        item={'client':{'id':k,'password':k,'email':email,'subId':k,'enable':enabled,
                        'totalGB':cap,'expiryTime':e,'limitIp':0,'tgId':int(u.get('telegram_id') or 0),
                        'comment':(' — '.join(str(v) for v in (u.get('name'),u.get('comment')) if v))[:1000], 'group':u['added_by_uuid'],
                        'reset':0,'trafficReset':reset,'trafficResetDay':1,
                        'security':fields.get('security','auto'),'flow':fields.get('flow','')},
              'inboundIds':[],'traffic':{'up':0,'down':usage,'resetCount':0}}
        if 'reverse' in fields:item['client']['reverse']=fields['reverse']
        native.append(item);index.append({'email':email,'uuid':k,'owner':u['added_by_uuid'],'name':u.get('name',''),
                                          'inbound_indices':attachments.get(k,[])})
    report={'ok':True,'users_total':len(users),'clients_for_native_import':len(native),'deleted_retained_only':len(users)-len(native),
            'admins':len(admins),'super_admins':sum(a['mode']=='super_admin' for a in admins.values()),
            'domains':len(data['domains']),'proxy_definitions':len(data['proxies']),'proxy_templates':len(data['proxy_templates']),
            'rendered_inbounds':len(rows),'clients_with_rendered_attachment':sum(bool(x['inbound_indices']) for x in index),
            'warnings':dict(warnings),'unconverted_rendered':unsupported,'requires_native_inbound_activation':True,'native_domains_imported':0,'native_outbounds_imported':0,
            'production_cutover_verified':False}
    return native,index,rows,report


def readfile(path):
    with open(path,'rb') as f:raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError('input_too_large')
    return raw


def create_bundle(source,dest,tz,rendered_file=None):
    raw=readfile(source);data=json.loads(raw,parse_float=decimal.Decimal)
    original_xray=readfile(rendered_file) if rendered_file else None
    rendered=json.loads(original_xray) if original_xray else None
    clients,index,rows,report=convert(data,tz,rendered)
    os.umask(0o077);dest=Path(dest);dest.mkdir(mode=0o700,exist_ok=False)
    outputs={'hiddify-original.json':raw,'native-clients.json':json.dumps(clients,ensure_ascii=False).encode(),
             'native-inbounds.json':json.dumps(rows,ensure_ascii=False).encode(),'native-ownership.json':json.dumps(index,ensure_ascii=False).encode(),
             'report.json':json.dumps(report,indent=2).encode(),
             'domain-proxy-review.json':json.dumps({k:json.loads(raw).get(k,[]) for k in ('domains','proxies','proxy_templates','custom_proxies','outbounds')},ensure_ascii=False).encode()}
    if original_xray:outputs['xray-original.json']=original_xray
    try:
        for name,content in outputs.items():
            with open(dest/name,'xb') as f:f.write(content)
        manifest={k:hashlib.sha256(v).hexdigest() for k,v in outputs.items()}
        with open(dest/'sha256.json','x') as f:json.dump(manifest,f,indent=2)
    except BaseException:
        for name in (*outputs,'sha256.json'):(dest/name).unlink(missing_ok=True)
        dest.rmdir();raise
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup');p.add_argument('new_private_directory');p.add_argument('--timezone',required=True);p.add_argument('--rendered-xray')
    a=p.parse_args()
    try:r=create_bundle(a.backup,a.new_private_directory,a.timezone,a.rendered_xray)
    except (OSError,ValueError,TypeError,KeyError,OverflowError,decimal.InvalidOperation):r={'ok':False,'error':'import_conversion_failed'}
    print(json.dumps(r,indent=2));return 0 if r['ok'] else 1

if __name__=='__main__':sys.exit(main())
