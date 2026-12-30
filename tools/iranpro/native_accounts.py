"""Independent, read-only account model over the complete private staging state.

This is not a running authentication endpoint, runtime usage collector, or
subscription generator. Do not use the snapshot as a live authoritative store.
"""
import datetime as dt
import json
from uuid import UUID


def _rows(conn, table, needed):
    columns=[r[0] for r in conn.execute('SELECT name FROM columns WHERE table_name=? ORDER BY ordinal',(table,))]
    if not set(needed)<=set(columns):
        raise ValueError('incomplete_account_schema')
    indices={k:columns.index(k) for k in needed}
    for (raw,) in conn.execute('SELECT values_hex FROM records WHERE table_name=? ORDER BY ordinal',(table,)):
        data=json.loads(raw)
        if len(data)!=len(columns):
            raise ValueError('bad_row')
        yield {k:None if data[i] is None else bytes.fromhex(data[i]).decode('utf-8') for k,i in indices.items()}


def _integer(v, default=None):
    if v is None:
        if default is None: raise ValueError('missing_integer')
        return default
    n=int(v)
    if n<0: raise ValueError('negative_integer')
    return n


def _bool(v):
    if v not in ('0','1'):raise ValueError('invalid_bool')
    return v=='1'


def _uuid(v):
    if v is None or str(UUID(v))!=v:raise ValueError('invalid_uuid')
    return v


class AccountState:
    def __init__(self, conn):
        self.admins={}
        self.users={}
        self.by_uuid={}
        for row in _rows(conn,'admin_user',('id','uuid','name','mode','parent_admin_id','deleted','can_add_admin')):
            if _bool(row['deleted']):continue
            aid=_integer(row['id'])
            uid=_uuid(row['uuid'])
            if not aid or aid in self.admins or uid in self.by_uuid or row['mode'] not in ('super_admin','admin','agent'):
                raise ValueError('invalid_admin')
            parent=None if row['parent_admin_id'] is None else _integer(row['parent_admin_id'])
            self.admins[aid]={'uuid':uid,'name':row['name'],'mode':row['mode'],'parent':parent,'can_add_admin':_bool(row['can_add_admin'])}
            self.by_uuid[uid]=aid
        if sum(a['mode']=='super_admin' for a in self.admins.values())!=1:
            raise ValueError('owner_missing_or_ambiguous')
        for aid in self.admins:
            self._ancestors(aid)
        seen=set(self.by_uuid)
        for row in _rows(conn,'user',('id','uuid','name','added_by','enable','deleted','current_usage','usage_limit','package_days','start_date')):
            uid=_uuid(row['uuid'])
            rid=_integer(row['id'])
            if not rid or rid in self.users or uid in seen:
                raise ValueError('duplicate_account')
            seen.add(uid)
            if _bool(row['deleted']):continue
            owner=_integer(row['added_by'])
            if owner not in self.admins:raise ValueError('unresolved_owner')
            days=None if row['package_days'] is None else int(row['package_days'])
            start=None if row['start_date'] is None else dt.date.fromisoformat(row['start_date'])
            self.users[rid]={'uuid':uid,'name':row['name'],'owner':owner,'enable':_bool(row['enable']),
                             'usage_bytes':_integer(row['current_usage'],0),'limit_bytes':_integer(row['usage_limit'],0),
                             'package_days':days,'start_date':start}

    def _ancestors(self, aid):
        result=set()
        while aid is not None:
            if aid in result or aid not in self.admins:raise ValueError('admin_hierarchy_invalid')
            result.add(aid)
            a=self.admins[aid]
            parent=a['parent']
            if parent==aid or parent is None:
                if a['mode']!='super_admin':raise ValueError('owner_hierarchy_invalid')
                break
            if a['mode']=='super_admin':raise ValueError('owner_hierarchy_invalid')
            aid=parent
        return result

    def visible_users(self, authenticated_admin_uuid, today):
        """Caller MUST authenticate UUID before this call; never an auth endpoint."""
        aid=self.by_uuid.get(authenticated_admin_uuid)
        if aid is None:raise PermissionError('unknown_admin')
        owner=self.admins[aid]['mode']=='super_admin'
        result=[]
        for row in self.users.values():
            if not owner and aid not in self._ancestors(row['owner']):continue
            days=row['package_days']
            remaining=-1 if days is None else min(10000,days-(today-row['start_date']).days if row['start_date'] else days)
            result.append({'uuid':row['uuid'],'name':row['name'],'owner_uuid':self.admins[row['owner']]['uuid'],
                           'enable':row['enable'],'usage_bytes':row['usage_bytes'],'limit_bytes':row['limit_bytes'],
                           'remaining_days':remaining,'active':row['enable'] and row['usage_bytes']<=row['limit_bytes'] and remaining>=0})
        return result
