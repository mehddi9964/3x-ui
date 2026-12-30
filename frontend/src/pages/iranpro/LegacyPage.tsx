import { useState } from 'react';
import { Alert, Button, Card, Input, Layout, Modal, Select, Space, Table, Tag, Typography } from 'antd';
import AppSidebar from '@/layouts/AppSidebar';
import { HttpUtil } from '@/utils';

interface LegacyUser {
  uuid: string; name: string; owner_name: string; owner_uuid: string;
  status: string; enable: boolean; package_days: number;
  current_usage_GB: number; usage_limit_GB: number; remaining_days: number;
}
interface LegacyOutbound { id: number; name: string; mode: string; enabled: boolean; is_default: boolean; region?:string }
interface LegacyAdmin {
  uuid: string; name: string; mode: string; parent_name: string;
  can_edit: boolean; can_delete: boolean; limits: Record<string,number> | null;
}
interface AdminData { admins: LegacyAdmin[]; can_create: boolean }
interface LegacyData { role: string; name: string; users: LegacyUser[] }
interface Services {
  outbounds: LegacyOutbound[];
  bonding: {bonding_tcp_ready: boolean; metering_required: boolean; public_wss_verified: boolean; app_pair_verified:boolean; unauthenticated_denial_verified?:boolean; probe_ms?:number|null; private_wss_verified?:boolean; private_wss_configured?:boolean} | null;
}
type Fields = Record<string,string|number|boolean>;
type Edit = {action:string; id:string; fields:Fields};
const nativeBase='/panel/iranpro-legacy';
const countries='AT AU BE BG CA CH CZ DE DK EE ES FI FR GB HR HU IE IN IT JP LV NL NO PL PT RO RS SE SG SK US'.split(' ');
const inputLabel:Record<string,string>={name:'نام',usage_limit_GB:'حجم (GiB)',package_days:'مدت بسته (روز)',owner_uuid:'مالک',max_users:'سقف کاربران',max_active_users:'سقف کاربران فعال',max_total_usage_GB:'سقف ترافیک (GiB)'};
const numbers=new Set(['usage_limit_GB','package_days','max_users','max_active_users','max_total_usage_GB','max_online_users']);

export default function LegacyPage({standalone=false}:{standalone?:boolean}={}) {
  const base=standalone?'/panel/iranpro-agent':nativeBase;
  const [key,setKey]=useState('');
  const [busy,setBusy]=useState(false);
  const [data,setData]=useState<LegacyData|null>(null);
  const [admins,setAdmins]=useState<AdminData|null>(null);
  const [services,setServices]=useState<Services|null>(null);
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');
  const [password,setPassword]=useState('');
  const [createdAdminKey,setCreatedAdminKey]=useState('');
  const [edit,setEdit]=useState<Edit|null>(null);
  const [region,setRegion]=useState('DE');
  const headers=()=>({'X-IranPro-Admin-Key':key.trim().toLowerCase()});
  async function request<T>(suffix:string, payload?:unknown):Promise<{success:boolean;obj?:T|null}> {
    const headersForRequest={...headers(),'Content-Type':'application/json'};
    if(!standalone) {
      const opts={headers:headersForRequest,silent:true,timeout:35000};
      return payload===undefined?HttpUtil.get<T>(base+suffix,undefined,opts):HttpUtil.post<T>(base+suffix,payload,opts);
    }
    if(location.protocol!=='https:' && !['localhost','127.0.0.1','[::1]'].includes(location.hostname)) {
      throw new Error('HTTPS required');
    }
    const prefix=(window.X_UI_BASE_PATH||'/').replace(/\/+$/,'');
    const res=await fetch(prefix+base+suffix,{
      method:payload===undefined?'GET':'POST',headers:headersForRequest,credentials:'omit',
      cache:'no-store',redirect:'error',signal:AbortSignal.timeout(35000),
      ...(payload===undefined?{}:{body:JSON.stringify(payload)})
    });
    if(!res.ok)return {success:false};
    return await res.json() as {success:boolean;obj?:T};
  }
  async function refresh() {
    setBusy(true);setError('');setData(null);setAdmins(null);setServices(null);
    try {
      const result=await request<LegacyData>('/data');
      if(!result.success || !result.obj || !Array.isArray(result.obj.users)) {
        setError('دسترسی رد شد یا پنل هیدیفای در دسترس نیست.');return;
      }
      setData(result.obj);
      const admin=await request<AdminData>('/admins');
      if(admin.success && admin.obj) setAdmins(admin.obj);
      if(result.obj.role==='super_admin'){
        const svc=await request<Services>('/services');
        if(svc.success && svc.obj) setServices(svc.obj);
      }
    } catch {setError('خطا در دریافت اطلاعات.');}
    finally {setBusy(false);}
  }
  async function mutate(a:Edit,confirmText?:string) {
    if(confirmText && !window.confirm(confirmText)) return;
    if(busy)return;
    for(const [k,v] of Object.entries(a.fields)){
      if(numbers.has(k) && (typeof v!=='number' || !Number.isFinite(v) || v<0)){
        setError('مقدار عددی نامعتبر است.');return;
      }
    }
    setBusy(true);setError('');setNotice('');setPassword('');setCreatedAdminKey('');
    try {
      const r=await request<{password?:string;uuid?:string}>('/manage',a);
      if(!r.success){setError('عملیات رد شد یا نتیجه نامشخص است؛ پیش از تلاش مجدد اطلاعات را تازه کنید.');return;}
      setEdit(null);
      setNotice('درخواست در هیدیفای ثبت شد.');
      if(r.obj?.password)setPassword(r.obj.password);
      if(r.obj?.uuid)setCreatedAdminKey(r.obj.uuid);
      await refresh();
    } catch {setError('نتیجه نامشخص است؛ قبل از تکرار، اطلاعات را تازه کنید.');} finally {setBusy(false);}
  }
  function saveEdit(){
    if(!edit)return;
    const original=edit.action==='user.edit'?data?.users.find(r=>r.uuid===edit.id):edit.action==='admin.edit'?admins?.admins.find(r=>r.uuid===edit.id):undefined;
    const old=original?{...original,...('limits' in original?original.limits:{})} as Record<string,unknown>:null;
    const fields=Object.fromEntries(Object.entries(edit.fields).filter(([k,v])=>!old||old[k]!==v));
    if(old&&Object.keys(fields).length===0){setEdit(null);return;}
    void mutate({...edit,fields},'تغییرات ثبت شوند؟');
  }
  async function probe(id:number){
    setBusy(true);setNotice('');setError('');
    try{
      const r=await request<{status:string;latency_ms:number|null;country:string|null}>('/probe/'+id,{});
      if(r.success&&r.obj)setNotice('نتیجه تست: '+r.obj.status+' | '+(r.obj.latency_ms??'—')+' ms | '+(r.obj.country??'—'));
      else setError('تست خروجی در دسترس نیست.');
    }catch{setError('تست خروجی در دسترس نیست.');}finally{setBusy(false);}
  }

  return (
    <Layout style={{minHeight:'100vh'}}>
      {!standalone && <AppSidebar />}
      <Layout className={standalone?undefined:"content-shell"}>
        <Layout.Content style={{padding:24}}>
          <Space direction="vertical" size="large" style={{width:'100%'}}>
            <Typography.Title level={3}>IranPro — مدیریت کاربران فعلی</Typography.Title>
            <Alert type="info" showIcon message="پایگاه داده، سهمیه‌ها و لینک‌های اصلی هیدیفای حفظ می‌شوند. تغییرات فقط وقتی ارسال می‌شوند که خودتان ثبت کنید." />
            <Card title="احراز هویت پنل فعلی">
              {standalone && <Alert type="info" message="ورود مستقل با کلید API اختصاصی هیدیفای؛ دسترسی به بخش مدیریت هسته ثنایی اعطا نمی‌شود." style={{marginBottom:12}}/>}
              <Space wrap>
                <Input.Password value={key} disabled={busy||!!data} onChange={(e)=>setKey(e.target.value)} placeholder="کلید API ادمین هیدیفای" autoComplete="new-password" />
                <Button type="primary" loading={busy} disabled={!key.trim()} onClick={()=>void refresh()}>دریافت اطلاعات</Button>
                <Button disabled={busy} onClick={()=>{setKey('');setData(null);setAdmins(null);setServices(null);setPassword('');setCreatedAdminKey('');setNotice('');setError('');setEdit(null);}}>خروج از مدیریت</Button>
              </Space>
            </Card>
            {error && <Alert type="error" showIcon message={error} />}
            {notice && <Alert type="success" showIcon message={notice} />}
            {createdAdminKey && <Alert type="warning" message="کلید API اختصاصی مدیر جدید" description={<Typography.Text copyable>{createdAdminKey}</Typography.Text>} closable onClose={()=>setCreatedAdminKey('')} />}
            {password && <Alert type="warning" message="رمز جدید مدیر (فقط همین بار)" description={<Typography.Text copyable>{password}</Typography.Text>} closable onClose={()=>setPassword('')} />}
            {data && <>
              <Card title={data.name}><Tag>{data.role}</Tag> تعداد کاربران قابل مشاهده: {data.users.length}</Card>
              <Card title="کاربران موجود" extra={<Button disabled={busy} onClick={()=>setEdit({action:'user.create',id:'',fields:{name:'',usage_limit_GB:100,package_days:30,owner_uuid:''}})}>کاربر جدید</Button>}>
                <Table<LegacyUser> dataSource={data.users} rowKey="uuid" scroll={{x:940}} pagination={{pageSize:25}} columns={[
                  {title:'نام',dataIndex:'name'},
                  {title:'مدیر',dataIndex:'owner_name'},
                  {title:'وضعیت',dataIndex:'status'},
                  {title:'مصرف (GiB)',dataIndex:'current_usage_GB'},
                  {title:'حجم (GiB)',dataIndex:'usage_limit_GB'},
                  {title:'روز باقی‌مانده',dataIndex:'remaining_days'},
                  {title:'مدیریت',render:(_,r)=><Space wrap>
                    <Button disabled={busy} onClick={()=>setEdit({action:'user.edit',id:r.uuid,fields:{name:r.name,usage_limit_GB:r.usage_limit_GB,package_days:r.package_days,owner_uuid:r.owner_uuid}})}>ویرایش</Button>
                    <Button disabled={busy} onClick={()=>void mutate({action:'user.edit',id:r.uuid,fields:{enable:!r.enable}},r.enable?'کاربر غیرفعال و اتصالش قطع شود؟':'کاربر فعال شود؟')}>{r.enable?'غیرفعال':'فعال'}</Button>
                    <Button disabled={busy} onClick={()=>void mutate({action:'user.edit',id:r.uuid,fields:{reset_usage:true}},'مصرف کاربر بازنشانی شود؟')}>ریست حجم</Button>
                    <Button disabled={busy} onClick={()=>void mutate({action:'user.edit',id:r.uuid,fields:{reset_days:true}},'تاریخ شروع بسته بازنشانی شود؟')}>تمدید بسته</Button>
                    <Button danger disabled={busy} onClick={()=>void mutate({action:'user.delete',id:r.uuid,fields:{}},'حذف این کاربر اتصال و اشتراک او را غیرفعال می‌کند. مطمئن هستید؟')}>حذف</Button>
                  </Space>},
                ]} />
              </Card>
              {admins && <Card title="مدیران" extra={<Button disabled={busy||!admins.can_create} onClick={()=>setEdit({action:'admin.create',id:'',fields:{name:'',max_users:100,max_active_users:100,max_total_usage_GB:100}})}>مدیر جدید</Button>}>
                <Table<LegacyAdmin> dataSource={admins.admins} rowKey="uuid" pagination={false} scroll={{x:660}} columns={[
                  {title:'نام',dataIndex:'name'}, {title:'نقش',dataIndex:'mode'}, {title:'مالک',dataIndex:'parent_name'},
                  {title:'مدیریت',render:(_,r)=><Space wrap>
                    <Button disabled={busy||!r.can_edit} onClick={()=>setEdit({action:'admin.edit',id:r.uuid,fields:{name:r.name,...(r.limits?{max_users:r.limits.max_users,max_active_users:r.limits.max_active_users,max_total_usage_GB:r.limits.max_total_usage_GB}: {})}})}>ویرایش</Button>
                    <Button disabled={busy||!r.can_edit} onClick={()=>void mutate({action:'admin.password',id:r.uuid,fields:{}},'رمز مدیر بازنشانی شود؟')}>رمز جدید</Button>
                    <Button danger disabled={busy||!r.can_delete} onClick={()=>void mutate({action:'admin.delete',id:r.uuid,fields:{}},'حذف مدیر، زیرمدیران و انتقال کاربران به مدیر بالاتر. مطمئن هستید؟')}>حذف</Button>
                  </Space>},
                ]}/>
              </Card>}
              {data.role==='super_admin' && <Card title="Psiphon و خروجی‌ها">
                <Space wrap>
                  <Select value={region} onChange={setRegion} options={countries.map(c=>({value:c,label:c}))} style={{width:120}} />
                  <Button disabled={busy||!services} onClick={()=>void mutate({action:'psiphon.create',id:'',fields:{region}},'کشور به صورت غیرفعال ثبت شود؟ مسیر پیش‌فرض تغییر نمی‌کند.')}>افزودن کشور غیرفعال</Button>
                </Space>
                <Table<LegacyOutbound> dataSource={services?.outbounds??[]} rowKey="id" pagination={false} columns={[
                  {title:'نام',dataIndex:'name'},{title:'نوع',dataIndex:'mode'},{title:'کشور',dataIndex:'region'},
                  {title:'وضعیت',render:(_,r)=><Tag color={r.enabled?'green':'default'}>{r.enabled?'فعال':'غیرفعال'}{r.is_default?' · پیش‌فرض':''}</Tag>},
                  {title:'مدیریت',render:(_,r)=><Space wrap>
                    <Button disabled={busy||!r.enabled} onClick={()=>void probe(r.id)}>تست تأخیر</Button>
                    {r.region && !r.is_default && <><Button disabled={busy} onClick={()=>void mutate({action:'psiphon.toggle',id:String(r.id),fields:{enabled:!r.enabled}},'این تغییر ممکن است بر مسیر کاربران اثر بگذارد. برای اعمال تنظیمات هسته، از پنل اصلی اقدام کنید. ادامه؟')}>{r.enabled?'غیرفعال':'فعال'}</Button>
                    <Button danger disabled={busy||r.enabled} onClick={()=>void mutate({action:'psiphon.delete',id:String(r.id),fields:{}},'خروجی غیرفعال حذف شود؟')}>حذف</Button></>}
                  </Space>},
                ]}/>
                {!services && <Alert type="warning" message="وضعیت کامل خروجی‌ها دریافت نشد."/>}
              </Card>}
              {data.role==='super_admin' && <Card title="Bonding">
                {services?.bonding ? <Space wrap>
                  <Tag color={services.bonding.bonding_tcp_ready?'green':'default'}>TCP: {services.bonding.bonding_tcp_ready?'آماده':'آماده نیست'}</Tag>
                  <Tag color={services.bonding.metering_required?'green':'default'}>حسابداری: {services.bonding.metering_required?'محافظت‌شده':'تأیید نشده'}</Tag>
                  <Tag>WSS: {services.bonding.public_wss_verified?'تأیید شده':'تأیید نشده'}</Tag>
                  <Tag>اپ: {services.bonding.app_pair_verified?'تأیید شده':'تأیید نشده'}</Tag>
                  <Tag color={services.bonding.unauthenticated_denial_verified?'green':'default'}>رد اتصال بدون حسابداری: {services.bonding.unauthenticated_denial_verified?'تأیید شده':'تأیید نشده'}</Tag>
                  <Tag color={services.bonding.private_wss_verified?'green':'default'}>WSS خصوصی: {services.bonding.private_wss_verified?'تأیید شده':services.bonding.private_wss_configured?'تأیید نشده':'دامنه تست تنظیم نشده'}</Tag>
                  <Tag>تأخیر کنترل محلی: {services.bonding.probe_ms??'—'} ms</Tag>
                  <Button disabled={busy} onClick={()=>void refresh()}>تست مجدد بدون تغییر سرویس</Button>
                </Space>:<Alert type="warning" message="وضعیت سرویس Bonding در دسترس نیست."/>}
              </Card>}
            </>}
          </Space>
          <Modal open={!!edit} title="ثبت اطلاعات" confirmLoading={busy} onCancel={()=>setEdit(null)} onOk={saveEdit}>
            {edit && Object.entries(edit.fields).map(([field,value])=><div key={field} style={{marginBottom:12}}>
              <Typography.Text>{inputLabel[field]??field}</Typography.Text>
              {field==='owner_uuid' ? <Select style={{width:'100%'}} value={String(value)} options={[{value:'',label:'مدیر جاری'},...(admins?.admins??[]).map(a=>({value:a.uuid,label:a.name}))]} onChange={(v)=>setEdit({...edit,fields:{...edit.fields,[field]:v}})} />:
                <Input type={numbers.has(field)?'number':'text'} value={String(value)} onChange={(e)=>setEdit({...edit,fields:{...edit.fields,[field]:numbers.has(field)?Number(e.target.value):e.target.value}})}/>}
            </div>)}
          </Modal>
        </Layout.Content>
      </Layout>
    </Layout>
  );
}
