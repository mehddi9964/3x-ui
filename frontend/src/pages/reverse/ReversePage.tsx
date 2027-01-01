import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Card, Form, Input, Select, Space, Table, Tag, Typography, Popconfirm, message } from 'antd';
import { httpRequest } from '@/api/http-init';

type Inbound = { id: number; tag: string; port: number; remark: string };
type Lane = { mode: string; label: string; state: string; successes?: number; attempts?: number; rtt_ms?: number; download_mbps?: number; upload_mbps?: number; https_ok?: boolean; remote_running?: boolean; remote_verified?: boolean; score?: number; udp_ok?: boolean; p95_ms?: number; jitter_ms?: number; probe_failure_pct?: number; v3_score?: number; ip?: string };
type Profile = { pair_id: string; domain: string; inbound_port: string; inbound_tag: string; state: string; selected?: string; egress?: string; route_armed?: boolean; route_applied?: boolean; service_running?: boolean; remote_stop_pending?: boolean; candidates?: Lane[]; udp_enabled?: boolean; policy?: string; v3_pin?: {ip?:string;egress?:string}; v3_stats?: {active_sessions?:number;healthy_lanes?:number;udp_lanes?:number;accepted_sessions?:number;failed_sessions?:number;live_upload_mbps?:number;live_download_mbps?:number;lanes?:Record<string,{active:number;uplink:number;downlink:number}>} };
type View = { profiles: Profile[]; inbounds: Inbound[]; helper_error?: boolean; network?: {tcp_cc?:string;load_1m?:number;cpu_count?:number;memory_available_kib?:number;interfaces?:{interface:string;mtu:number}[]} };
type Fields = { domain: string; api: string; key: string; inbound_id: number };

async function request(body: Record<string, unknown>): Promise<View> {
  const res = await httpRequest('POST', '/panel/api/xray/iranproAuto', body, { headers: { 'Content-Type': 'application/json' }, timeout: 70000 });
  const payload = res.data as { success?: boolean; obj?: View | string; msg?: string };
  if (!res.ok || !payload?.success || !payload.obj) throw new Error('Reverse operation failed. Check the installed helper, pairing and ports.');
  return typeof payload.obj === 'string' ? JSON.parse(payload.obj) as View : payload.obj;
}

export default function ReversePage() {
  const [form] = Form.useForm<Fields>();
  const [view, setView] = useState<View>({ profiles: [], inbounds: [] });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const refresh = useCallback(async () => {
    try { const data=await request({ action: 'status' }); setView(data); setError(data.helper_error ? 'ارتباط با سرویس Reverse برقرار نشد؛ فهرست Inbound مستقل بارگذاری شد.' : ''); }
    catch { setError('ارتباط با سرویس Reverse برقرار نشد. نسخه و نصب سرویس را بررسی کنید.'); }
  }, []);
  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 10000);
    return () => window.clearInterval(timer);
  }, [refresh]);
  const run = async (body: Record<string, unknown>) => {
    setBusy(true);
    try { setView(await request(body)); setError(''); message.success('درخواست ثبت شد'); }
    catch { setError('عملیات انجام نشد؛ وضعیت سرویس، اتصال پنل‌ها، دامنه و پورت‌ها را بررسی کنید.'); }
    finally { setBusy(false); }
  };
  const start = async (values: Fields) => {
    if (window.location.protocol !== 'https:') { setError('برای ارسال کلید اختصاصی، پنل ثنایی را از طریق HTTPS باز کنید.'); return; }
    const api = values.api.trim();
    const link = api.includes('#') ? api : api + '#' + (values.key || '').trim();
    // Do not retain credentials in state, local storage, or any log.
    form.setFieldsValue({ api: '', key: '' });
    await run({ action: 'start', domain: values.domain.trim(), link, inbound_id: values.inbound_id });
  };
  const metric = (n?: number) => typeof n === 'number' ? n.toFixed(1) : '—';
  return (
    <Space direction="vertical" size="large" style={{ width: '100%' }}>
      <Card title="Reverse Auto V3 (آزمایشی)">
        <Typography.Paragraph>
          در Hiddify یک کلید اختصاصی Reverse برای دامنه این سرور و خروجی Direct یا سایفون موردنظر ایجاد کنید. این سرویس فقط پس از تست واقعی، مسیر Inbound منتخب را تغییر می‌دهد.
        </Typography.Paragraph>
        <Alert type="info" showIcon style={{ marginBottom: 16 }} message="پورت‌های آزمایشی باید آزاد و در دسترس باشند؛ H2/H3 به گواهی معتبر دامنه نیاز دارند و H3 بدون دسترسی UDP تأیید نمی‌شود. UDP فقط برای Direct و پس از تست واقعی فعال می‌شود؛ سایفون بدون خروجی جایگزین TCP-only است." />
        {view.network && <Space wrap style={{marginBottom:12}}><Tag>TCP CC: {view.network.tcp_cc || '—'}</Tag><Tag>Load: {view.network.load_1m ?? '—'} / {view.network.cpu_count ?? '—'} CPU</Tag><Tag>RAM آزاد: {typeof view.network.memory_available_kib==='number'?Math.round(view.network.memory_available_kib/1024)+' MiB':'—'}</Tag>{view.network.interfaces?.map(i=><Tag key={i.interface}>{i.interface} MTU {i.mtu}</Tag>)}</Space>}
        {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 16 }} />}
        <Form<Fields> form={form} layout="vertical" onFinish={start}>
          <Form.Item name="domain" label="دامنه تونل ایران" rules={[{ required: true }]}><Input dir="ltr" placeholder="ir.example.com" autoComplete="off" /></Form.Item>
          <Form.Item name="api" label="آدرس HTTPS API هیدیفای یا لینک کامل اتصال" rules={[{ required: true }]}><Input.Password dir="ltr" autoComplete="off" placeholder="https://…/admin/iranpro-tunnel-pair/" /></Form.Item>
          <Form.Item name="key" label="کلید اختصاصی اتصال (اگر لینک کامل نیست)"><Input.Password dir="ltr" autoComplete="off" placeholder="pair_id.token" /></Form.Item>
          <Form.Item name="inbound_id" label="Inbound موجود" rules={[{ required: true }]}><Select options={view.inbounds.map(i => ({ value: i.id, label: i.port + ' · ' + (i.remark || i.tag) }))} /></Form.Item>
          <Button type="primary" htmlType="submit" loading={busy}>ساخت، تست و انتخاب خودکار</Button>
        </Form>
      </Card>
      {view.profiles.map(p => (
        <Card key={p.pair_id} title={<span dir="ltr">{p.domain} · {p.inbound_port}</span>} extra={<Tag color={p.selected ? 'green' : 'orange'}>{p.state}</Tag>}>
          <Space wrap>
            <Tag color={p.route_applied ? 'green' : 'default'}>{p.route_applied ? 'Rule فعال در Xray' : p.route_armed ? 'در انتظار اعمال Rule' : 'بدون تغییر مسیر'}</Tag>
            <Tag>{p.selected ? 'مسیر منتخب: ' + p.selected.toUpperCase() : 'مسیر تأییدشده ندارد'}</Tag>
            {p.egress && <Tag>خروجی: {p.egress}</Tag>}
            <Tag color={p.udp_enabled && p.route_applied ? "green" : "default"}>{p.udp_enabled && p.route_applied ? "TCP + UDP" : "TCP-only / UDP تأیید نشده"}</Tag>
          </Space>
          <Space wrap style={{marginTop:12}}>
            <Typography.Text>سیاست مسیر:</Typography.Text>
            <Select value={p.policy || 'legacy'} disabled={busy || !p.service_running} style={{width:180}}
              options={[{value:'legacy',label:'V2 — مسیر قبلی'},{value:'auto',label:'Auto'},{value:'speed',label:'Speed'},{value:'gaming',label:'Gaming'},{value:'streaming',label:'Streaming'},{value:'stable',label:'Stable'}]}
              onChange={(policy:string)=>{if(window.confirm('تغییر سیاست ممکن است هنگام ورود/خروج از V3 اتصال‌ها را موقتاً قطع کند. ادامه؟'))void run({action:'policy',id:p.pair_id,policy})}}/>
            {p.policy && p.policy!=='legacy' && <><Tag>IP مشاهده‌شده: {p.v3_pin?.ip || 'منتظر تأیید'}</Tag><Tag>مسیر سالم: {p.v3_stats?.healthy_lanes ?? 0}</Tag><Tag>UDP واقعی: {p.v3_stats?.udp_lanes ?? 0}</Tag><Tag>اتصال فعال: {p.v3_stats?.active_sessions ?? 0}</Tag><Tag>دریافت زنده: {metric(p.v3_stats?.live_download_mbps)} Mbps</Tag><Tag>ارسال زنده: {metric(p.v3_stats?.live_upload_mbps)} Mbps</Tag><Popconfirm title="پذیرش IP خروجی جدید؟ ممکن است لوکیشن تغییر کند." onConfirm={()=>run({action:'repin',id:p.pair_id})}><Button disabled={busy}>پذیرش IP جدید</Button></Popconfirm></>}
          </Space>
          <Typography.Paragraph style={{ marginTop: 12 }}>V3 اتصال‌های جدید را فقط بین مسیرهای تأییدشده با IP مشاهده‌شده یکسان توزیع می‌کند. Speed و Streaming تعادل بار دارند؛ تغییر IP شناسایی‌شده مسیر را مسدود می‌کند. درصد خطای پروب با Packet Loss یکسان نیست.</Typography.Paragraph>
          <Table<Lane> rowKey="mode" size="small" pagination={false} scroll={{ x: 820 }} dataSource={p.candidates || []} columns={[
            { title: 'روش', dataIndex: 'label' },
            { title: 'ثنایی', dataIndex: 'state' },
            { title: 'هیدیفای', render: (_, l) => l.remote_verified ? 'تأییدشده' : l.remote_running ? 'در حال اجرا' : '—' },
            { title: 'پایداری', render: (_, l) => l.attempts ? `${l.successes || 0}/${l.attempts}` : '—' },
            { title: 'RTT ms', render: (_, l) => metric(l.rtt_ms) },
            { title: 'P95 ms', render: (_, l) => metric(l.p95_ms) },
            { title: 'Jitter ms', render: (_, l) => metric(l.jitter_ms) },
            { title: 'خطای پروب %', render: (_, l) => metric(l.probe_failure_pct) },
            { title: 'Download Mbps', render: (_, l) => metric(l.download_mbps) },
            { title: 'Upload Mbps', render: (_, l) => metric(l.upload_mbps) },
            { title: 'HTTPS', render: (_, l) => l.https_ok === undefined ? '—' : l.https_ok ? 'OK' : 'ناموفق' },
            { title: 'UDP', render: (_, l) => l.udp_ok ? 'OK' : l.udp_ok === false ? 'تأیید نشده' : '—' },
            { title: 'امتیاز', render: (_, l) => metric(p.policy && p.policy!=='legacy'?l.v3_score:l.score) },
          ]} />
          {p.remote_stop_pending && <Alert type="warning" message="توقف هیدیفای تأیید نشده است؛ اتصال را در هیدیفای لغو کنید." />}
          <Space wrap style={{ marginTop: 16 }}>
            <Button disabled={busy || !p.service_running} onClick={() => void run({ action: 'retest', id: p.pair_id })}>تست مجدد</Button>
            <Button disabled={busy || p.route_armed || !p.service_running} onClick={() => void run({ action: 'arm', id: p.pair_id })}>فعال‌سازی مجدد Rule</Button>
            <Popconfirm title="بازگشت Inbound به قوانین قبلی؟" onConfirm={() => run({ action: 'rollback', id: p.pair_id })}><Button disabled={busy || !p.route_armed}>برگشت Rule</Button></Popconfirm>
            <Button disabled={busy || p.route_armed || p.route_applied || !p.service_running} onClick={() => void run({ action: 'stop', id: p.pair_id })}>توقف</Button>
            <Popconfirm title="حذف پروفایل متوقف‌شده؟" onConfirm={() => run({ action: 'forget', id: p.pair_id })}><Button danger disabled={busy || p.service_running || p.route_applied || p.route_armed || p.remote_stop_pending}>حذف</Button></Popconfirm>
          </Space>
        </Card>
      ))}
    </Space>
  );
}

