import { useEffect, useState } from 'react';
import { Alert, Button, Card, Input, Space, Tag, Typography } from 'antd';
import { HttpUtil } from '@/utils';
import { useNavigate } from 'react-router';

type Result = {
  ok: boolean;
  configured?: boolean;
  services?: Record<string, string>;
  snippet?: unknown;
  links?: { port: number; url: string }[];
  verified?: boolean;
  egress_ip?: string | null;
  lanes?: { tls_verified: boolean; elapsed_ms?: number }[];
  expected_ip?: string;
  elapsed_ms?: number;
};

export default function NativeBondPage() {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [config, setConfig] = useState(false);
  const [bundle, setBundle] = useState('');
  const [domain, setDomain] = useState('');
  const [links, setLinks] = useState<{port: number; url: string}[]>([]);
  const [snippet, setSnippet] = useState('');
  const [services, setServices] = useState<Record<string, string>>({});
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState('');
  const running = Object.values(services).length > 0 && Object.values(services).every((v) => v === 'active');

  async function request(action: string) {
    const body = action === 'import' ? { action, bundle: JSON.parse(bundle) } : action === 'setup' ? { action, domain: domain.trim() } : { action };
    const response = await HttpUtil.post<Result>('/panel/iranpro-native-bond/control', body, {
      headers: { 'X-IranPro-Bond': '1', 'Content-Type': 'application/json' },
      silent: true, timeout: 90000,
    });
    if (!response.success || !response.obj?.ok) throw Error(response.msg || 'عملیات ناموفق');
    const data = response.obj;
    if (data.configured !== undefined) { setConfig(data.configured); setLoaded(true); }
    if (data.services) setServices(data.services);
    if (data.snippet) setSnippet(JSON.stringify(data.snippet, null, 2));
    if (data.links) setLinks(data.links);
    return data;
  }

  async function act(action: string) {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      if (action === 'import') {
        await request('import');
        setBundle('');
        setResult(await request('test'));
      } else {
        const data = await request(action);
        if (action === 'test') setResult(data);
        else if (action === 'start' || action === 'stop') setResult(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'خطای ارتباط');
      if (action === 'test' || action === 'import') setResult(null);
      if (action === 'import') { try { await request('status'); } catch { /* retain original error */ } }
    } finally { setBusy(false); }
  }

  useEffect(() => { void act('status'); }, []);
  return (
    <Space direction="vertical" size="middle" style={{ width: '100%', maxWidth: 760, margin: 'auto', display: 'flex' }} dir="rtl">
      <Typography.Title level={3}>ریورس باندینگ · سرور ایران</Typography.Title>
      <Card size="small">
        <Space wrap>
          <strong>وضعیت:</strong>
          <Tag color={result?.verified && running ? 'green' : running ? 'blue' : 'default'}>
            {!loaded ? 'نامشخص' : !running ? config ? 'متوقف' : 'تنظیم نشده' : result?.verified ? 'اتصال تأیید شد' : 'سرویس روشن؛ نیاز به تست'}
          </Tag>
          <Button size="small" disabled={busy} onClick={() => void act('status')}>به‌روزرسانی</Button>
        </Space>
        {error && <Alert style={{ marginTop: 12 }} type="error" showIcon message={error} />}
      </Card>
      <Card size="small" title="۱. ساخت خودکار دو کانفیگ">
        <p>دامنه اختصاصی کلودفلر با رکورد نارنجی و بدون هدایت HTTP به HTTPS را وارد کنید. پورت‌های آزاد به‌صورت خودکار انتخاب می‌شوند؛ WS بدون TLS و VLESS Encryption فعال است.</p>
        <Input dir="ltr" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="bond.example.com" autoComplete="off" disabled={busy} />
        <Space wrap style={{marginTop: 12}}>
          <Button type="primary" loading={busy} disabled={!domain.trim() || !loaded} onClick={() => {
            if (window.confirm('دو ورودی اختصاصی، SOCKS و قوانین باندینگ ایجاد شوند؟ اعمال Xray ممکن است وقفه کوتاهی داشته باشد. کاربران موجود به باندینگ هدایت نمی‌شوند.')) void act('setup');
          }}>ساخت کانفیگ‌ها و تنظیم خودکار</Button>
        </Space>
        {links.length > 0 && <div style={{marginTop: 12}}>
          <Alert type="success" message="ورودی‌ها و مسیریابی آماده‌اند؛ دو لینک را به هیدیفای بدهید. این نتیجه، تست WAN نیست." showIcon />
          {links.map((link,i) => <div key={link.port} style={{marginTop: 12}}>
            <Typography.Text strong>مسیر {i+1} · پورت {link.port}</Typography.Text>
            <Input.TextArea readOnly dir="ltr" autoComplete="off" spellCheck={false} rows={2} value={link.url}/>
            <Button style={{marginTop: 4}} onClick={() => void navigator.clipboard.writeText(link.url).catch(() => setError('کپی نشد؛ متن را انتخاب کنید.'))}>کپی لینک</Button>
          </div>)}
        </div>}
      </Card>
      {!config && <Card size="small" title="۲. بسته اتصال هیدیفای">
        <Input.TextArea rows={3} value={bundle} onChange={(e) => setBundle(e.target.value)} placeholder="بسته اتصال کپی‌شده از هیدیفای" dir="ltr" autoComplete="off" spellCheck={false} disabled={busy || !loaded} />
        <Space wrap style={{ marginTop: 12 }}>
          <label>یا فایل بسته: <input type="file" accept=".json,application/json" disabled={busy || !loaded} onChange={(e) => {
            const file = e.target.files?.[0];
            if (file && file.size <= 32768) void file.text().then(setBundle).catch(() => setError('خواندن فایل ناموفق بود.'));
            else if (file) setError('حجم فایل نامعتبر است.');
            e.target.value = '';
          }} /></label>
          <Button type="primary" loading={busy} disabled={!loaded || !bundle.trim()} onClick={() => void act('import')}>اتصال و تست خودکار</Button>
        </Space>
      </Card>}
      {config && <Card size="small" title="تست اتصال واقعی">
        <Space wrap>
          {!running && <Button disabled={busy} onClick={() => void act('start')}>شروع سرویس</Button>}
          <Button type="primary" loading={busy} disabled={!running} onClick={() => void act('test')}>تست اتصال</Button>
          {result?.lanes?.map((lane, i) => <Tag key={i} color={lane.tls_verified ? 'green' : 'red'}>مسیر {i + 1}: {lane.tls_verified ? lane.elapsed_ms + ' ms' : 'ناموفق'}</Tag>)}
        </Space>
        {result && running && <Alert style={{ marginTop: 12 }} type={result.verified ? 'success' : 'error'} message={result.verified ? 'IP خروجی خارج تأیید شد' : 'عبور ترافیک تأیید نشد'} description={<span dir="ltr">{result.egress_ip || 'No response'} · expected {result.expected_ip} · {result.elapsed_ms} ms</span>} />}
      </Card>}
      <details>
        <summary style={{ cursor: 'pointer' }}>تنظیمات پیشرفته و وضعیت سرویس</summary>
        <Space wrap><Button disabled={busy} onClick={() => void act('snippet')}>مشاهده JSON مسیریابی</Button><Button onClick={() => navigate('/xray#advanced')}>Xray Settings</Button></Space>
        {snippet && <Input.TextArea value={snippet} readOnly rows={8} dir="ltr" style={{marginTop: 8}}/>}
        <p>WS بیرونی بدون TLS است و ارتباط داخلی بسته احراز هویت می‌شود. تست مسیرها به معنی تغییر مسیر کاربران نیست.</p>
        {Object.entries(services).map(([name, value]) => <Tag key={name} color={value === 'active' ? 'green' : 'default'}>{name}: {value}</Tag>)}
        <Button danger disabled={busy || !Object.values(services).some((v) => v === 'active')} onClick={() => { if (window.confirm('فقط کانکتور باندینگ متوقف شود؟')) void act('stop'); }}>توقف سرویس</Button>
      </details>
    </Space>
  );
}
