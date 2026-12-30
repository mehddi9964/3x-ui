import { useEffect, useState } from 'react';
import { Alert, Button, Card, Input, Space, Tag, Typography } from 'antd';
import { HttpUtil } from '@/utils';
import { useNavigate } from 'react-router';

type Result = {
  ok: boolean;
  configured?: boolean;
  services?: Record<string, string>;
  snippet?: unknown;
  verified?: boolean;
  egress_ip?: string | null;
  lanes?: {tls_verified:boolean;elapsed_ms?:number}[];
  expected_ip?: string;
  elapsed_ms?: number;
};

export default function NativeBondPage() {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [config, setConfig] = useState(false);
  const [bundle, setBundle] = useState('');
  const [snippet, setSnippet] = useState('');
  const [services, setServices] = useState<Record<string, string>>({});
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState('');
  async function act(action: string) {
    setBusy(true);
    setError('');
    try {
      const body = action === 'import' ? { action, bundle: JSON.parse(bundle) } : { action };
      const response = await HttpUtil.post<Result>('/panel/iranpro-native-bond/control', body, {
        headers: { 'X-IranPro-Bond': '1', 'Content-Type': 'application/json' },
        silent: true, timeout: 90000,
      });
      if (!response.success || !response.obj?.ok) throw Error(response.msg || 'عملیات ناموفق');
      const data = response.obj;
      if (data.configured !== undefined) setConfig(data.configured);
      if (data.services) setServices(data.services);
      if (data.snippet) setSnippet(JSON.stringify(data.snippet, null, 2));
      if (action === 'import') setBundle('');
      if (action === 'test') setResult(data);
      else if (action === 'stop' || action === 'start') setResult(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'خطای ارتباط');
      if (action === 'test') setResult(null);
    } finally { setBusy(false); }
  }
  useEffect(() => { void act('status'); }, []);
  return (
    <Space direction="vertical" size="large" style={{ width:'100%' }} dir="rtl">
      <Typography.Title level={3}>ریورس باندینگ پنل به پنل</Typography.Title>
      <Alert type="info" showIcon message="سمت ایران · دو مسیر مستقل VLESS Reverse" description="این صفحه سرویس کانکتور را مدیریت می‌کند. ساخت ورودی‌ها و اعمال قوانین مسیریابی از ابزارهای بومی ثنایی انجام می‌شود؛ مسیر کاربران فعلی خودکار تغییر نمی‌کند." />
      <Card title="۱. ساخت دو کانفیگ در ورودی‌های ثنایی">
        <p>دو ورودی اختصاصی VLESS روی پورت‌های آزاد HTTP کلودفلر (مثلاً 8080 و 2082)، با WS، security=none و VLESS Encryption فعال بسازید. برای هر ورودی یک UUID جدا و Reverse Tag تعیین کنید:</p>
        <p dir="ltr"><code>iranpro-bond-lane-0</code> · <code>iranpro-bond-lane-1</code></p>
        <p dir="ltr"><code>/bond-a</code> · <code>/bond-b</code></p>
        <p>دو لینک را از ورودی‌ها کپی و در صفحه ریورس باندینگ هیدیفای وارد کنید. سپس بسته محرمانه سمت خارج را دریافت کنید.</p>
        <Button onClick={() => navigate('/inbounds')}>مدیریت ورودی‌ها</Button>
      </Card>
      <Card title="۲. تنظیمات مسیریابی اختصاصی">
        <p>قطعه JSON زیر فقط دو ورودی SOCKS محلی و مسیرهای همین باندینگ را تعریف می‌کند. آن را با تنظیمات بومی Xray ادغام کنید، نه جایگزین کل کانفیگ. اگر 3x-ui تگ ورودی متفاوتی تولید کرد، همان تگ واقعی را در قوانین استفاده کنید. قوانین اختصاصی باید پیش از قوانین عمومی قرار گیرند.</p>
        <Space wrap><Button disabled={busy} onClick={() => void act('snippet')}>نمایش تنظیمات JSON</Button><Button onClick={() => navigate('/routing')}>مدیریت مسیریابی</Button><Button onClick={() => navigate('/outbound')}>مدیریت خروجی‌ها</Button></Space>
        {snippet && <><Input.TextArea value={snippet} readOnly rows={12} dir="ltr" style={{marginTop:12}}/><Button onClick={() => void navigator.clipboard.writeText(snippet)} style={{marginTop:8}}>کپی JSON</Button></>}
        <Alert style={{marginTop:12}} type="warning" message="هیچ قانون عمومی را تغییر ندهید. اعمال تنظیمات بومی Xray ممکن است اتصال‌های جاری را کوتاه‌مدت قطع کند." />
      </Card>
      <Card title="۳. وارد کردن بسته اتصال خارج">
        <Input.TextArea rows={4} value={bundle} onChange={(e) => setBundle(e.target.value)} placeholder="JSON دریافتی از هیدیفای" dir="ltr" autoComplete="off" spellCheck={false} disabled={busy||config} />
        <Space wrap style={{marginTop:12}}>
          <Button type="primary" disabled={busy||config||!bundle.trim()} onClick={() => void act('import')}>وارد کردن و راه‌اندازی کانکتور محلی</Button>
          <Button disabled={busy} onClick={() => void act('status')}>وضعیت</Button>
          <Button disabled={busy||!config} onClick={() => void act('start')}>شروع</Button>
          <Button danger disabled={busy||!config} onClick={() => { if(window.confirm('فقط کانکتور باندینگ متوقف شود؟')) void act('stop'); }}>توقف</Button>
        </Space>
        <div style={{marginTop:12}}>{Object.entries(services).map(([name,value]) => <Tag key={name} color={value==='active'?'green':'default'}>{name}: {value}</Tag>)}</div>
      </Card>
      <Card title="۴. تست ترافیک واقعی">
        <p>ابتدا TLS پین‌شده هر مسیر به‌صورت جداگانه تست می‌شود؛ سپس آزمون HTTPS از SOCKS محلی 19549 انجام و IP خروجی مقایسه می‌شود. موفقیت TLS هر مسیر به‌تنهایی به معنای عبور ترافیک کاربران نیست.</p>
        <Button type="primary" disabled={busy||!config} onClick={() => void act('test')}>تست اتصال</Button>
        {result?.lanes?.map((lane,i) => <Tag key={i} color={lane.tls_verified?'green':'red'}>مسیر {i+1}: {lane.tls_verified ? 'TLS OK · '+lane.elapsed_ms+' ms':'TLS failed'}</Tag>)}
        {result && <Alert style={{marginTop:12}} type={result.verified?'success':'error'} message={result.verified?'خروجی سرور خارج تأیید شد':'IP خروجی مطابق انتظار نیست'} description={<span dir="ltr">{result.egress_ip||'No response'} · expected {result.expected_ip} · {result.elapsed_ms} ms</span>}/>}
      </Card>
      {error && <Alert type="error" showIcon message={error}/>}
    </Space>
  );
}
