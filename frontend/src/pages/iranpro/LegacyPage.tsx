import { useState } from 'react';
import { Alert, Button, Card, Input, Layout, Space, Table, Tag, Typography } from 'antd';
import AppSidebar from '@/layouts/AppSidebar';
import { HttpUtil } from '@/utils';

interface LegacyUser {
  name: string;
  owner_name: string;
  status: string;
  current_usage_GB: number;
  usage_limit_GB: number;
  remaining_days: number;
}
interface LegacyOutbound {
  name: string;
  mode: string;
  enabled: boolean;
}
interface LegacyData {
  role: string;
  name: string;
  users: LegacyUser[];
  outbounds: LegacyOutbound[] | null;
}

export default function LegacyPage() {
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [data, setData] = useState<LegacyData | null>(null);
  const [error, setError] = useState(false);
  async function load() {
    setBusy(true);
    setData(null);
    setError(false);
    const credential = key.trim().toLowerCase();
    setKey('');
    try {
      const result = await HttpUtil.get<LegacyData>('/panel/iranpro-legacy/data', undefined, {
        headers: { 'X-IranPro-Admin-Key': credential },
        silent: true,
        timeout: 20000,
      });
      if (result.success && result.obj && Array.isArray(result.obj.users)) {
        setData(result.obj);
      } else {
        setError(true);
      }
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Layout style={{minHeight:'100vh'}}>
      <AppSidebar />
      <Layout className="content-shell">
        <Layout.Content style={{padding:24}}>
          <Space direction="vertical" size="large" style={{width:'100%'}}>
            <Typography.Title level={3}>IranPro — کاربران فعلی</Typography.Title>
            <Alert type="info" showIcon message="نمایش زنده فقط خواندنی از پنل هیدیفای؛ اشتراک‌ها و سرویس‌های اصلی تغییر نمی‌کنند." />
            <Card title="احراز هویت پنل فعلی">
              <Space wrap>
                <Input.Password value={key} disabled={busy} onChange={(e)=>setKey(e.target.value)} placeholder="کلید API ادمین هیدیفای" autoComplete="new-password" />
                <Button type="primary" loading={busy} disabled={!key.trim()} onClick={()=>void load()}>دریافت اطلاعات</Button>
                <Button disabled={busy} onClick={()=>{setKey('');setData(null);setError(false);}}>پاک کردن اطلاعات</Button>
              </Space>
              {error && <Alert type="error" showIcon message="پنل فعلی در دسترس نیست یا دسترسی رد شد." style={{marginTop:16}} />}
            </Card>
            {data && <>
              <Card title={data.name}>
                <Tag>{data.role}</Tag>
                <Typography.Text>تعداد کاربران قابل مشاهده: {data.users.length}</Typography.Text>
              </Card>
              <Card title="کاربران موجود">
                <Table<LegacyUser> dataSource={data.users} rowKey={(_,i)=>String(i)} scroll={{x:650}} pagination={{pageSize:25}} columns={[
                  {title:'نام',dataIndex:'name'},
                  {title:'مدیر',dataIndex:'owner_name'},
                  {title:'وضعیت',dataIndex:'status'},
                  {title:'مصرف (GiB)',dataIndex:'current_usage_GB'},
                  {title:'حجم (GiB)',dataIndex:'usage_limit_GB'},
                  {title:'روز باقی‌مانده',dataIndex:'remaining_days'},
                ]} />
              </Card>
              <Card title="خروجی‌های فعلی">
                <Table<LegacyOutbound> dataSource={data.outbounds ?? []} rowKey={(_,i)=>String(i)} pagination={false} columns={[
                  {title:'نام',dataIndex:'name'},
                  {title:'نوع',dataIndex:'mode'},
                  {title:'وضعیت',render:(_,r)=><Tag color={r.enabled?'green':'default'}>{r.enabled?'فعال':'غیرفعال'}</Tag>},
                ]} />
              </Card>
            </>}
          </Space>
        </Layout.Content>
      </Layout>
    </Layout>
  );
}
