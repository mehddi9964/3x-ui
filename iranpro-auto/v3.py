"""Opt-in Reverse V3 session selector. All payload sockets are loopback-only.

Never resolves a client destination or sends it to the Internet itself.
Each TCP connection/UDP association stays on one verified native lane.
"""
import asyncio, collections, ipaddress, math, socket, statistics, struct, time
import monitor
from peer_router import Router, read_address, EXCEPTIONS, FAILED, UNSUPPORTED

POLICIES=('legacy','auto','speed','gaming','streaming','stable')
WEIGHTS={'auto':(.5,.3,.2),'speed':(.25,.65,.1),'gaming':(.4,.1,.5),'streaming':(.45,.45,.1),'stable':(.75,.1,.15)}

def sample_stats(samples):
    good=[float(v) for v in samples if isinstance(v,(int,float)) and math.isfinite(v) and v>=0]
    changes=[abs(b-a) for a,b in zip(good,good[1:])]
    return {'probe_attempts':len(samples),'probe_successes':len(good),
            'probe_failure_pct':round(100*(len(samples)-len(good))/len(samples),1) if samples else None,
            'p95_ms':round(sorted(good)[math.ceil(.95*len(good))-1],1) if good else None,
            'jitter_ms':round(statistics.mean(changes),1) if changes else None}

def metric(row,key,default=0):
    v=row.get(key)
    return float(v) if type(v) in (int,float) and math.isfinite(v) and v>=0 else default

def rank(rows,policy,now=None):
    if policy not in WEIGHTS:raise ValueError('Invalid V3 policy')
    now=time.time() if now is None else now
    eligible={k:r for k,r in rows.items() if r.get('live') and r.get('https_ok') and r.get('remote_verified')
              and r.get('egress_matches') and 0<=now-metric(r,'remote_at',-1)<=60
              and r.get('ip') and 0<=now-metric(r,'ip_at',-1)<=100
              and metric(r,'download_mbps')>0 and metric(r,'upload_mbps')>0
              and metric(r,'successes')>=3 and metric(r,'rtt_ms',-1)>0}
    if not eligible:return []
    speed=lambda r: (metric(r,'download_mbps') if policy=='streaming' else min(metric(r,'download_mbps'),metric(r,'upload_mbps')))
    delay=lambda r: max(1,metric(r,'rtt_ms')+metric(r,'jitter_ms')+0.25*metric(r,'p95_ms'))
    top=max(speed(r) for r in eligible.values());low=min(delay(r) for r in eligible.values())
    w,b,l=WEIGHTS[policy]
    total=lambda r: (w*min(1,metric(r,'successes')/max(5,metric(r,'attempts',5)))+b*speed(r)/top+l*low/delay(r))*100
    for r in eligible.values():r['v3_score']=round(total(r),2)
    return sorted(eligible,key=lambda k:(-eligible[k]['v3_score'],delay(eligible[k]),k))

def public_ip(value):
    try:
        ip=ipaddress.ip_address(value)
        return str(ip) if ip.is_global and not ip.is_multicast else None
    except (ValueError,TypeError):return None

async def observe_ip(port):
    """Fixed HTTPS endpoint, TLS verification, no direct fallback."""
    p=await asyncio.create_subprocess_exec('/usr/bin/curl','--noproxy','','--socks5-hostname',f'127.0.0.1:{port}',
        '--connect-timeout','5','--max-time','10','--fail','--silent','--max-filesize','4096',
        'https://www.cloudflare.com/cdn-cgi/trace',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
    try:
        out,_=await asyncio.wait_for(p.communicate(),12)
        if p.returncode or len(out)>4096:return None
        ips=[line[3:] for line in out.decode('ascii','ignore').splitlines() if line.startswith('ip=')]
        return public_ip(ips[0]) if len(ips)==1 else None
    except asyncio.TimeoutError:
        p.kill();await p.wait();return None
    finally:
        if p.returncode is None:p.kill();await p.wait()

def valid_packet(data):
    if len(data)<7 or len(data)>65507 or data[:3]!=b'\0\0\0':return False
    t=data[3]
    off=10 if t==1 else 22 if t==4 else 7+data[4] if t==3 and data[4] else 65536
    return off<=len(data) and data[off-2:off]!=b'\0\0'

class SmartRouter(Router):
    def __init__(self,ports,limit=256):
        super().__init__(ports[:2],b'',None,limit=limit)
        self.ports=tuple(ports);self.order=[];self.internet={};self.policy='legacy'
        self.allowed=set();self.udp=set();self.capacities={};self.sessions=collections.Counter()
        self.bytes_up=collections.Counter();self.bytes_down=collections.Counter()
        self.failed=0;self.accepted=0;self.epoch=0;self.pin=None;self.rate_baseline=None;self.rate={'live_upload_mbps':None,'live_download_mbps':None}
    def configure(self,policy,order,allowed,udp,capacities,pin=None):
        if (policy=='legacy')!=(self.policy=='legacy') or pin!=self.pin:self.epoch+=1
        self.pin=pin
        self.policy=policy;self.order=list(order);self.allowed=set(allowed);self.udp=set(udp);self.capacities=capacities
    def available(self,udp=False):
        now=time.monotonic()
        result=[p for p in self.order if self.internet.get(p,False) and now-self.live.get(p,-1e6)<=30
                and (self.policy=='legacy' or p in self.allowed) and (not udp or p in self.udp)]
        if self.policy in ('speed','streaming'):
            # Least loaded relative to measured capacity, with bounded weights.
            scale=max((self.capacities.get(p,1) for p in result),default=1)
            result.sort(key=lambda p:((self.sessions[p]+1)/max(.15,self.capacities.get(p,1)/max(1,scale)),self.order.index(p)))
        return result
    def permits(self,port,epoch):
        return epoch==self.epoch and (self.policy=='legacy' or port in self.allowed)
    def snapshot(self):
        now=time.monotonic();up=sum(self.bytes_up.values());down=sum(self.bytes_down.values())
        if self.rate_baseline:
            t,a,b=self.rate_baseline;dt=now-t
            if dt>=2:
                self.rate={'live_upload_mbps':round((up-a)*8/dt/1e6,2),'live_download_mbps':round((down-b)*8/dt/1e6,2)}
                self.rate_baseline=(now,up,down)
        else:self.rate_baseline=(now,up,down)
        return {'active_sessions':self.active,'accepted_sessions':self.accepted,'failed_sessions':self.failed,'healthy_lanes':len(self.available()),'udp_lanes':len(self.available(True)),**self.rate,
                'lanes':{str(p):{'active':self.sessions[p],'uplink':self.bytes_up[p],'downlink':self.bytes_down[p]} for p in self.ports}}
    async def guard(self,port,epoch,udp=False):
        while self.permits(port,epoch) and (not udp or port in self.udp):await asyncio.sleep(1)
    async def connect_udp(self,port):
        r,w,reply=await self.connect(port,b'\x05\x03\x00\x01'+bytes(6))
        if reply[3]!=1 or len(reply)!=10 or reply[4:8] not in (b'\x00'*4,b'\x7f\x00\x00\x01') or reply[8:]==b'\0\0':
            await monitor.close(w);raise ValueError('Invalid local UDP endpoint')
        return r,w,struct.unpack('!H',reply[8:])[0]
    async def serve_udp(self,reader,writer,port,r,w,relay,epoch):
        loop=asyncio.get_running_loop()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as local, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as upstream:
            local.bind(('127.0.0.1',0));upstream.connect(('127.0.0.1',relay))
            local.setblocking(False);upstream.setblocking(False)
            await monitor.send(writer,b'\x05\x00\x00\x01\x7f\x00\x00\x01'+struct.pack('!H',local.getsockname()[1]))
            owner=None
            async def upload():
                nonlocal owner
                while True:
                    data,source=await asyncio.wait_for(loop.sock_recvfrom(local,65507),180)
                    if source[0]!='127.0.0.1' or (owner is not None and owner!=source) or not valid_packet(data):continue
                    owner=source
                    await loop.sock_sendall(upstream,data);self.bytes_up[port]+=len(data)
            async def download():
                while True:
                    data=await loop.sock_recv(upstream,65507)
                    if owner and valid_packet(data):
                        await loop.sock_sendto(local,data,owner);self.bytes_down[port]+=len(data)
            tasks=[asyncio.create_task(fn) for fn in (upload(),download(),reader.read(1),r.read(1),self.guard(port,epoch,True))]
            try:
                await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            finally:
                for t in tasks:t.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
    async def handle(self,reader,writer):
        if self.active>=self.limit:
            self.failed+=1;await monitor.close(writer);return
        self.active+=1;upstream=None;selected=None;epoch=self.epoch
        try:
            h=await monitor.exact(reader,2,5)
            if h[0]!=5 or not h[1]:return
            methods=await monitor.exact(reader,h[1],5)
            if 0 not in methods:await monitor.send(writer,b'\x05\xff');return
            await monitor.send(writer,b'\x05\x00')
            head=await monitor.exact(reader,4,5)
            if head[:1]!=b'\x05' or head[2]!=0 or head[1] not in (1,3):
                await monitor.send(writer,UNSUPPORTED);return
            request=head+await read_address(reader,head[3]);udp=head[1]==3
            if udp and self.policy=='legacy':await monitor.send(writer,UNSUPPORTED);return
            for port in self.available(udp):
                try:
                    if udp:r,upstream,reply=await self.connect_udp(port)
                    else:r,upstream,reply=await self.connect(port,request)
                    if not self.permits(port,epoch):
                        await monitor.close(upstream);upstream=None;continue
                    selected=port;break
                except EXCEPTIONS:self.live.pop(port,None)
            if upstream is None:
                self.failed+=1;await monitor.send(writer,FAILED);return
            self.sessions[selected]+=1;self.accepted+=1
            if udp:await self.serve_udp(reader,writer,selected,r,upstream,reply,epoch);return
            await monitor.send(writer,reply)
            async def pipe(src,dst,counter):
                while True:
                    data=await asyncio.wait_for(src.read(monitor.CHUNK),600)
                    if not data:
                        if dst.can_write_eof():dst.write_eof()
                        return
                    await monitor.send(dst,data);counter[selected]+=len(data)
            streams=asyncio.gather(pipe(reader,upstream,self.bytes_up),pipe(r,writer,self.bytes_down))
            guard=asyncio.create_task(self.guard(selected,epoch))
            try:await asyncio.wait([streams,guard],return_when=asyncio.FIRST_COMPLETED)
            finally:
                streams.cancel();guard.cancel();await asyncio.gather(streams,guard,return_exceptions=True)
        except EXCEPTIONS:self.failed+=1
        finally:
            self.active-=1
            if selected is not None:self.sessions[selected]-=1
            if upstream is not None:await monitor.close(upstream)
            await monitor.close(writer)
