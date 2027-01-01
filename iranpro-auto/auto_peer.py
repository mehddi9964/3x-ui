#!/usr/bin/env python3
"""3x-ui automatic native Reverse, independent of the production Xray/DB.
Controller input is bounded JSON via stdin. Only dedicated loopback SOCKS is
published to the local panel; no existing user traffic is modified.
"""
import asyncio, collections, contextlib, copy, fcntl, http.client, ipaddress, json, os, re, secrets, signal, socket, ssl, statistics, struct, subprocess, sys, tempfile, time, uuid
from pathlib import Path
from urllib.parse import urlsplit, urlencode
import monitor
import v3
import network_v3
from peer_router import Router

BASE=Path('/etc/iranpro-auto-peer')
ROOT=BASE
ID=re.compile(r'p[a-f0-9]{16}\Z')
LIB=Path('/usr/local/libexec/iranpro-auto-peer')
CORE=LIB/'xray'
def service(i):return 'iranpro-auto-peer@'+i+'.service'
MODES={'ws':('ws','http/1.1','WS'),'h2':('xhttp','h2','XHTTP/2'),'h3':('xhttp','h3','XHTTP/3')}
TOKEN=re.compile(r'p[a-f0-9]{16}\.[a-f0-9]{64}\Z')
HOST=re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
monitor.SPEED_BYTES=8*1024*1024

def write(path, obj):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(json.dumps(obj,ensure_ascii=True).encode()); name=f.name
    try:os.chmod(name,0o600);os.replace(name,path)
    finally:Path(name).unlink(missing_ok=True)
def read(path):return json.loads(path.read_text())
def ctl(*args):return subprocess.run(['/usr/bin/systemctl','--no-pager',*args],timeout=45,capture_output=True,check=True,text=True).stdout.strip()
def safe_url(link):
    if not isinstance(link,str) or not 1<=len(link)<=2048:raise ValueError('Invalid pairing URL')
    u=urlsplit(link)
    if u.scheme!='https' or not u.hostname or not HOST.fullmatch(u.hostname) or u.username or u.password or u.query or not re.fullmatch(r'/[^/]{1,200}/admin/iranpro-tunnel-pair/',u.path) or not TOKEN.fullmatch(u.fragment):raise ValueError('Paste the dedicated HTTPS pairing link, not a master API key')
    if any(x in u.path for x in ('..','%','\\')) or u.port is not None and not 1024<=u.port<=65535 and u.port!=443:raise ValueError('Invalid pairing URL')
    return u

def public_addresses(host,port):
    addrs=list(dict.fromkeys(a[4][0] for a in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)))
    if not addrs or any(not ipaddress.ip_address(a).is_global or ipaddress.ip_address(a).is_multicast for a in addrs):raise ValueError('Pairing API must resolve only to public addresses')
    return addrs

class PublicHTTPS(http.client.HTTPSConnection):
    def connect(self):
        # Validate and pin the resolved dial address, but verify TLS for hostname.
        last=None
        for addr in public_addresses(self.host,self.port):
            sock=None
            try:
                sock=socket.create_connection((addr,self.port),timeout=min(10,self.timeout))
                sock.settimeout(self.timeout)
                self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
                return
            except OSError as e:
                last=e
                if sock:sock.close()
        raise last or OSError('API unavailable')

def call(api_link,op,_timeout=None,**fields):
    u=safe_url(api_link);i,token=u.fragment.split('.')
    c=PublicHTTPS(u.hostname,u.port or 443,context=ssl.create_default_context(),timeout=_timeout or (170 if op in ('register','stop') else 20))
    try:
        c.request('POST',u.path,json.dumps({'pair_id':i,'op':op,**fields}),{'Content-Type':'application/json','X-IranPro-Pair':token,'User-Agent':'IranPro-Peer/1','Accept':'application/json'})
        r=c.getresponse();raw=r.read(65537)
        if r.status!=200 or len(raw)>65536:raise ValueError('Hiddify pairing API rejected or unavailable')
        data=json.loads(raw)
        if not isinstance(data,dict) or data.get('ok') is not True:raise ValueError('Hiddify pairing API rejected the operation')
        return data
    finally:c.close()

def public_status():
    try:return read(ROOT/'status.json')
    except (OSError,ValueError):return {'state':'not_configured','candidates':[],'selected':None,'relay_port':None}

def free_port(used):
    for p in range(27800,28000):
        if p in used:continue
        try:
            with socket.socket() as s:s.bind(('127.0.0.1',p))
        except OSError:continue
        used.add(p);return p
    raise ValueError('No free loopback SOCKS port')

def cert_ready():
    # Remote peer must verify the certificate through the normal public CA
    # bundle; no allowInsecure, and no trusting arbitrary reported certs.
    return (ROOT/'cert.pem').is_file() and (ROOT/'key.pem').is_file()
def copy_tls(cert,key):
    if not cert or not key:
        for name in ('cert.pem','key.pem'):(ROOT/name).unlink(missing_ok=True)
        return False
    try:
        c=Path(cert).read_bytes();k=Path(key).read_bytes()
        if len(c)>65536 or len(k)>65536:raise ValueError('Certificate too large')
        for name,data in [('cert.pem',c),('key.pem',k)]:
            f=ROOT/name;f.write_bytes(data);f.chmod(0o600)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(ROOT/'cert.pem',ROOT/'key.pem');return True
    except (OSError,ValueError,ssl.SSLError):
        for name in ('cert.pem','key.pem'):(ROOT/name).unlink(missing_ok=True)
        return False

def generate(mode,host,port,proxy):
    r=subprocess.run([str(CORE),'vlessenc'],capture_output=True,text=True,timeout=10,check=True).stdout
    enc=re.search(r'"encryption":\s*"([^"]+)"',r);dec=re.search(r'"decryption":\s*"([^"]+)"',r)
    if not enc or not dec:raise ValueError('Core does not support VLESS encryption')
    uid=str(uuid.uuid4());path='/ip-'+secrets.token_hex(12);network,alpn,_=MODES[mode]
    stream={'network':network,'security':'none' if mode=='ws' else 'tls',network+'Settings':{'path':path,'host':host}}
    q={'type':network,'security':stream['security'],'path':path,'host':host,'encryption':enc.group(1)}
    if mode!='ws':
        stream['tlsSettings']={'alpn':[alpn],'certificates':[{'certificateFile':str(ROOT/'cert.pem'),'keyFile':str(ROOT/'key.pem')}]}
        stream['xhttpSettings']['mode']='stream-one';q.update(sni=host,alpn=alpn,mode='stream-one')
    tag='reverse-'+mode
    c={'log':{'loglevel':'warning'},'inbounds':[{'tag':'portal','listen':'0.0.0.0','port':port,'protocol':'vless','settings':{'clients':[{'id':uid,'reverse':{'tag':tag}}],'decryption':dec.group(1)},'streamSettings':stream},{'tag':'probe','listen':'127.0.0.1','port':proxy,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],'outbounds':[{'tag':'deny','protocol':'blackhole'}],'routing':{'rules':[{'type':'field','inboundTag':['probe'],'network':'tcp,udp','outboundTag':tag}]}}
    link='vless://'+uid+'@'+host+':'+str(port)+'?'+urlencode(q)
    return {'link':link,'proxy':proxy,'config':c,'port':port}

def upgrade_lane(mode,lane):
    # Portal identity, ML-KEM key, transport and link stay byte-for-byte unchanged.
    c=lane['config'];ins=[i for i in c['inbounds'] if i.get('tag')=='probe' and i.get('protocol')=='socks' and i.get('listen')=='127.0.0.1' and i.get('port')==lane['proxy']]
    rules=[r for r in c['routing']['rules'] if r.get('inboundTag')==['probe'] and r.get('outboundTag')=='reverse-'+mode]
    if len(ins)!=1 or len(rules)!=1:raise ValueError('Invalid native lane config')
    ins[0]['settings']['udp']=True;rules[0]['network']='tcp,udp'

def prepare(opts,stored):
    if opts.get('id')!=safe_url(stored['link']).fragment.split('.')[0] or not HOST.fullmatch(opts.get('host','')):raise ValueError('Invalid pairing identity')
    if opts.get('host')!=stored['domain'] or opts.get('revoked') or any(type(opts.get(p)) is not int or not 1024<=opts[p]<=65535 for p in ('ws_port','tls_port')) or opts['ws_port']==opts['tls_port']:raise ValueError('Invalid pairing ports')
    used={opts['ws_port'],opts['tls_port'],stored['relay'],*(v['proxy'] for v in stored.get('lanes',{}).values())}
    for f in BASE.glob('p*/pair.json'):
        if f.parent==ROOT:continue
        other=read(f);used.add(other['relay']);used.update(other['lane_ports'].values())
    if {opts['ws_port'],opts['tls_port']} & {stored['relay'],*stored['lane_ports'].values()}:raise ValueError('Portal collides with loopback reservation')
    
    lanes=stored.setdefault('lanes',{})
    for mode in MODES:
        if mode!='ws' and not cert_ready():continue
        if mode not in lanes:lanes[mode]=generate(mode,opts['host'],opts['ws_port' if mode=='ws' else 'tls_port'],stored['lane_ports'][mode])
        upgrade_lane(mode,lanes[mode])
    write(ROOT/'pair.json',stored)
    return lanes

def launch(mode,lane):
    file=ROOT/(mode+'.json');write(file,lane['config'])
    result=subprocess.run([str(CORE),'run','-test','-c',str(file)],capture_output=True,timeout=12)
    if result.returncode:raise ValueError('Xray rejected candidate')
    return subprocess.Popen([str(CORE),'run','-c',str(file)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def stop_process(p):
    if p.poll() is not None:return
    p.terminate()
    try:p.wait(timeout=3)
    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)

async def web_ok(port):
    # This is a fixed, authenticated HTTPS request through the selected lane,
    # including remote name resolution. No arbitrary test target or direct fallback.
    p=await asyncio.create_subprocess_exec('/usr/bin/curl','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),'--connect-timeout','6','--max-time','12','-sS','-o','/dev/null','-w','%{http_code}','https://www.google.com/generate_204',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
    try:out,_=await asyncio.wait_for(p.communicate(),14);return p.returncode==0 and out.strip()==b'204'
    except asyncio.TimeoutError:p.kill();await p.wait();return False

def exact(sock,n):
    result=b''
    while len(result)<n:
        chunk=sock.recv(n-len(result))
        if not chunk:raise OSError('SOCKS connection closed')
        result+=chunk
    return result

def stun_probe(port,host,dport):
    # Fixed public STUN destinations only; the TCP control and UDP socket
    # connect exclusively to this native loopback SOCKS listener.
    with socket.create_connection(('127.0.0.1',port),timeout=4) as s:
        s.sendall(b'\x05\x01\x00')
        if exact(s,2)!=b'\x05\x00':return False
        s.sendall(b'\x05\x03\x00\x01'+bytes(6))
        h=exact(s,4)
        if h[:3]!=b'\x05\x00\x00':return False
        if h[3]==1:addr=socket.inet_ntoa(exact(s,4))
        elif h[3]==3:addr=exact(s,exact(s,1)[0]).decode('ascii')
        else:return False
        relay=int.from_bytes(exact(s,2),'big')
        if addr not in ('127.0.0.1','0.0.0.0','localhost') or not relay:return False
        tx=os.urandom(12);host=host.encode('ascii')
        packet=b'\x00\x00\x00\x03'+bytes([len(host)])+host+struct.pack('!HHHI',dport,1,0,0x2112A442)+tx
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
            u.settimeout(4);u.connect(('127.0.0.1',relay));u.send(packet);reply=u.recv(4096)
        if reply[:3]!=bytes(3) or len(reply)<4:return False
        offset={1:10,4:22}.get(reply[3])
        if reply[3]==3 and len(reply)>=5:offset=7+reply[4]
        if offset is None or len(reply)<offset+20:return False
        msg=reply[offset:];kind,length,cookie=struct.unpack('!HHI',msg[:8])
        return kind==0x0101 and cookie==0x2112A442 and msg[8:20]==tx and len(msg)==20+length

def udp_ok(port):
    for host,dport in (('stun.l.google.com',19302),('stun.cloudflare.com',3478)):
        try:
            if not stun_probe(port,host,dport):return False
        except (OSError,ValueError,struct.error):return False
    return True

def desired_route(stored,mode,metrics):
    return {'id':ROOT.name,'inbound_id':int(stored['inbound_id']),'inbound_tag':stored['inbound_tag'],'inbound_port':int(stored['inbound_port']),'relay_port':stored['lane_ports'][mode],'udp':stored.get('egress')=='direct' and metrics[mode].get('udp_ok') is True}

def rank(metrics):
    for row in metrics.values():row.pop('score',None)
    eligible=[(name,x) for name,x in metrics.items() if x.get('https_ok') and x.get('successes',0)>=3 and x.get('rtt_ms') is not None and (x.get('download_mbps') or 0)>0 and (x.get('upload_mbps') or 0)>0]
    if not eligible:return []
    best_speed=max((min(float(x.get('download_mbps') or 0),float(x.get('upload_mbps') or 0)) for _,x in eligible),default=0)
    best_rtt=max(1,min(x['rtt_ms'] for _,x in eligible))
    for name,x in eligible:
        speed=min(float(x.get('download_mbps') or 0),float(x.get('upload_mbps') or 0))
        # Reliability is the largest individual term, symmetrical throughput
        # and median latency are normalized against candidates actually measured.
        x['score']=round(100*(.50*x['successes']/max(5,x.get('attempts',5))+.30*(speed/best_speed if best_speed else 0)+.20*best_rtt/max(1,x['rtt_ms'])),2)
    return [name for name,_ in sorted(eligible,key=lambda z:(-z[1]['score'],z[1]['rtt_ms'],z[0]))]

class ChoiceRouter(v3.SmartRouter):
    pass

def policy():
    if not (ROOT/'policy.json').exists():return 'legacy'
    mode=read(ROOT/'policy.json').get('policy')
    if mode not in v3.POLICIES:raise ValueError('Invalid V3 policy')
    return mode

def pinned_ip():
    try:return read(ROOT/'v3-pin.json')
    except FileNotFoundError:return None


async def agent():
    stored=read(ROOT/'pair.json');link=stored['link'];selected_policy=policy();pin=pinned_ip();metrics={k:{'mode':k,'label':v[2],'state':'pending'} for k,v in MODES.items()};procs={};peers={};histories={};router=None;server=None;tasks=[]
    def status(state,selected=None):
        write(ROOT/'status.json',{'state':state,'policy':selected_policy,'v3_pin':pin if selected_policy!='legacy' else None,'v3_stats':router.snapshot() if router else {},'pair_id':safe_url(link).fragment.split('.')[0], 'domain':stored['domain'],'inbound_id':stored['inbound_id'],'inbound_tag':stored['inbound_tag'],'inbound_port':stored['inbound_port'],'egress':stored.get('egress'),'candidates':list(metrics.values()),'selected':selected,'relay_port':stored['lane_ports'].get(selected,stored['relay']),'udp_enabled':bool(selected and stored.get('egress')=='direct' and metrics[selected].get('udp_ok')),'route_armed':(ROOT/'route.json').exists(),'updated_at':time.time()})
    status('connecting')
    try:
        opts=(await asyncio.to_thread(call,link,'info'))['pair'];stored['egress']=opts.get('egress');lanes=prepare(opts,stored)
        for mode in MODES:
            row=metrics[mode]
            if mode not in lanes or mode!='ws' and not cert_ready():row['state']='skipped: no TLS certificate';continue
            lane=lanes[mode];row['state']='provisioning';status('provisioning')
            try:
                p=launch(mode,lane);procs[mode]=p;await asyncio.sleep(.8)
                if p.poll() is not None:raise ValueError('Portal listener unavailable')
                peer=(await asyncio.to_thread(call,link,'register',mode=mode,link=lane['link']))['peer_package']
                token=bytes.fromhex(peer['token']);ctx=ssl.create_default_context(cadata=peer['certificate'])
                if len(token)!=32:raise ValueError('Invalid peer package')
                peers[mode]=(token,ctx,lane['proxy']);row['state']='testing'
            except (OSError,ValueError,KeyError,ssl.SSLError,subprocess.SubprocessError,http.client.HTTPException):
                row['state']='unavailable: portal or pairing';
                if mode in procs:stop_process(procs.pop(mode))
        if not peers:status('no_candidate');raise RuntimeError('No portal started')
        router=ChoiceRouter([v[2] for v in peers.values()]);status('testing')
        async def test(mode):
            token,ctx,port=peers[mode];row=metrics[mode];samples=[];attempts=[]
            for _ in range(5):
                try:samples.append(await asyncio.wait_for(monitor.probe(token,ctx,port),14));attempts.append(samples[-1]);router.mark(port)
                except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):attempts.append(None)
                await asyncio.sleep(.3)
            row.update(successes=len(samples),attempts=5,rtt_ms=round(statistics.median(samples),1) if samples else None,live=bool(samples),**v3.sample_stats(attempts));histories[mode]=attempts
            row['https_ok']=await web_ok(port) if samples else False
            router.internet[port]=row['https_ok']
            row['udp_ok']=stored.get('egress')=='direct' and row['https_ok'] and await asyncio.to_thread(udp_ok,port)
            if samples and row['https_ok']:
                try:
                    await asyncio.to_thread(call,link,'speed',mode=mode)
                    await asyncio.wait_for(monitor.probe(token,ctx,port,on_ready=lambda:router.mark(port)),65);router.mark(port)
                except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError,http.client.HTTPException):pass
            row['state']='tested' if samples else ('UDP/H3 not verified' if mode=='h3' else 'unreachable')
        # Sequential throughput tests avoid each candidate saturating the same
        # egress at the same time. Initial scores are bounded by real samples.
        for mode in peers:
            await test(mode);status('testing')
        async def fetch_remote():
            try:
                remote=await asyncio.to_thread(call,link,'status')
                pair=remote.get('pair') or (await asyncio.to_thread(call,link,'info'))['pair']
                egress=pair['egress']
                if pair.get('revoked') or pair['id']!=ROOT.name:
                    for row in metrics.values():row.update(remote_verified=False,egress_matches=False)
                    return
                if stored.get('egress')!=egress:
                    stored['egress']=egress;write(ROOT/'pair.json',stored)
                    for n in peers:
                        metrics[n].update(udp_ok=False,https_ok=False)
                        router.internet[peers[n][2]]=False
                for p in remote['profiles']:
                    speed=p.get('speed') or {};row=metrics.get(p.get('mode'))
                    if row:
                        row['remote_running']=p.get('running',False);row['remote_verified']=p.get('healthy',False);row['remote_at']=time.time()
                        row['egress_matches']=p.get('egress_mode')==egress and p.get('egress')==egress
                        if not row['egress_matches']:row['udp_ok']=False
                        if speed and time.time()-speed.get('at',0)<300:
                            if speed.get('at')!=row.get('speed_at'):
                                row['speed_history']=(row.get('speed_history',[])+[{k:speed.get(k) for k in ('download_mbps','upload_mbps','at')}])[-12:]
                            row.update(download_mbps=speed.get('download_mbps'),upload_mbps=speed.get('upload_mbps'),speed_at=speed.get('at'))
            except (OSError,ValueError,KeyError,http.client.HTTPException):pass
        await fetch_remote()
        order=rank({n:metrics[n] for n in peers if metrics[n].get('egress_matches')});router.order=[peers[n][2] for n in order]
        server=await asyncio.start_server(router.handle,'127.0.0.1',stored['relay'],limit=monitor.CHUNK)
        async def watch(mode):
            token,ctx,port=peers[mode];row=metrics[mode];last_web=0;last_egress=stored.get('egress');udp_failures=0;history=collections.deque(histories[mode],maxlen=30)
            while True:
                if mode in speed_busy:
                    await asyncio.sleep(3);continue
                if procs[mode].poll() is not None:
                    try:procs[mode]=launch(mode,lanes[mode]);await asyncio.sleep(1)
                    except (OSError,ValueError,subprocess.SubprocessError):router.live.pop(port,None);row['live']=False;await asyncio.sleep(20);continue
                try:
                    rtt=await asyncio.wait_for(monitor.probe(token,ctx,port),14);router.mark(port);history.append(rtt);row['live']=True
                except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):router.live.pop(port,None);row['live']=False;history.append(None)
                recent=list(history)[-5:];good=[v for v in recent if v is not None]
                row.update(successes=len(good),attempts=5,rtt_ms=round(statistics.median(good),1) if good else None,**v3.sample_stats(list(history)),rtt_history=list(history))
                if stored.get('egress')!=last_egress:
                    last_web=0;last_egress=stored.get('egress');udp_failures=0
                if time.monotonic()-last_web>=60 and row['live']:
                    row['https_ok']=await web_ok(port);router.internet[port]=row['https_ok'];last_web=time.monotonic()
                    if last_egress=='direct' and row.get('egress_matches') and row['https_ok']:
                        good=await asyncio.to_thread(udp_ok,port)
                        udp_failures=0 if good else udp_failures+1
                        if last_egress==stored.get('egress') and (good or udp_failures>=2):row['udp_ok']=good
                    else:row['udp_ok']=False
                if not row['live']:router.internet[port]=False;last_web=0
                if selected_policy!='legacy' and row.get('https_ok') and row.get('live') and time.time()-row.get('ip_at',0)>=60:
                    try:observed=await v3.observe_ip(port)
                    except OSError:observed=None
                    row.update(ip=observed,ip_at=time.time() if observed else 0)
                await asyncio.sleep(10)
        async def publish():
            nonlocal selected_policy,pin
            current=None
            while True:
                selected_policy=policy()
                # Legacy remains the default. V3 is explicitly enabled per pair.
                if selected_policy=='legacy':
                    order=rank({n:metrics[n] for n in peers if metrics[n].get('egress_matches')})
                    if stored.get('egress')=='direct':order.sort(key=lambda n:not metrics[n].get('udp_ok',False))
                    if current in order and order and current!=order[0] and metrics[order[0]].get('udp_ok',False)==metrics[current].get('udp_ok',False) and metrics[order[0]]['score']<metrics[current]['score']*1.15:
                        if peers[current][2] in router.available():order.remove(current);order.insert(0,current)
                    router.configure('legacy',[peers[n][2] for n in order],[],[],{})
                else:
                    order=v3.rank({n:metrics[n] for n in peers},selected_policy)
                    # A pin is persisted across restarts. Never accept a newly
                    # observed exit automatically after the first enrollment.
                    pin=pinned_ip()
                    if pin is None and order:
                        preferred=current if current in order else order[0]
                        # On migration, pin the previous native route first;
                        # never enroll a different exit just because its probe
                        # finished earlier. An explicit rollback remains possible.
                        try:old_port=read(ROOT/'route.json')['relay_port']
                        except FileNotFoundError:old_port=None
                        prior=next((n for n in peers if peers[n][2]==old_port),None)
                        if prior is not None and prior not in order:
                            router.configure(selected_policy,[],[],[],{})
                            status('waiting_for_existing_exit');await asyncio.sleep(3);continue
                        if prior is not None:preferred=prior
                        candidate={'egress':stored.get('egress'),'ip':metrics[preferred]['ip']}
                        with open(BASE/'control.lock','a') as f:
                            try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                            except BlockingIOError:pass
                            else:
                                pin=pinned_ip()
                                if pin is None:write(ROOT/'v3-pin.json',candidate);pin=candidate
                    allowed=[]
                    if pin and pin.get('egress')==stored.get('egress') and v3.public_ip(pin.get('ip')):
                        now=time.time()
                        allowed=[n for n in peers if metrics[n].get('ip')==pin['ip'] and 0<=now-metrics[n].get('ip_at',0)<=100 and metrics[n].get('egress_matches') and metrics[n].get('remote_verified') and 0<=now-metrics[n].get('remote_at',0)<=60]
                    order=[n for n in order if n in allowed]
                    if stored.get('egress')=='direct':order.sort(key=lambda n:not metrics[n].get('udp_ok',False))
                    if selected_policy not in ('speed','streaming') and current in order and order and current!=order[0] and metrics[order[0]]['v3_score']<metrics[current]['v3_score']*1.15 and peers[current][2] in router.available():
                        order.remove(current);order.insert(0,current)
                    udp=[peers[n][2] for n in order if stored.get('egress')=='direct' and metrics[n].get('udp_ok')]
                    capacities={peers[n][2]:max(1,v3.metric(metrics[n],'download_mbps') if selected_policy=='streaming' else min(v3.metric(metrics[n],'download_mbps'),v3.metric(metrics[n],'upload_mbps'))) for n in order}
                    router.configure(selected_policy,[peers[n][2] for n in order],[peers[n][2] for n in allowed],udp,capacities,(pin.get('egress'),pin.get('ip')) if pin else None)
                active=router.available()
                current=next((n for n in order if peers[n][2]==active[0]),None) if active else None
                if current:
                    with open(BASE/'control.lock','a') as f:
                        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        except BlockingIOError:pass
                        else:
                            if not (ROOT/'disarmed').exists():
                                route=ROOT/'route.json';desired=desired_route(stored,current,metrics)
                                if selected_policy!='legacy':
                                    desired['relay_port']=stored['relay']
                                    # Stable route: the relay rejects UDP if no
                                    # verified Direct lane remains; no Xray reload
                                    # merely for a lane or health change.
                                    desired['udp']=stored.get('egress')=='direct' and (bool(router.available(True)) or (route.exists() and read(route).get('relay_port')==stored['relay'] and read(route).get('udp') is True))
                                if not route.exists() or read(route)!=desired:write(route,desired)
                status('connected' if current else 'no_verified_route',current);await asyncio.sleep(3)
        speed_busy=set()
        async def periodic():
            last_speed=time.monotonic();retry_left={mode:2 for mode in peers}
            while True:
                await asyncio.sleep(15)
                marker=ROOT/'retest'
                manual=marker.exists()
                # Health probes are cheap. Speed consumes 16 MiB per lane,
                # so only manual requests or two bounded recovery attempts
                # for a lane that never produced a valid measurement.
                retry=[n for n in peers if retry_left[n]>0 and not metrics[n].get('speed_at')]
                auto=selected_policy!='legacy' and router.active==0 and time.monotonic()-last_speed>=1800
                if manual or auto or (retry and time.monotonic()-last_speed>=300):
                    marker.unlink(missing_ok=True);last_speed=time.monotonic()
                    for mode in (list(peers) if manual or auto else retry):
                        if not manual and not auto:retry_left[mode]-=1
                        try:
                            token,ctx,port=peers[mode]
                            if not await web_ok(port):continue
                            speed_busy.add(mode)
                            await asyncio.to_thread(call,link,'speed',mode=mode)
                            await asyncio.wait_for(monitor.probe(token,ctx,port,on_ready=lambda:router.mark(port)),65);router.mark(port)
                        except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError,http.client.HTTPException):pass
                        finally:speed_busy.discard(mode)
                await fetch_remote()
        tasks=[asyncio.create_task(watch(n)) for n in peers]+[asyncio.create_task(publish()),asyncio.create_task(periodic())]
        await asyncio.gather(*tasks)
    finally:
        if server:server.close();await server.wait_closed()
        for t in tasks:t.cancel()
        if tasks:await asyncio.gather(*tasks,return_exceptions=True)
        for p in procs.values():stop_process(p)


def list_profiles():
    rows=[]
    for d in sorted(BASE.glob('p*')):
        if not ID.fullmatch(d.name) or not (d/'pair.json').is_file():continue
        stored=read(d/'pair.json')
        try:r=read(d/'status.json')
        except (OSError,ValueError):r={}
        unit=subprocess.run(['/usr/bin/systemctl','is-active','--quiet',service(d.name)],timeout=3).returncode==0
        try:route=read(d/'route.json')
        except OSError:route={}
        r['policy']=read(d/'policy.json').get('policy','legacy') if (d/'policy.json').exists() else 'legacy'
        r.update(pair_id=d.name,domain=stored['domain'],inbound_id=stored['inbound_id'],inbound_tag=stored['inbound_tag'],inbound_port=stored['inbound_port'],relay_port=route.get('relay_port',r.get('relay_port',stored['relay'])),udp_enabled=route.get('udp',False),route_armed=(d/'route.json').exists(),service_running=unit)
        if not unit:r.update(selected=None,state=r.get('state','not_running') if r.get('state') not in ('connected','testing','provisioning','queued') else 'not_running')
        rows.append(r)
    return {'ok':True,'profiles':rows,'network':network_v3.snapshot()}

def manage(req):
    global ROOT
    if not isinstance(req,dict) or any(not isinstance(v,str) for v in req.values()):raise ValueError('Invalid request')
    action=req.get('action')
    if action=='status':return list_profiles()
    if action=='start':
        if set(req)!={'action','link','cert','key','domain','inbound_id','inbound_tag','inbound_port'}:raise ValueError('Invalid start request')
        u=safe_url(req['link']);i=u.fragment.split('.')[0];ROOT=BASE/i
        if not HOST.fullmatch(req['domain']) or not req['inbound_id'].isdigit() or not req['inbound_port'].isdigit() or not 1<=int(req['inbound_port'])<=65535 or not 1<=len(req['inbound_tag'])<=200:raise ValueError('Invalid inbound or domain')
        p=ROOT/'pair.json';all_rows=[read(f) for f in BASE.glob('p*/pair.json')]
        if p.exists():
            stored=read(p)
            if any(stored[k]!=req[k] for k in ('link','domain','inbound_id','inbound_tag','inbound_port')):raise ValueError('Existing pairing identity cannot change')
        else:
            if len(all_rows)>=10:raise ValueError('Invalid profile capacity')
            if any(x['inbound_id']==req['inbound_id'] or x['inbound_tag']==req['inbound_tag'] for x in all_rows):raise ValueError('Existing pairing is assigned to this inbound')
            used={p for x in all_rows for p in [x['relay'],*x['lane_ports'].values()]}
            stored={k:req[k] for k in ('link','domain','inbound_id','inbound_tag','inbound_port')}
            stored.update(lanes={},relay=free_port(used),lane_ports={mode:free_port(used) for mode in MODES})
        if subprocess.run(['/usr/bin/systemctl','is-active','--quiet',service(i)]).returncode==0:raise ValueError('Automatic tunnel already running')
        ROOT.mkdir(mode=0o700,exist_ok=True)
        copy_tls(req['cert'],req['key']);write(p,stored);write(ROOT/'status.json',{'state':'queued','candidates':[],'selected':None})
        ctl('enable','--now',service(i));return list_profiles()
    i=req.get('id','')
    if not ID.fullmatch(i):raise ValueError('Invalid profile')
    ROOT=BASE/i
    if not (ROOT/'pair.json').is_file():raise ValueError('Invalid profile')
    if action=='policy':
        if set(req)!={'action','id','policy'} or req['policy'] not in v3.POLICIES:raise ValueError('Invalid V3 policy')
        write(ROOT/'policy.json',{'policy':req['policy']});return list_profiles()
    if action=='repin':
        if set(req)!={'action','id'} or policy()=='legacy':raise ValueError('Invalid V3 pin reset')
        (ROOT/'v3-pin.json').unlink(missing_ok=True);return list_profiles()
    if action=='retest':
        (ROOT/'retest').touch(mode=0o600);return list_profiles()
    if action=='arm':
        (ROOT/'disarmed').unlink(missing_ok=True);return list_profiles()
    if action=='rollback':
        # Explicit rollback only: remove overlay, keep service/relay available
        # until panel has reconciled. Previous template remains untouched.
        (ROOT/'disarmed').touch(mode=0o600);(ROOT/'route.json').unlink(missing_ok=True);return list_profiles()
    if action=='stop':
        if (ROOT/'route.json').exists():raise ValueError('Stop automatic tunnel requires explicit route rollback first')
        ctl('disable','--now',service(i))
        result=public_status()
        try:call(read(ROOT/'pair.json')['link'],'stop',_timeout=10);pending=False
        except Exception:pending=True
        result.update(state='stopped',selected=None,remote_stop_pending=pending);write(ROOT/'status.json',result);return list_profiles()
    if action=='forget':
        if (ROOT/'route.json').exists() or subprocess.run(['/usr/bin/systemctl','is-active','--quiet',service(i)]).returncode==0:raise ValueError('Stop automatic tunnel first')
        if public_status().get('remote_stop_pending'):raise ValueError('Stop automatic peer remotely before forgetting')
        ROOT.rename(BASE/('archived-'+i+'-'+str(time.time_ns())))
        return list_profiles()
    raise ValueError('Invalid action')

async def main():
    t=asyncio.create_task(agent());loop=asyncio.get_running_loop();loop.add_signal_handler(signal.SIGTERM,t.cancel)
    try:await t
    except asyncio.CancelledError:pass
    except Exception:
        # Never print API token, URL, key, or a raw networking exception.
        old=public_status();old.update(state='failed: inspect pairing, ports and certificate',selected=None);write(ROOT/'status.json',old)
        raise SystemExit(1)

if __name__=='__main__':
    os.umask(0o077)
    if len(sys.argv)==3 and sys.argv[1]=='run' and ID.fullmatch(sys.argv[2]):
        ROOT=BASE/sys.argv[2];asyncio.run(main())
    else:
        try:
            if os.geteuid()!=0 or len(sys.argv)!=1:raise ValueError('Invalid invocation')
            b=sys.stdin.buffer.read(8193)
            if len(b)>8192:raise ValueError('Request too large')
            BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
            req=json.loads(b)
            if req=={'action':'status'}:result=list_profiles()
            else:
                with open(BASE/'control.lock','a') as f:
                    fcntl.flock(f,fcntl.LOCK_EX);result=manage(req)
            print(json.dumps(result))
        except ValueError as e:
            msg=str(e);safe=('Invalid','Paste','Existing pairing','Stop automatic','Automatic tunnel','Request too large')
            print(json.dumps({'ok':False,'error':msg if msg.startswith(safe) else 'Invalid pairing request'}))
        except Exception:print(json.dumps({'ok':False,'error':'Automatic tunnel operation failed; check local service'}))

