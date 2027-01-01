import asyncio, socket, struct, time, unittest
import monitor
from peer_router import read_address
import v3

class PolicyTests(unittest.TestCase):
    def row(self,ip='1.1.1.1',delay=100,speed=10):
        now=1000
        return dict(live=True,https_ok=True,remote_verified=True,egress_matches=True,remote_at=now,
               ip=ip,ip_at=now,download_mbps=speed,upload_mbps=speed,successes=5,attempts=5,rtt_ms=delay)
    def test_policies_and_freshness(self):
        rows={'a':self.row(delay=20,speed=10),'b':self.row(delay=100,speed=90),'c':self.row(speed=500)}
        rows['c']['remote_at']=1
        self.assertEqual(v3.rank(rows,'speed',1000),['b','a'])
        self.assertEqual(v3.rank(rows,'gaming',1000),['a','b'])
        self.assertEqual(v3.rank(rows,'auto',1200),[])
    def test_balancer_and_pin(self):
        r=v3.SmartRouter([27801,27802,27803])
        for p in r.ports:r.mark(p);r.internet[p]=True
        r.configure('speed',r.ports,[27801,27802],[27802],{27801:50,27802:50},'pin')
        self.assertEqual(r.available(),[27801,27802])
        r.sessions[27801]=4
        self.assertEqual(r.available(),[27802,27801])
        self.assertEqual(r.available(True),[27802])
        old=r.epoch
        r.configure('gaming',r.ports,[27801,27802],[27802],{},'pin')
        self.assertEqual(r.epoch,old)
        self.assertFalse(r.permits(27803,old))
        r.configure('gaming',r.ports,[27802],[27802],{},'new pin')
        self.assertFalse(r.permits(27802,old))
    def test_sample(self):
        a=v3.sample_stats([100,110,None,90])
        self.assertEqual(a['probe_failure_pct'],25)
        self.assertEqual(a['p95_ms'],110)
        self.assertEqual(a['jitter_ms'],15)
        self.assertIsNone(v3.public_ip('127.0.0.1'))
        self.assertEqual(v3.public_ip('1.1.1.1'),'1.1.1.1')
    def test_udp_headers(self):
        self.assertTrue(v3.valid_packet(b'\0\0\0\x01'+socket.inet_aton('1.1.1.1')+b'\0\x35hello'))
        self.assertFalse(v3.valid_packet(b'\0\0\x01\x01'+socket.inet_aton('1.1.1.1')+b'\0\x35hello'))
        self.assertFalse(v3.valid_packet(b'\0\0\0\x03\xfftiny'))

class Echo(asyncio.DatagramProtocol):
    def connection_made(self,t):self.t=t
    def datagram_received(self,data,addr):self.t.sendto(data,addr)

class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.loop=asyncio.get_running_loop()
        self.up_udp,_=await self.loop.create_datagram_endpoint(Echo,local_addr=('127.0.0.1',0))
        self.udp_port=self.up_udp.get_extra_info('sockname')[1]
        self.native=await asyncio.start_server(self.native_handler,'127.0.0.1',0)
        self.port=self.native.sockets[0].getsockname()[1]
        self.router=v3.SmartRouter([self.port]);self.router.mark(self.port);self.router.internet[self.port]=True
        self.router.configure('speed',[self.port],[self.port],[self.port],{self.port:1},'pin')
        self.relay=await asyncio.start_server(self.router.handle,'127.0.0.1',0)
        self.relay_port=self.relay.sockets[0].getsockname()[1]
    async def native_handler(self,r,w):
        try:
            self.assertEqual(await r.readexactly(3),b'\x05\x01\x00')
            w.write(b'\x05\x00');await w.drain()
            h=await r.readexactly(4);await read_address(r,h[3])
            w.write(b'\x05\x00\x00\x01\x7f\x00\x00\x01'+struct.pack('!H',self.udp_port));await w.drain()
            if h[1]==3:await r.read()
            else:
                while data:=await r.read(4096):w.write(data);await w.drain()
        finally:await monitor.close(w)
    async def asyncTearDown(self):
        for s in (self.relay,self.native):s.close();await s.wait_closed()
        self.up_udp.close()
        await asyncio.sleep(.05)
    async def socks(self,cmd):
        r,w=await asyncio.open_connection('127.0.0.1',self.relay_port)
        w.write(b'\x05\x01\x00');await w.drain()
        self.assertEqual(await r.readexactly(2),b'\x05\x00')
        w.write(bytes((5,cmd,0,1))+bytes(6));await w.drain()
        reply=await asyncio.wait_for(r.readexactly(10),3)
        return r,w,reply
    async def test_tcp_and_fail_closed(self):
        r,w,reply=await self.socks(1);self.assertEqual(reply[1],0)
        w.write(b'hello');await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(5),2),b'hello')
        self.router.configure('speed',[],[],[],{},'pin')
        self.assertEqual(await asyncio.wait_for(r.read(),3),b'')
        await monitor.close(w)
        r,w,reply=await self.socks(1);self.assertEqual(reply[1],1);await monitor.close(w)
    async def test_udp_actual_local_relay(self):
        r,w,reply=await self.socks(3);self.assertEqual(reply[1],0)
        port=struct.unpack('!H',reply[8:])[0]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
            u.setblocking(False)
            pkt=b'\0\0\0\x01'+socket.inet_aton('1.1.1.1')+b'\0\x35payload'
            await self.loop.sock_sendto(u,pkt,('127.0.0.1',port))
            data,_=await asyncio.wait_for(self.loop.sock_recvfrom(u,4096),3)
            self.assertEqual(data,pkt)
            self.assertGreater(self.router.bytes_up[self.port],0)
        self.router.configure('speed',[self.port],[self.port],[],{},'pin')
        self.assertEqual(await asyncio.wait_for(r.read(),3),b'')
        await monitor.close(w)

if __name__=='__main__':unittest.main()
