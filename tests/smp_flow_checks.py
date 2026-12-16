"""Virtual two-role legacy pairing. A central and a peripheral run in
separate CPUs with synthetic addresses. Exchange actual encoded SMP frames
through matching controller submissions. Bonded cases continue through the
simulated encryption completion, bilateral key distribution and teardown.
No real peers, persistent data or radio access."""
from collections import deque
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check
from smp_aes import aes128
from smp_checks import (PARAM,GAP,PRIVATE,LINKS,ROLES,TASKS,PEER,CONFIG,INPUT,MSG,
                        ALLOC,FREE,NEW,TAKE,RELEASE,SEND,POST,DELAY,CLEAR,ENCRYPT,
                        ENTROPY,SUBMIT,AES)

POOL=RAM+0x4900
SLOT=192
CAPACITY=40
DIV=0x31fc4
REPLY=0x3fac0
CENTRAL,PERIPHERAL=8,4
LINK=7
ARITY={DIV:0,NEW:1,TAKE:1,RELEASE:1,SEND:2,ALLOC:2,FREE:1,POST:2,DELAY:3,CLEAR:2,
       ENCRYPT:4,REPLY:2,ENTROPY:2,SUBMIT:2,AES:3}

class Endpoint:
    def __init__(self,role,image,init,invoke):
        self.cpu=init(image)
        self.role=role
        self.invoke=invoke
        for pc in ARITY: self.cpu.hook_add(UC_HOOK_CODE,self.callback,begin=pc,end=pc)
    def callback(self,c,pc,width,_):
        args=[c.reg_read(X0+10+i) for i in range(ARITY[pc])]
        def data(a,n): return bytes(c.mem_read(a,n))
        rc=0
        if pc in (NEW,ALLOC):
            if self.next_block>=CAPACITY or args[0]>SLOT-8: raise ValueError('pool exhausted')
            rc=POOL+SLOT*self.next_block+8
            self.next_block+=1
        elif pc==DIV: rc=0x1234+self.role
        elif pc==TAKE: rc=MSG
        elif pc==ENTROPY:
            # Distinct synthetic challenge sequences on the two sides.
            n=args[1]
            b=bytes((i+self.role*11)&255 for i in range(n))
            c.mem_write(args[0],b)
            args=[b]
        elif pc==AES:
            k,b=data(args[0],16),data(args[1],16)
            c.mem_write(args[2],aes128(k,b))
            args=[k,b]
        elif pc==SUBMIT:
            cid,n,p=unpack('<HHI',data(args[1],8))
            check(cid==6 and args[0]==LINK,'incorrect SMP transport')
            frame=data(p,n)
            self.outgoing.append(frame)
            args=[LINK,cid,frame]
        elif pc==ENCRYPT:
            self.material=data(args[3],16)
            args=[args[0],data(args[1],8),data(args[2],2),self.material]
        elif pc==REPLY:
            self.material=data(args[1],16)
            args=[args[0],self.material]
        self.trace.append((pc,tuple(args)))
        c.reg_write(X0+10,rc)
        c.reg_write(PC,c.reg_read(X0+1))
    def run(self,pc,*args):
        try: return self.invoke(self.cpu,pc,args,budget=180000)
        except Exception as exc:
            raise RuntimeError((self.role,hex(pc),hex(self.cpu.reg_read(PC)),self.trace[-5:])) from exc
    def write(self,at,fmt,*args):
        self.cpu.mem_write(at,pack('<'+fmt,*args))
    def initialize(self,own_type,other_type,requirements,io):
        self.outgoing=deque()
        self.next_block=0
        self.material=None
        self.trace=[]
        own,other=b'ABCDEF',b'qrstuv'
        if self.role==PERIPHERAL: own,other=other,own
        c=self.cpu
        c.mem_write(PEER,bytes(0x2800))
        c.mem_write(ROLES-96,bytes(132))
        c.mem_write(PARAM,bytes(136))
        self.write(PARAM+36,'3H',40,7,16)
        self.write(TASKS,'10B',5,3,8,6,self.role,7,4,0,1,1)
        self.write(LINKS,'I',PEER)
        self.write(GAP,'BBBB',1,2,own_type,5)
        self.write(GAP+12,'III',RAM+0x4600,RAM+0x4610,RAM+0x4620)
        self.write(RAM+0x3330,'B',0)
        c.mem_write(RAM+0x4600,bytes((self.role+i)&255 for i in range(32)))
        c.mem_write(PRIVATE if own_type else GAP+24,own)
        self.write(PEER,'BxHBB6sB',7,LINK,1,other_type,other,self.role)
        self.write(PEER+48,'H',2)
        self.write(CONFIG-4,'HxxBB16xBxHxxB',LINK,io,0,requirements,0x0707 if requirements&1 else 0,16)
        self.write(RAM+0x3384,'III',POOL+CAPACITY*SLOT,POOL+CAPACITY*SLOT,POOL)
        for i in range(CAPACITY): self.write(POOL+i*SLOT,'IHH',POOL+(i+1)*SLOT,SLOT-8,1)
        self.run(0x3cda8,6)
        self.run(0x3cd6c if self.role==CENTRAL else 0x3cd8a)
        check(self.run(0x33ea2,CONFIG-4,0)==0,'GAP start')
    def receive(self,frame):
        self.cpu.mem_write(INPUT,frame)
        self.write(MSG,'BBHHHI',0xa0,0,LINK,6,len(frame),INPUT)
        check(self.run(0x3cc5e,6,0x8000)==0,'SMP task completion')
    def controller_key_request(self):
        self.write(MSG,'BBBxH8xH',0x92,0x3e,5,LINK,0)
        check(self.run(0x3cc5e,6,0x8000)==0,'controller completion')
    def complete(self):
        self.write(MSG,'BBBxHB',0x92,0x3e,8,LINK,0)
        check(self.run(0x3cc5e,6,0x8000)==0,'encryption completion')
    def security_state(self):
        c=self.cpu
        ptr=unpack('<I',c.mem_read(PEER+52,4))[0]
        return c.mem_read(ptr+3,1)[0] if ptr else None
    def state(self):
        # Session fields are comparison targets. The allocated request buffer
        # contains non-protocol stack padding after its feature bytes.
        c=self.cpu
        ptr=unpack('<I',c.mem_read(PEER+52,4))[0]
        check(ptr!=0,'missing pairing session')
        session=bytes(c.mem_read(ptr,132))
        request=unpack('<I',session[40:44])[0]
        features=bytearray(c.mem_read(request,6))
        features[4]&=15
        features[5]&=15
        return session,bytes(features),tuple(self.trace),self.material
    def final_state(self):
        c=self.cpu
        peer=bytes(c.mem_read(PEER,60))
        bond=unpack('<I',peer[44:48])[0]
        check(bond and not any(peer[52:60]),'authentication records not released')
        return peer,bytes(c.mem_read(bond,28)),tuple(self.trace)

def smp_flow_diff(before,after,init,invoke):
    def pair(image):
        return Endpoint(CENTRAL,image,init,invoke),Endpoint(PERIPHERAL,image,init,invoke)
    def handshake(endpoints,a,b,bond,io,passkey=False):
        central,peripheral=endpoints
        requirements=bond | (4 if passkey else 0)
        peripheral.initialize(b,a,requirements,2 if passkey else io)
        central.initialize(a,b,requirements,0 if passkey else 3)
        frames=[]
        origin,destination=central,peripheral
        for opcode in (1,2,3,3,4,4):
            check(len(origin.outgoing)==1,'missing SMP frame '+str(opcode))
            frame=origin.outgoing.popleft()
            check(frame[0]==opcode,str(('SMP sequence',opcode,frame[0])))
            frames.append(frame)
            destination.receive(frame)
            if passkey and opcode==2:
                # Simulated DisplayOnly central and KeyboardOnly peripheral.
                # Test entering the same synthetic passkey before or after
                # the first confirmation reaches the keyboard.
                check(central.run(0x3404a,123456,LINK)==0,'display passkey')
                if not io: check(peripheral.run(0x3404a,123456,LINK)==0,'early entry')
            if passkey and opcode==3 and destination==peripheral and io:
                check(peripheral.run(0x3404a,123456,LINK)==0,'delayed entry')
            origin,destination=destination,origin
        check(not central.outgoing and not peripheral.outgoing,'unexpected extra SMP frame')
        peripheral.controller_key_request()
        check(central.material and central.material==peripheral.material,'key handoff differs by role')
        pre_completion=(central.state(),peripheral.state())
        if not bond: return frames,pre_completion
        central.complete()
        peripheral.complete()
        for _ in range(22):
            if central.outgoing:
                frame=central.outgoing.popleft()
                frames.append(frame)
                peripheral.receive(frame)
            elif peripheral.outgoing:
                frame=peripheral.outgoing.popleft()
                frames.append(frame)
                central.receive(frame)
            elif peripheral.security_state() in range(0x22,0x27):
                peripheral.run(0x3cc5e,6,1)
            elif central.security_state() in range(0x27,0x2c):
                central.run(0x3cc5e,6,1)
            else: break
        check([f[0] for f in frames[6:]]==[6,7,8,9,10]*2,
              str(('key distribution',[f[0] for f in frames],central.security_state(),peripheral.security_state())))
        for e in endpoints:
            check(e.security_state() is None,'session ownership')
            check(e.cpu.mem_read(PEER+4,1)[0]&0x14==0x14,'bond complete')
        final=[e.final_state() for e in endpoints]
        check(final[0][1][:26]==final[1][1][:26],'different encryption records')
        return frames,pre_completion,final
    baseline,ported=pair(before),pair(after)
    count=0
    for settings in product((0,1),(0,1),(0,1),(0,3),(False,True)):
        x,y=(handshake(endpoints,*settings) for endpoints in (baseline,ported))
        check(x==y,str(('legacy pairing',settings)))
        count+=1
    return count
