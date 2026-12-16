"""Two-role Secure Connections state-machine tests on isolated RV32 CPUs.
All identities and inputs are synthetic. Each ECC callback is a deterministic
stand-in that checks its caller's field order and returns a test value. This
models the callback ABI, not the chip's cryptographic implementation."""
from pcmap import fixture
from hashlib import sha256
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check
from smp_flow_checks import Endpoint, CENTRAL, PERIPHERAL, LINK, ALLOC
from smp_checks import ECC,PEER

TABLE=RAM+0x4300
CONTEXT=RAM+0x4400
FRAME=RAM+0x4500
GENERATE,DERIVE,F4,F5,F6=map(fixture,range(0x2f58c,0x2f596,2))
ARGS={GENERATE:2,DERIVE:4,F4:5,F5:9,F6:10}
def token(name,*fields):
    """Produce a reproducible fixture token for a given callback record."""
    return sha256(name+b''.join(fields)).digest()

class SecureEndpoint(Endpoint):
    def __init__(self,role,image,init,invoke):
        super().__init__(role,image,init,invoke)
        for pc in ARGS:
            self.cpu.hook_add(UC_HOOK_CODE,self.ecc,begin=pc,end=pc)
    def initialize(self,*settings):
        super().initialize(*settings)
        self.write(TABLE,'6I',GENERATE,DERIVE,F4,0,F5,F6)
        self.write(ECC,'I',TABLE)
        self.cpu.mem_write(CONTEXT,bytes(256))
    def callback(self,cpu,pc,width,user):
        if pc==ALLOC:
            size=cpu.reg_read(X0+10)
            owner=cpu.reg_read(X0+11)
            # The larger context and the single in-flight L2CAP packet are
            # held outside the legacy test's fixed-size allocation arena.
            if size==256 or owner==0x4c03:
                target=CONTEXT if size==256 else FRAME
                self.trace.append((pc,(size,owner)))
                cpu.reg_write(X0+10,target)
                cpu.reg_write(PC,cpu.reg_read(X0+1))
                return
        super().callback(cpu,pc,width,user)
    def ecc(self,cpu,pc,width,user):
        count=ARGS[pc]
        a=[cpu.reg_read(X0+10+i) for i in range(min(8,count))]
        if count>8:
            a.extend(unpack('<'+'I'*(count-8),cpu.mem_read(cpu.reg_read(X0+2),4*(count-8))))
        def read(i,n):return bytes(cpu.mem_read(a[i],n))
        def byte(i):return bytes([a[i]])
        if pc==GENERATE:
            args=(bytes([self.role]),)
            cpu.mem_write(a[0],token(b'x',*args)+token(b'y',*args))
            cpu.mem_write(a[1],token(b'test',*args))
        elif pc==DERIVE:
            args=(read(0,32),read(1,32),read(2,32))
            cpu.mem_write(a[3],token(b'shared fixture'))
        elif pc==F4:
            args=(read(0,32),read(1,32),read(2,16),byte(3))
            cpu.mem_write(a[4],token(b'f4',*args)[:16])
        elif pc==F5:
            args=(read(0,32),read(1,16),read(2,16),byte(3),read(4,6),byte(5),read(6,6))
            cpu.mem_write(a[7],token(b'first',*args)[:16])
            cpu.mem_write(a[8],token(b'second',*args)[:16])
        else:
            args=(read(0,16),read(1,16),read(2,16),read(3,16),read(4,3),
                  byte(5),read(6,6),byte(7),read(8,6))
            cpu.mem_write(a[9],token(b'f6',*args)[:16])
        self.trace.append((pc,args))
        cpu.reg_write(X0+10,0)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def final_state(self):
        peer=bytes(self.cpu.mem_read(PEER,60))
        check(not any(peer[52:60]),'outstanding authentication or session records')
        # This branch distributes no legacy encryption information. The
        # initiator's remote record may therefore be absent in the peer slot.
        bond=unpack('<I',peer[44:48])[0]
        return peer,bytes(self.cpu.mem_read(bond,28)) if bond else None,tuple(self.trace)
    def tick(self):
        self.run(0x3cc5e,6,1)

def secure_pair(endpoints,a,b,bond,passkey):
    central,peripheral=endpoints
    requirements=8|bond|(4 if passkey else 0)
    peripheral.initialize(b,a,requirements,2 if passkey else 3)
    central.initialize(a,b,requirements,0 if passkey else 3)
    frames=[]
    def transfer():
        if central.outgoing:
            origin,destination=central,peripheral
        elif peripheral.outgoing:
            origin,destination=peripheral,central
        else:return False
        frame=origin.outgoing.popleft()
        frames.append(frame)
        destination.receive(frame)
        return True
    for _ in range(165):
        if transfer():
            if passkey and frames[-1][0]==2:
                for endpoint in endpoints:
                    check(endpoint.run(0x3404a,123456,LINK)==0,'synthetic user input')
        elif peripheral.security_state() in (0x53,0x55):peripheral.tick()
        elif central.security_state()==0x55:central.tick()
        else:break
    expected=[1,2,12,12]+([3,3,4,4]*20 if passkey else [3,4,4])+[13,13]
    check([p[0] for p in frames]==expected,
          str(('secure pairing frames',[p[0] for p in frames],central.security_state(),peripheral.security_state())))
    peripheral.controller_key_request()
    check(central.material and central.material==peripheral.material,'controller key handoff')
    state=tuple((e.state(),bytes(e.cpu.mem_read(CONTEXT,256))) for e in endpoints)
    if not bond:return frames,state
    for e in endpoints:e.complete()
    for _ in range(24):
        if transfer():continue
        if peripheral.security_state() in range(0x22,0x27):peripheral.tick()
        elif central.security_state() in range(0x27,0x2c):central.tick()
        else:break
    check([p[0] for p in frames[len(expected):]]==[8,9,10]*2,'secure distribution order')
    for e in endpoints:
        check(e.security_state() is None and e.cpu.mem_read(PEER+4,1)[0]&0x14==0x14,
              'secure bond completion')
    return frames,state,tuple(e.final_state() for e in endpoints)

def secure_flow_diff(before,after,init,invoke):
    def pair(image):
        return tuple(SecureEndpoint(role,image,init,invoke) for role in (CENTRAL,PERIPHERAL))
    systems=pair(before),pair(after)
    count=0
    for settings in product((0,1),repeat=4):
        a,b=(secure_pair(peers,*settings) for peers in systems)
        check(a==b,str(('secure exchange',settings)))
        count+=1
    print('PASS Secure Connections paired exchanges',count,flush=True)
    return count
