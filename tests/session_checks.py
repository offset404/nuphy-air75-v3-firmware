"""Synthetic paired RV32 session tests. The block primitive and radio, ECC,
pool, scheduling and event services are deterministic stand-ins. These cases
check data movement, state transitions, error propagation and callback order.
No device keys are loaded and no cryptographic property is asserted."""
from pcmap import fixture
from collections import Counter
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from adv_task_checks import Bench
from smp_aes import aes128
from emulate import RAM

PEER,S,CFG,REQ,CTX,LOCAL,REMOTE,ID,SIGN,HOOKS=(
    0x4100,0x4200,0x4300,0x4400,0x4500,0x4600,0x4700,0x4800,0x4900,0x4a00)
INPUT,OUT,POOL,WIRE,ADDR=0x4b00,0x4c00,0x5000,0x6600,0x6700
RESERVE,FREE,BLOCK,FIND,SEND=0x200013d6,0x2000149c,0x41fb6,0x3b828,0x3c070
GEN,DERIVE,F4,F5,F6,ENCRYPT,NOTE=map(fixture,range(0x2f58c,0x2f59a,2))
LINK=0x31
ENCODERS=(0x3d812,0x3d81c,0x3d826,0x3d856,0x3d9f6,0x3d886,0x3d8b6,
          0x3d8fa,0x3d92a,0x3d964,0x3da10,0x3d994,0x3d9c6)

class Session(Bench):
    def __init__(self,before,after,init,invoke):
        super().__init__(before,after,init,invoke,{},0x3cdd2)
        self.calls={c:Counter() for c in self.cpus}
        self.arity={RESERVE:2,FREE:1,BLOCK:3,FIND:1,SEND:4,
                    0x33784:0,0x33760:1,0x3378e:0,0x3379a:0,0x3c140:2,0x3c280:1,
                    GEN:2,DERIVE:4,F4:5,F5:9,F6:10,ENCRYPT:5,NOTE:2,
                    0x33472:2,0x31fc4:0,0x3c1cc:4,0x3c192:1,0x34238:2,0x342c6:3,
                    0x3211a:2,0x3228e:3,0x3be94:2,0x33af8:4,0x33a62:7,
                    0x3fa70:2,0x3fac0:2,0x3fac4:1}
        for cpu in self.cpus:
            cpu.mem_map(RAM+0x8000,4096)
            for a in self.arity:
                cpu.hook_add(UC_HOOK_CODE,self.service,begin=a,end=a)

    def seed(self,initiator=True):
        super().seed()
        m=self.mem
        self.half(PEER,0,LINK)
        self.store(PEER+44,RAM+LOCAL,0,RAM+S)
        self.half(S,LINK)
        m[S+2:S+8]=bytes([int(initiator),0,3,1,0,0])
        self.store(S+40,RAM+REQ)
        self.store(S+108,RAM+CFG,RAM+LOCAL,RAM+REMOTE,RAM+ID,RAM+SIGN,RAM+CTX)
        self.store(0x3348,RAM+HOOKS)
        self.store(HOOKS,GEN,DERIVE,F4,0,F5,F6)
        self.store(0x6dc8,ENCRYPT)
        self.store(0x6c18,NOTE)
        m[CFG:CFG+2]=bytes([1,0])
        m[CFG+18]=1
        m[CFG+24]=16
        m[REQ:REQ+4]=bytes([1,0,1,16])
        self.half(CFG+20,0x707)
        self.half(REQ+4,0x707)
        m[LOCAL+26]=16
        m[0x6ddb]=4
        m[0x3330]=0
        self.defaults.update({FIND:RAM+PEER,0x33784:1,0x33760:RAM+ADDR,0x3378e:RAM+ADDR+8,
            0x3379a:RAM+ADDR+24,0x3c280:16,0x31fc4:0x572b4c10})
    def run(self,entry,*args,void=False):
        for cpu in self.cpus:
            self.calls[cpu].clear()
            if len(args)>8:
                cpu.mem_write(RAM+0x8000,pack('<'+'I'*(len(args)-8),*args[8:]))
        super().run(entry,*args[:8],void=void)
    def service(self,cpu,entry,size,user):
        n=self.arity[entry]
        a=[cpu.reg_read(X0+10+i) for i in range(min(n,8))]
        if n>8:
            a.extend(unpack('<'+'I'*(n-8),cpu.mem_read(cpu.reg_read(X0+2),4*(n-8))))
        self.calls[cpu][entry]+=1
        count=self.calls[cpu][entry]
        def read(addr,n):return bytes(cpu.mem_read(addr,n))
        def mark(addr):return 'local' if addr>=RAM+0x7400 else addr
        cfg=self.defaults
        result=cfg.get(entry,0)
        if entry==RESERVE:
            result=0 if count==cfg.get('fail_pool') else RAM+POOL+(count-1)*256
        elif entry==BLOCK:
            key,block=read(a[0],16),read(a[1],16)
            result=3 if count==cfg.get('fail_block') else 0
            # A local software reference substitutes for the radio block operation.
            if not result:
                cpu.mem_write(a[2],aes128(key,block))
            a=[key,block,mark(a[2])]
        elif entry==SEND:
            # The padded distribution field is stored in host order before encoding.
            a[2]=read(a[2],a[1]-1)
        elif entry==0x3c140:
            config=unpack('<I',read(a[0]+108,4))[0]
            fields=read(config,2)+read(config+18,1)+read(config+24,1)+read(config+20,4)
            cpu.mem_write(a[1],fields)
            a[1]=fields
        elif entry==GEN:
            cpu.mem_write(a[0],bytes(range(64)))
            cpu.mem_write(a[1],bytes(range(32)))
        elif entry==F4:
            value=bytes([0x71])*16
            cpu.mem_write(a[4],value)
            a[4]=mark(a[4])
        elif entry==F5:
            cpu.mem_write(a[7],bytes([0x31])*16)
            cpu.mem_write(a[8],bytes([0x21])*16)
            a[7]=mark(a[7])
        elif entry==F6:
            a[0]=read(a[0],16)
            a[4]=read(a[4],3)
            cpu.mem_write(a[9],bytes([0x62+count])*16)
            a[9]=mark(a[9])
        elif entry==ENCRYPT:a[1]=read(a[1],16)
        elif entry==0x33472:cpu.mem_write(a[0],bytes((i+19*count)&255 for i in range(a[1])))
        elif entry==0x3c1cc:
            cpu.mem_write(a[3],bytes([0x47])*16)
            a[3]=mark(a[3])
        elif entry==0x342c6:a[2]=read(a[2],16)
        elif entry==0x3fac0:a[1]=read(a[1],16)
        self.trace[cpu].append((hex(entry),*a,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

def block_cases(t):
    k,p,out=RAM+INPUT,RAM+INPUT+32,RAM+OUT
    for n in range(17):
        t.seed()
        t.run(0x3e9b8,k,p,out,void=True)
        t.run(0x3e9e0,k,out,void=True)
        t.run(0x3ea0e,p,out,n,void=True)
        t.run(0x3eb1a,k,p,void=True)
    for entry,args in [(0x3ea46,(k,out,out+16)),(0x3eb3e,(k,p,out)),
                       (0x3ebce,(k,p,p+16,p+23,1,p+40,0,p+46,out)),
                       (0x3ed12,(k,p,p+16,out))]:
        for index in range(20):
            t.seed()
            if index<3:t.defaults['fail_pool']=index
            if 3<=index<6:t.defaults['fail_block']=index-2
            t.run(entry,*args)
    for size,fail in product([0,1,7,15,16,17,31,32,33,47,48,63,64,79,140],range(12)):
        t.seed()
        t.defaults['fail_pool']=fail if fail<7 else 0
        t.defaults['fail_block']=fail-6 if fail>=7 else 0
        t.run(0x3eda8,k,p,size,out,8 if size&1 else 16)

def message_cases(t):
    src,dest=RAM+INPUT,RAM+OUT
    for entry,i in product(ENCODERS,range(22)):
        t.seed()
        t.run(entry,0 if i==0 else src,0 if i==1 else dest)
    for mask in range(256):
        t.seed()
        t.half(INPUT+4,mask<<8|(255-mask))
        t.run(0x3d74c,1+(mask&1),src,dest)
    for entry,args in [(0x3da2a,(RAM+S,)),(0x3da5a,(RAM+S,)),(0x3da8a,(RAM+S,)),
                       (0x3dabe,(RAM+S,)),(0x3daf2,(RAM+S,)),(0x3dd9e,(LINK,src)),
                       (0x3ddae,(LINK,1,src)),(0x3dde6,(LINK,src)),
                       (0x3ddf6,(LINK,0x5134,src)),(0x3de2e,(LINK,src))]:
        for scenario in range(6):
            t.seed()
            t.defaults[SEND]=scenario
            if scenario==1:t.store(0x3348,0)
            if scenario==2:t.store(HOOKS,0)
            t.run(entry,*args)
    for e in [0x3da2a,0x3da5a]:t.run(e,0)
    for initiator,existing,scenario in product((False,True),range(2),range(7)):
        t.seed(initiator)
        if not existing:t.store(S+112,0)
        if scenario==1:t.defaults['fail_pool']=1
        if scenario==2:t.defaults[SEND]=19
        if initiator and scenario==3:t.store(0x3348,0)
        if initiator and scenario==4:t.store(HOOKS+16,0)
        if initiator and scenario==5:t.store(HOOKS+20,0)
        if scenario!=6:t.mem[CTX:CTX+16]=bytes([0x63])*16
        t.run(0x3db52,RAM+S)

def session_diff(before,after,init,invoke):
    t=Session(before,after,init,invoke)
    block_cases(t)
    message_cases(t)
    negotiation_cases(t)
    distribution_cases(t)
    receive_cases(t)
    pairing_cases(t)
    key_cases(t)
    print('PASS SMP',sum(t.counts.values()),len(t.counts),'entries',flush=True)
    return t.counts

ACCEPT,INIT_STEP,DISTRIBUTE,INIT_PACKET,RESP_STEP,KEY,RESP_PACKET=(
    0x3cdd2,0x3d04a,0x3d2b4,0x3d33c,0x3de3e,0x3e11c,0x3e2c2)

def negotiation_cases(t):
    m=t.mem
    for role,local,peer,mode,oob in product((0,1),range(5),range(5),range(4),range(4)):
        t.seed(role)
        t.store(S+40,0)
        t.store(S+128,0)
        m[CFG:CFG+2]=bytes([local,oob&1])
        m[CFG+18]=1|(mode<<2)
        m[INPUT:INPUT+4]=bytes([peer,oob>>1,1|(mode<<2),16])
        t.half(INPUT+4,0x0506)
        if role:t.run(ACCEPT,RAM+S,RAM+INPUT)
        else:t.run(RESP_PACKET,RAM+PEER,1,RAM+INPUT)
    for role,scenario in product((0,1),range(10)):
        t.seed(role)
        if scenario!=1:t.store(S+40,0)
        if scenario!=2:t.store(S+128,0)
        m[INPUT:INPUT+4]=bytes([0,0,9,16])
        m[CFG+18]=9
        if scenario in (3,4):t.defaults['fail_pool']=scenario-2
        if scenario==5:t.store(0x3348,0)
        if scenario==6:t.defaults[SEND]=19
        if scenario==7:m[CFG+18]=1
        if scenario==8:m[INPUT+2]=1
        if scenario==9:m[INPUT+2]=0
        t.run(INIT_PACKET if role else RESP_PACKET,RAM+PEER,2 if role else 1,RAM+INPUT)

def distribution_cases(t):
    m=t.mem
    for role,mask,secure,scenario in product((0,1),range(8),range(2),range(8)):
        t.seed(role)
        m[S+3]=0x21
        if not secure:t.store(S+128,0)
        t.half(CFG+20,mask|(mask<<8))
        if scenario==0:t.store(S+112,0)
        if scenario==1:
            t.store(S+112,0)
            t.defaults['fail_pool']=1
        if scenario==2:m[LOCAL+26]=0
        if scenario==3:t.defaults[FIND]=0
        if scenario==4:m[0x3330]=1
        if scenario==5:t.defaults[0x33784]=0
        if scenario==6:t.defaults[0x33784]=3
        if scenario==7:t.defaults[0x3c280]=7
        if role and scenario%2:t.run(DISTRIBUTE,RAM+PEER,void=True)
        else:t.run(INIT_STEP if role else RESP_STEP,RAM+S,void=True)
        for _ in range(5):
            base=0x27 if role else 0x22
            if not base<=m[S+3]<=base+4:break
            t.run(INIT_STEP if role else RESP_STEP,RAM+S,void=True)
    for role,state,scenario in product((0,1),(0x53,0x55),range(5)):
        if role and state==0x53:continue
        t.seed(role)
        m[S+3]=state
        m[S+7]=7+scenario
        if scenario==1:t.store(0x3348,0)
        if scenario==2:t.store(HOOKS+8,0)
        if scenario==3:t.defaults[F4]=1
        if scenario==4:t.defaults[SEND]=19
        t.run(INIT_STEP if role else RESP_STEP,RAM+S,void=True)

def receive_cases(t):
    m=t.mem
    for role,opcode,scenario in product((0,1),range(6,11),range(8)):
        t.seed(role)
        m[S+3]=(0x22 if role else 0x27)+opcode-6
        if scenario in (0,1):t.store(S+116,0 if opcode==6 else RAM+REMOTE,
                                      0 if opcode==8 else RAM+ID,0)
        if scenario==1:t.defaults['fail_pool']=1
        if scenario==2:t.half(CFG+20,0)
        if scenario==3:t.half(CFG+20,0x404)
        if scenario==4:t.half(CFG+20,0x202)
        if scenario==5:t.store(S+128,0)
        if scenario==6:t.half(CFG+20,0x707)
        if scenario==7:t.half(CFG+20,0x101)
        t.run(INIT_PACKET if role else RESP_PACKET,RAM+PEER,opcode,RAM+INPUT)
    for role,scenario in product((0,1),range(6)):
        t.seed(role)
        opcode=11 if role else 1
        if scenario<2:
            t.store(PEER+52,0)
            if scenario==1:opcode=5
        if scenario==2:opcode=5
        if scenario==3:m[S+2]^=1
        if scenario==4:t.half(S,0xff)
        if scenario==5:opcode=0
        t.run(INIT_PACKET if role else RESP_PACKET,RAM+PEER,opcode,RAM+INPUT)

def pairing_cases(t):
    m=t.mem
    choices=[(3,0x11),(3,0x10),(3,0x54),(3,0x56),(4,0x14),(4,0x59),(4,0x5a),(4,0x5c),
            (12,0x50),(12,0x51),(12,0x52),(13,0x5e)]
    for role,(opcode,state),scenario in product((0,1),choices,range(7)):
        t.seed(role)
        m[S+3]=state
        m[S+7]=19 if scenario==1 else 6
        if state<0x50:t.store(S+128,0)
        m[S+76:S+92]=bytes([0x47 if state<0x50 else 0x71])*16
        m[CTX:CTX+16]=m[INPUT:INPUT+16]=bytes([0x63])*16
        if scenario==2:t.defaults[SEND]=19
        if scenario==3:t.defaults[ENCRYPT]=1
        if scenario==4:t.defaults['fail_pool']=1
        if scenario==5:t.defaults[0x33784]=0
        if scenario==6:t.store(S+112,0 if opcode!=13 else RAM+LOCAL)
        t.run(INIT_PACKET if role else RESP_PACKET,RAM+PEER,opcode,RAM+INPUT)

def key_cases(t):
    m=t.mem
    for scenario,notify in product(range(13),(0,1)):
        t.seed(False)
        m[S+3]=0x21 if scenario<3 else 0x2f
        if not notify:t.store(0x6c18,0)
        if scenario==0:t.store(S+128,0)
        if scenario==2:t.store(S+112,0)
        if scenario>=4:t.store(PEER+52,0)
        t.half(LOCAL+16,0x72)
        m[0x2ebf]=scenario!=4
        m[LOCAL+27]=scenario==5
        m[0x3323]=2 if scenario==10 else 0
        m[0x3330]=scenario>=9
        if scenario==8:
            m[0x3323]=1
            m[0x331c:0x3323]=m[PEER+5:PEER+12]
        if scenario==12:t.store(PEER+44,0)
        t.run(KEY,LINK,RAM+LOCAL+18,0x72 if scenario<7 else 0x70)
