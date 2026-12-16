"""Host L2CAP channels, service selection, timeouts, pool ownership,
flow control, task and peer registration. Exercise real table mutations.
Boundary calls are trapped before an external queue or RF side effect."""
from collections import Counter
from itertools import product
from random import Random
from struct import pack_into,unpack_from
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def l2cap_diff(before,after,init,invoke):
    cpus=[init(im) for im in (before,after)]
    rng=Random(0x39c36)
    mem=bytearray(0x8000)
    calls,counts=[],Counter()
    alloc,free=RAM+0x13d6,RAM+0x149c
    channels,streams,services=0x4000,0x4200,0x4400
    mailbox,output,payload=0x5800,0x5900,0x5a00
    arity={alloc:2,free:1,0x3b6f8:1,0x3accc:3,0x3ad0a:2,0x323b6:4,0x324f0:1,
           0x3fa7c:3,0x496b2:2,0x31dd2:1,0x31d60:1,0x3aa00:1,0x3b2cc:1,0x3211a:2}
    targets={0x9001:0x4800,0x4c02:0x4d00,0x4c03:0x4e00,0x4c04:services,0x4c05:channels,0x4c06:0x5200}
    def service(c,pc,size,_):
        args=[c.reg_read(X0+10+k) for k in range(arity[pc])]
        out=0
        if pc==alloc:out=RAM+targets[args[1]] if args[1]!=fail else 0
        if pc==0x31dd2 and queued:out=RAM+mailbox
        if pc==0x3b2cc:out=pump
        if pc==0x496b2:out=(args[0]-args[1])&0xffffffff
        if pc==0x323b6:c.mem_write(args[3],b'\x13')
        if pc==0x3fa7c:args=[args[0]]+[bytes(c.mem_read(p,2)) for p in args[1:]]
        calls.append((pc,args,out))
        c.reg_write(X0+10,out)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for a in arity:c.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def put(i,fmt,*values):pack_into('<'+fmt,mem,i,*values)
    def seed():
        mem[0x4000:0x6000]=rng.randbytes(0x2000)
        put(0x32b8,'IBBHBBBB',RAM+channels,1,1,247,6,4,3,22)
        put(0x32c8,'IB',RAM+services,7)
        put(0x32d8,'I',RAM+0x4800)
        put(0x4802,'HB',33,1)
        mem[0x6de0]=1
        mem[0x6bf7]=8
        for i in range(6):
            p=streams+i*32
            put(channels+16*i,'BBHBBHBBxxI',i%4+1,0,64+i,11+i,0,33+i%2,9,3+i,RAM+p if i<4 else 0)
            put(p+2,'H',100+i)
            put(p+12,'I',RAM+payload+64*i if i%2 else 0)
            put(p+20,'I',RAM+payload+64*i+16 if i<2 else 0)
            put(p+28,'B',i%3)
        for i in range(22):
            put(services+i*16,'H',i+101)
        for i in range(4):
            put(0x6d60+i*12,'HBBIHH',i+4,0,0,RAM+payload+i*2,2,33+i%2)
            mem[payload+i*2]=i+6
    def run(pc,*args):
        states=[]
        for c in cpus:
            calls.clear()
            c.mem_write(RAM+0x3000,bytes(mem[0x3000:0x7000]))
            v=invoke(c,pc,args,budget=100000)
            result=pc in (0x39c36,0x39d12,0x39d3e,0x39d6e,0x39d9a,0x39f52,0x3a0ec,0x3a1a6,0x3a1f4,0x3a360)
            states.append((v if result else None,calls[:],c.mem_read(RAM+0x3000,0x4000)))
        a,b=states
        if a!=b:raise ValueError(('l2cap',hex(pc),counts[hex(pc)],args,a[:2],b[:2],
            [(hex(i+0x3000),x,y) for i,(x,y) in enumerate(zip(a[-1],b[-1])) if x!=y][:12]))
        mem[0x3000:0x7000]=a[-1]
        counts[hex(pc)]+=1
        return a[0]
    fail=pump=queued=0
    for fail,cap,slots in product((0,0x4c04,0x4c05,0x4c06),range(1,64),range(4)):
        seed()
        mem[0x6bff]=cap
        put(0x32d0,'BB',slots,3)
        run(0x3a21e,7)
    for fail,idx,h,out in product((0,0x4c02),range(-1,22),(33,34),(0,RAM+output)):
        seed()
        put(channels+16,'Hxx',0)
        put(channels+18,'H',0)
        put(channels+66,'H',0)
        rc=run(0x39c36,h,12,RAM+services+idx*16 if idx>=0 else 0,out)
        if not rc and idx>=0:check(mem[0x4d00+28]==idx//16,'service index grouping')
    fail=0
    seed()
    for i in range(150):
        for pc in (0x39d12,0x39d3e,0x39d6e):run(pc,i)
        run(0x39d9a,33+i%2,i)
        run(0x39f52,RAM+services+(i%22)*16)
        run(0x39ed0,RAM+streams+(i%4)*32 if i else 0,RAM+output)
    for i,op in product(range(4),[0,1,6,7,8,9,255]):
        seed()
        run(0x39e78,4+i,33+i%2,op)
        ch=RAM+channels+16*i
        run(0x39f96,ch,op)
        run(0x39fb0,ch)
        run(0x39e24,ch,op)
        run(0x39e4c,ch)
        run(0x39e4c,ch+16)
        run(0x39dd6,ch)
    for pc,h,reason in product([0x39fce,0x3a0aa,0x3a0e6],[33,34,0xfffe],range(10)):
        seed()
        run(pc,h,reason)
    for i in range(600):
        seed()
        mem[0x32bc]=i%4
        run(0x3a0f2,i,65535-i)
        run(0x3a1a6,9,i)
        run(0x3a1d6,i,32)
        check(run(0x3a0ec)==(min(516,i)-4)&65535,'MPS')
        fail=0x4c03 if i%2 else 0
        run(0x3a1f4,i,5)
    for queued,pump,event,opcode,credit in product((0,1),(0,1),(0,1,3,0x8000,0x8003),
            (0,0x1390,0xff90),range(12)):
        seed()
        put(mailbox,'HB',opcode,credit%4)
        mem[0x32c2]=credit
        run(0x3a360,7,event)
    check(len(counts)==23,'L2CAP all entries')
    print('PASS L2CAP channels',sum(counts.values()),dict(counts),flush=True)
