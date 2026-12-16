"""Reassemble actual sequences in two RV32 images. Observe packet buffers,
message fields including untouched padding, queue transfers, pool ownership
and credits. Helpers model the allocation and delivery boundaries only."""
from collections import Counter
from itertools import product
from random import Random
from struct import pack,pack_into,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def hci_receive_diff(before,after,init,invoke):
    cpus=[init(im) for im in (before,after)]
    rng=Random(0x3f816)
    calls,counts=[],Counter()
    alloc,free=RAM+0x13d6,RAM+0x149c
    arity={alloc:2,free:1,0x31d8c:1,0x31e3a:2,0x3b722:3,0x45132:17}
    def service(c,a,size,_):
        n=arity[a]
        args=[c.reg_read(X0+10+k) for k in range(min(n,8))]
        if n>8:args.extend(unpack('<9I',c.mem_read(c.reg_read(X0+2),36)))
        out=0
        if a==alloc:out=RAM+0x5400 if allocate else 0
        if a==0x31d8c:out=RAM+0x5100 if message else 0
        if a==0x45132:out=0x3a
        if a==0x3b722:args[1]=bytes(c.mem_read(args[1],8))
        calls.append((a,args,out))
        c.reg_write(X0+10,out)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        c.mem_map(RAM+0x8000,4096)
        for a in arity:c.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    mem=bytearray(0x8000)
    data=RAM+0x5802
    def seed(credit=1,capacity=251):
        mem[0x4000:0x6000]=rng.randbytes(0x2000)
        mem[0x32c4]=credit
        mem[0x32cc]=0x57
        mem[0x6dd8]=0x43
        mem[0x6de0]=1
        pack_into('<H',mem,0x6bf8,capacity)
        pack_into('<II',mem,0x32d4,RAM+0x4000,RAM+0x4200)
        pack_into('<H',mem,0x4202,12)
        mem[0x4000:0x4030]=bytes(48)
    def run(pc,*args):
        states=[]
        for c in cpus:
            calls.clear()
            c.mem_write(RAM+0x3000,bytes(mem[0x3000:0x7000]))
            if len(args)>8:c.mem_write(RAM+0x8000,pack('<%dI'%(len(args)-8),*args[8:]))
            v=invoke(c,pc,args[:8])
            states.append((v if pc in (0x3f816,0x3fae8) else None,calls[:],c.mem_read(RAM+0x3000,0x4000)))
        a,b=states
        if a!=b:raise ValueError(('HCI receive',hex(pc),counts[hex(pc)],args,a[:2],b[:2],
            [(hex(i+0x3000),x,y) for i,(x,y) in enumerate(zip(a[-1],b[-1])) if x!=y][:12]))
        mem[0x3000:0x7000]=a[-1]
        counts[hex(pc)]+=1
        return a[0]
    allocate=True
    for message,i in product([False,True],range(128)):
        seed()
        h=i*509
        role,kind,status=i%2,i%4,i%5
        run(0x3ef1a,status,h,role,kind,data,6,h,3200,i)
        run(0x3f210,status,h,role,kind,data,data+7,data+21,12,h,256,i)
        run(0x3f16e,12 if role else 13,6,h,1,i)
        run(0x3f42c,h)
        run(0x3f46c)
        run(0x3f56a,h,i)
        run(0x3f74e,i)
        run(0x3f7d6,i,h,65535-h)
        run(0x3fae8,*[rng.getrandbits(32) for _ in range(17)])
    def packet(kind,n):
        return run(0x3f816,link,kind,n,data)
    for message,allocate,link,credit,capacity,length in product([0,1],[0,1],range(1,5),[0,1,255],
            [3,23,251,512],[0,1,2,3,4,5,19,20,21,246,247,248,255]):
        seed(credit,capacity)
        pack_into('<H',mem,0x5802,length)
        packet(2,length+4)
        packet(2,length+5)
        packet(0,0)
        packet(1,3)
        if not length:continue
        seed(credit,capacity)
        pack_into("<H",mem,0x5802,length)
        packet(2,4)
        if credit and allocate and length+4<=capacity:
            if length>=2:packet(1,length-1)
            check(packet(1,1)==0,'assembled message')
            check(not mem[0x4000+12*(link-1)+10],'released or sent')
    message=allocate=1
    for i in range(512):
        seed(3)
        link=1+i%4
        pack_into('<H',mem,0x5802,200)
        packet(2,8)
        if i%2:packet(2,12)
        packet(1,i%230+1)
    check(len(counts)==10,'all HCI receive entries')
    print('PASS HCI receive',sum(counts.values()),dict(counts),flush=True)
