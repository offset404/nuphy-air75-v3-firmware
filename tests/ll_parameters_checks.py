"""Exercise link control against isolated original and rebuilt RV32 CPUs.

Use RAM buffers for both directions. The radio preamble setter is the only
synthetic service. The two feature exchanges and the length negotiation
execute all callees, including the original payload-capacity arithmetic.
"""
from random import Random
from collections import Counter
from itertools import product
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

def ll_parameters_diff(before,after,init,invoke):
    rng=Random(0x40434)
    cpus=[init(b) for b in (before,after)]
    counts=Counter()
    start=RAM+0x4800
    trace=[]
    def preamble(cpu,pc,size,user):
        trace.append(tuple(cpu.reg_read(X0+10+i) for i in range(4)))
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for cpu in cpus:cpu.hook_add(UC_HOOK_CODE,preamble,begin=0x424de,end=0x424de)
    def compare(fn,role=0,state=1,length=1,payload=None,options=(),missing=False):
        mem=bytearray(rng.randbytes(0x300))
        settings=rng.randbytes(96)
        mem[11],mem[16],mem[22]=role,state,length
        mem[0x146:0x148]=bytes([rng.randrange(3),rng.randrange(3)])
        pack_into('<II',mem,0x110,0 if missing else start+0x280,start+0x200)
        if payload is not None:mem[0x203:0x203+len(payload)]=payload
        for offset,data in options:
            mem[offset:offset+len(data)]=data
        results=[]
        for cpu in cpus:
            trace.clear()
            cpu.mem_write(start,bytes(mem))
            cpu.mem_write(RAM+0x6ea0,settings)
            rv=invoke(cpu,fn,(start,))
            results.append((None if fn==0x4cb40 else rv,bytes(cpu.mem_read(start,len(mem))),trace[:]))
            check(cpu.mem_read(RAM+0x6ea0,len(settings))==settings,'capabilities overwritten')
        a,b=results
        if a!=b:
            diff=[(hex(i),x,y)for i,(x,y) in enumerate(zip(a[1],b[1]))if x!=y]
            raise ValueError(('LL parameters',hex(fn),counts[hex(fn)],role,state,length,
                              mem[0x203:0x21a].hex(),a[0],b[0],a[2],b[2],diff[:15]))
        counts[hex(fn)]+=1
    # Wrong lengths and wrong roles matter: for several opcodes a no-op
    # returns success, while others reject with an error.
    targets={
        0x40434:(0,[]),0x4055c:(1,[]),0x4063c:(12,[0x40,0x44]),0x40712:(2,[]),
        0x40736:(13,[0x20]),0x407d6:(1,[0x23]),0x40804:(1,[0x2b,0x2d]),
        0x40848:(2,[0x30,0x40,0x4a,0x50,0x55,0x65,0x75,0x85]),
        0x40974:(1,[]),0x409a0:(1,[0x35,0x37]),0x40a12:(6,[0x3a]),
        0x40ab8:(2,[0x20,0x23,0x40,0x44,0x55,0x65,0x7a,0x85]),
        0x40b6a:(1,[0x4a]),0x40bbe:(1,[0x4a]),0x40bf0:(3,[0x40,0x48,0x55]),
        0x40d98:(3,[0x55]),0x40eec:(5,[0x55,0x58]),0x40f76:(3,[]),0x40fa2:(2,[]),
        0x41038:(2,[]),0x4107a:(2,[0x75]),0x410c4:(5,[0x85]),0x411a2:(5,[]),
        0x4124e:(4,[]),0x41300:(0,[]),0x413d2:(0,[]),0x414ac:(11,[]),
        0x414e6:(24,[0x40]),0x415d8:(24,[0x20,0x40]),0x416c6:(9,[]),
        0x4cb40:(0,[]),0x4cb9a:(0,[])}
    for fn,(size,states) in targets.items():
        for role,state,n in product((0,1),[1,0xff]+states,range(24)):
            compare(fn,role,state,size if n>3 else (size+n+1)&255,
                    missing=(fn in (0x41300,0x413d2) and n%3==0))
    for op,state in product(range(256),(0x30,0x40,0x4a,0x50,0x55,0x65,0x75,0x85)):
        compare(0x40848,0,state,2,bytes([op]))
    for lo,hi,latency,timeout,period in product((5,6,8,3200),(8,3200,3201),
          (0,1,499,500),(1,2,3200,3201),(0,9)):
        frame=pack('<HHHHB',lo,hi,latency,timeout,period)
        options=[(0x3a,pack('<HHH',lo,latency,timeout)),(0x108,b'\x02'),(17,b'\0')]
        for fn,role,state in [(0x40464,0,1),(0x414e6,0,64),(0x415d8,1,1),(0x415d8,0,32)]:
            compare(fn,role,state,24,frame,options)
    for rx,rt,tx,tt in product((26,27,251,252),(327,328,17040,17041),
                               (26,27,251,252),(327,328,17040,17041)):
        for fn in [0x405ae,0x41b88,0x41bf0]:
            compare(fn,0,0x50,9,pack('<HHHH',rx,rt,tx,tt),[(0x108,b'\x20')])
    for tx,rx,interval,short in product(range(3),range(3),(0,6,30,65535),(False,True)):
        limits=pack('<HHHH',210,2120,210,2120)
        compare(0x4cb9a,options=[(0x146,bytes([tx,rx])),(0x3a,pack('<H',interval)),
                (0x1b4,limits*3),(0x148,pack('<H',int(short)))])
    for tx,rx,p,q in product(range(8),range(8),range(8),range(8)):
        opts=[(0x144,bytes([tx,rx])),(0x11,bytes([0]))]
        compare(0x40d98,0,0x55,3,bytes([q,p]),opts)
        if tx==rx:compare(0x40bf0,0,1,3,bytes([q,p]),opts)
    for a,b in product(range(8),repeat=2):
        compare(0x40eec,1,0x55,5,bytes([a,b]))
    for v in range(256):
        compare(0x411a2,1,1,5,bytes([v,0,127,0]))
        compare(0x40fa2,1,1,2,bytes([v]))
    for enabled,low,high,iv in product((0,1,2),(4,5,150,151),(4,5,150,151),(0,1,160)):
        compare(0x4124e,1,1,4,bytes([enabled,low,high]),[(0x10c,b'\x80'),(0x3a,pack('<H',iv))])
    check(len(counts)==36,'LL entry coverage')
    print('PASS link parameters',sum(counts.values()),dict(counts),flush=True)
