"""GAP, controller, ATT service adapters. Inspect request values before a service runs."""
from collections import Counter
from struct import pack
from random import Random
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

def link_services_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    calls={cpu:[] for cpu in cpus}
    rng=Random(7503192)
    counts=Counter()
    data,peer,msg,node,methods=[RAM+n for n in (0x4600,0x4800,0x4900,0x4b00,0x4c00)]
    services={0x3228e:3,0x31c1e:0,0x3b932:1,0x3fa6c:2,0x31d8c:1,0x31e3a:2,
              0x3c9ee:2,0x3b828:1,0x3c0cc:2,0x3b986:0,0x3402a:1,0x3fb46:4,
              0x3fb3a:4,0x3fb4a:5,0x3fb42:2,0x3fb4e:2,0x323b6:4,0x37d34:1,0x374ae:1}
    def read(c,p,n):return bytes(c.mem_read(p,n))
    def write(p,b):
        for c in cpus:c.mem_write(p,b)
    def word(p,v):write(p,pack('<I',v))
    def service(c,pc,_,user):
        args=list(c.reg_read_batch([X0+10+i for i in range(services[pc])]))
        out=case%13
        if pc in (0x3b932,0x3b828,0x37d34):out=peer if case%2 else 0
        elif pc==0x31d8c:out=msg if case%3 else 0
        elif pc==0x3c0cc:args[1]=read(c,args[1],1)
        elif pc==0x3402a:out=0 if case%7==0 else (args[0]*271+case)&65535
        elif pc==0x374ae:c.mem_write(args[0],b'\xff')
        calls[c].append((pc,*args,out))
        c.reg_write(X0+10,out)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in services:c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def run(pc,*args,value=True):
        results=[]
        for c in cpus:
            calls[c].clear()
            rv=invoke(c,pc,args)
            results.append((rv if value else None,list(calls[c]),read(c,RAM+0x2418,0x7000-0x2418)))
        if results[0]!=results[1]:
            left,right=results
            at=next((hex(RAM+0x2418+i) for i,(a,b) in enumerate(zip(left[2],right[2])) if a!=b),None)
            raise ValueError((hex(pc),case,args,left[:2],right[:2],at))
        counts[pc]+=1
        return results[0][0]
    for case in range(64):
        b=rng.randrange(256)
        write(data,rng.randbytes(64))
        write(peer,rng.randbytes(64))
        write(msg,rng.randbytes(16))
        write(RAM+0x2e90,bytes([b]))
        run(0x3192a,0x3192a,value=False)
        run(0x3193c,0x3192a,0x31d38,0x3193c,0,value=False)
        run(0x31d38,value=False)
        run(0x332f0)
        run(0x332f4,b,case)
        for addr in (0x3345a,0x33460,0x33466,0x3346c):
            run(addr,data if case&1 else 0,value=False)
        run(0x33c9a,b,data,value=False)
        run(0x3409e,b,value=False)
        assert read(cpus[0],RAM+0x6dda,1)==bytes([b])
        run(0x340a8,data,peer)
        run(0x344ba,case,b)
        run(0x344e4)
        run(0x34c94,case%2)
        run(0x35d24)
        run(0x35d54)
        write(RAM+0x6ddc,bytes([case]))
        run(0x36340,value=False)
        run(0x3634c)
        run(0x36366,value=False)
        run(0x369e8,b,value=False)
        run(0x36a22,b,value=False)
        run(0x374a2,0x37dae,data,case,data+2)
        run(0x378c2)
        run(0x37946)
        write(RAM+0x6de1,b'\x03')
        write(data,pack('<HBBHBBHBB',1,b,0,3,case,0,5,b,0))
        run(0x37a20,case%8,data)
        word(RAM+0x32b4,node if case%4 else 0)
        write(node,pack('<IHHIIHHI',node+12,13,0,methods,0,17,0,methods+16))
        word(methods+8,data)
        word(methods+24,peer)
        for handle in (13,17,18):
            run(0x37c1c,handle)
            run(0x37c34,handle)
            run(0x37d50,handle)
            run(0x37d68,handle)
        run(0x37dae,data,value=False)
        word(RAM+0x6f68,peer)
        run(0x41fa4,value=False)
    for i in (*range(512),0xffffffff,0x80000000):
        run(0x334fe,i)
        run(0x421b2,i)
    assert len(counts)==34
    print('PASS GAP, ATT and radio adapters',sum(counts.values()),'paired cases',flush=True)
    return counts
