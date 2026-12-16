"""Host peer record lifecycle. Both RV32 CPUs run the real list lookup,
registration, assignment, notification, teardown and key-selection logic.
Controlled callbacks model the scheduler and GAP service boundary."""
from collections import Counter
from itertools import product
from random import Random
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def peer_diff(before,after,init,invoke):
    cpus=[init(i) for i in (before,after)]
    rng=Random(0x3b74a)
    mem=bytearray(0x8000)
    calls,counts=[],Counter()
    table,session,material,addr=0x4000,0x5200,0x5500,0x5c00
    listener,next_phase=RAM+0x7400,RAM+0x7404
    alloc,free=RAM+0x13d6,RAM+0x149c
    arity={alloc:2,free:1,listener:2,next_phase:1,0x47bcc:3,0x324a6:2,0x3228e:3,0x3211a:2,
           0x340ac:8,0x31d8c:1,0x31e3a:2,0x3fab0:4}
    def service(c,pc,size,_):
        args=[c.reg_read(X0+10+k) for k in range(arity[pc])]
        out=0
        if pc==alloc:out=RAM+table if args[1]==0x9001 else (RAM+0x5a00 if available else 0)
        if pc==0x31d8c:out=RAM+0x5900 if available else 0
        if pc==0x47bcc:
            # A successful lookup returns the actual 6 address bytes.
            c.mem_write(args[2],bytes(c.mem_read(args[1],6)))
            args=args[:2]
        if pc==0x3fab0:
            args=[args[0]]+[bytes(c.mem_read(a,n)) for a,n in zip(args[1:],(8,2,16))]
            out=37
        if pc==next_phase:c.mem_write(args[0]+3,b'\x2f')
        calls.append((pc,args,out))
        c.reg_write(X0+10,out)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        c.mem_map(RAM+0x8000,4096)
        c.mem_write(listener,b"\x67\x80\0\0"*2)
        for a in arity:c.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def put(p,fmt,*args):pack_into('<'+fmt,mem,p,*args)
    void=(0x3b74a,0x3b788,0x3bd3c,0x3be16,0x3be94,0x3bef4,0x3bf28,0x339ee)
    def run(pc,*args):
        states=[]
        for c in cpus:
            calls.clear()
            c.mem_write(RAM+0x2418,bytes(mem[0x2418:0x7000]))
            if len(args)>8:c.mem_write(RAM+0x8000,pack('<II',*args[8:]))
            v=invoke(c,pc,args[:8],budget=100000)
            states.append((None if pc in void else v,calls[:],c.mem_read(RAM+0x2418,0x7000-0x2418)))
        a,b=states
        if a!=b:raise ValueError(('peer',hex(pc),counts[hex(pc)],args,a[:2],b[:2],
            [(hex(i+0x2418),x,y) for i,(x,y) in enumerate(zip(a[-1],b[-1])) if x!=y][:12]))
        mem[0x2418:0x7000]=a[-1]
        counts[hex(pc)]+=1
        return a[0]
    def seed(n=3):
        mem[0x4000:0x6000]=rng.randbytes(0x2000)
        put(0x32d8,'I',RAM+table)
        put(0x6de0,'B',n)
        put(0x6d90,'12I',*([0]*12))
        put(0x6ddb,'B',7)
        for i in range(n):
            p=table+i*60
            put(p,'BBHBB6sB',i,0,50+i,1,0,bytes([i])*6,4 if i&1 else 8)
            put(p+44,'IIII',RAM+material if i&1 else 0,2<<i,0,0)
    available=True
    for option in range(256):
        seed()
        mem[0x6bff]=option
        run(0x3b788)
        check(run(0x3b9b8)==(option&3)+(option>>2),'peer capacities')
    for n in range(9):
        seed(n)
        for i in range(13):check(run(0x3b9c2,listener)==(19 if i==12 else 0),'listener capacity')
        run(0x3b74a,0x37,4)
        for i in range(10):
            for fn,arg in [(0x3b932,i),(0x3b96e,50+i),(0x3ba36,50+i),(0x3bc4c,2<<i)]:
                run(fn,arg)
            mem[addr:addr+6]=bytes([i])*6
            run(0x3b8b4,RAM+addr)
        for fn in [0x3b986,0x3bafc,0x3bb3e]:run(fn)
        for i in range(n):
            run(0x3ba7e,50+i,247)
            check(run(0x3ba7e,50+i,247)==1,'same MTU')
            run(0x3b9ea,50+i)
        check(run(0x3b9ea,0x401)==2,'absent handle')
        for i in range(n+1):
            args=(i,20+i,1,i&1,RAM+addr,4,6+i,12+i,300+i,247-i)
            check(run(0x3bb9a,*args)==(0 if i<n else 0x15),'add peer')
            if i<n:check(run(0x3bb9a,*args)==17,'duplicate peer')
        check(run(0x3bafc)==n,'live peripheral count')
    for index in range(128):run(0x3402a,index)
    for available in (0,1):
        for timeout,handle in product((0,1,65535),(50,53)):
            seed()
            put(0x6c78+36,'H',timeout)
            run(0x3bd3c,handle)
            run(0x339ee,1,handle)
        for length,key,nonce in product(range(17),(0,RAM+addr),(0,RAM+addr+16)):
            run(0x3bd76,50,key,0x4567,nonce,length)
    available=True
    for role,state in product(range(2),range(256)):
        seed()
        put(table+52,'I',RAM+session)
        put(session,'HBB',50,role,state)
        run(0x3bc82)
        run(0x3bcf4)
    for fn,role,stage,mask,cb in product((0x3be16,0x3be94,0x3bef4,0x3bf28,0x3bf80),
            (0,1),(0,0x21,0x22,0x27,0x2a,0x2f,0x53,0x55),range(8),(0,1)):
        seed()
        put(table+52,'I',RAM+session)
        put(session,'HBB',50,role,stage)
        put(session+0x28,'I',RAM+material)
        put(session+0x6c,'I',RAM+material+32)
        put(material+4,'H',mask)
        put(material+32+20,'H',7)
        put(session+0x70,'5I',*[RAM+material+100+k*32 if mask&(1<<(k%3)) else 0 for k in range(5)])
        put(0x32e0,'II',RAM+0x5700,RAM+0x5700)
        put(0x5704,'I',next_phase if cb else 0)
        if fn==0x3be16:run(fn,RAM+table)
        elif fn==0x3bf28:run(fn)
        else:run(fn,50,cb)
    check(len(counts)==26,'peer coverage')
    print('PASS peer records',sum(counts.values()),dict(counts),flush=True)
