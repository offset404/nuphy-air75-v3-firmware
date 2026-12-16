"""Verify GATT initialization, handle assignment, registration and queue
dispatch. Count only initialized fields inside temporary service records."""
from itertools import product
from collections import Counter
from struct import pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM
from att_checks import TABLE,DEFAULTS,GATT,REPLY,INPUT,ALLOC,FREE,CCCD,LIST,SCRATCH,PEER,ATTR,SERVICE

def gatt_server_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    calls,counts=[],Counter()
    mem=bytearray(0x8000)
    record=RAM+0x5e00
    slab=RAM+0x5100
    arity={ALLOC:2,FREE:1,0x31dd2:1,0x31d60:1,0x36fd8:0,0x37bec:1,0x37b9c:1,0x384e8:5,0x3898a:4,
           0x37510:4,0x374e0:1,0x37742:2,0x3756c:2,0x49ac6:2,0x499ba:2,0x49cd4:2,0x49d30:2,
           0x375c6:5,0x38076:2,0x38a4c:8,0x38ea4:2,0x393a6:2,0x38d36:2,0x3918a:2,
           0x38394:3,0x38286:2,0x38168:2}
    alloc={0x4701:slab,0x4702:record,0x4703:SCRATCH,0x4705:record+24}
    def service(c,pc,size,_):
        a=[c.reg_read(X0+10+i) for i in range(arity[pc])]
        out=0
        if pc==ALLOC:out=0 if a[1]==fail else alloc[a[1]]
        if pc==0x31dd2:out=INPUT if queued else 0
        if pc==0x37bec:out=slab if a[0]==7 else 0
        if pc==0x384e8:
            c.mem_write(a[4],b'\x03\0')
            a.pop()
            out=ATTR
        if pc==0x38076:
            c.mem_write(a[1],b'\x03\0')
            a.pop()
            out=ATTR if found else 0
        if pc==0x375c6:
            c.mem_write(a[3],b'\x16\0')
            a[3]=None
            out=0 if fail else slab
        if pc==0x38a4c:
            c.mem_write(a[4],b'\x02\0')
            out=code
        if pc in (0x38ea4,0x393a6,0x38d36,0x3918a,0x38394,0x38286,0x38168):
            c.mem_write(a[1],b'\x04\0')
            if pc==0x38394:c.mem_write(a[2],bytes([found]))
            a=a[:1]
            out=code
        if pc in (0x49ac6,0x499ba,0x49cd4,0x49d30):out=pending
        if pc==0x37510:out=blocked
        calls.append((pc,a,out))
        c.reg_write(X0+10,out)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in arity:c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def put(p,fmt,*v):pack_into('<'+fmt,mem,p-RAM,*v)
    def seed(n=3):
        mem[0x2418:0x7000]=bytes(0x7000-0x2418)
        mem[0x5000:0x6000]=b'\xa7'*4096
        mem[0x6de1]=n
        mem[0x6de0]=1
        put(RAM+0x32d8,'I',PEER)
        put(PEER+2,'HB',7,1)
        put(TABLE+4,'I',CCCD)
        put(DEFAULTS,'B11xH',6,1)
        put(ATTR,'B3xI4xI',2,0x59764,CCCD)
        for i in range(n):put(CCCD+4*i,'HBB',7+i,2,9)
    def run(pc,*args):
        states=[]
        for c in cpus:
            calls.clear()
            c.mem_write(RAM+0x2418,bytes(mem[0x2418:0x7000]))
            v=invoke(c,pc,args,budget=100000)
            result=v if pc in (0x39554,0x39654,0x396d0,0x3979e,0x398cc) else None
            data=c.mem_read(RAM+0x2418,0x7000-0x2418)
            # The padding byte at service+3 comes from a local stack record.
            # Check it only for calls passing an explicit, initialized Service.
            if pc in (0x39654,0x396d0):data[0x5e07-0x2418]=0
            states.append((result,calls[:],data))
        a,b=states
        if a!=b:raise ValueError(('GATT',hex(pc),counts[hex(pc)],args,a[:2],b[:2],
            [(hex(i+0x2418),x,y) for i,(x,y) in enumerate(zip(a[-1],b[-1])) if x!=y][:10]))
        mem[0x2418:0x7000]=a[-1]
        counts[hex(pc)]+=1
        return a[0]
    fail=code=pending=blocked=0
    found=queued=1
    for n in range(12):
        seed(n)
        run(0x37566,0x37e8e)
        run(0x37926,CCCD)
        run(0x3979e)
        run(0x39898,6)
        run(0x396fc,n)
        run(0x396d0,n)
        run(0x396d0,1)
    for handle,reason in product((7,8,9,10,65535),range(4)):
        seed()
        run(0x3972a,handle,reason)
        run(0x39702,handle,CCCD)
    for fail,base,n,key,uuid in product((0,0x4702,0x4705),(0,1,65533,65535),(0,1,3),(6,7,16,17),(0x59764,0x5976c,0x59748)):
        seed()
        put(DEFAULTS+12,'H',base)
        put(ATTR+4,'I',uuid)
        put(SERVICE,'HBBI',n,key,22,ATTR)
        run(0x39554,SERVICE)
        put(TABLE+12,'I',0)
        put(DEFAULTS+12,'H',base)
        run(0x39654,ATTR,n,key,LIST)
    for opcode,fail,code,pending,blocked,found,status in product(range(0,27,2),
            (0,0x4703,0x4704),(0,7,22),(0,1),(0,1),(0,1),(0,20)):
        seed()
        put(INPUT,'BBHB3xHH',0xb0,status,7,opcode,64,3)
        put(RAM+0x32be,'H',23)
        if fail==0x4704:put(TABLE+8,'I',SCRATCH)
        run(0x398cc,6,0x8003)
    for queued,events in product((0,1),(0,1,0x8000)):
        seed()
        run(0x398cc,6,events)
    check(len(counts)==11,'GATT server entry coverage')
    print('PASS GATT server',sum(counts.values()),dict(counts),flush=True)
