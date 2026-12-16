"""Run the peer table, CCCD update and Battery Service as one subsystem.
Only allocation, notification submission, release and the user's callback
are emulated. Real link slots, subscription lookup and event callbacks run."""
from pcmap import code as mapped_pc
from collections import Counter
from itertools import product
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

def battery_service_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    traces={c:[] for c in cpus}
    rng=Random(0x2d060)
    counts=Counter()
    attr,uuid,payload,clients,links,params,out,buf=[RAM+x for x in
        (0x4800,0x4811,0x4821,0x5764,0x5800,0x5a00,0x5b00,0x5c00)]
    callback=RAM+0x1f50
    def event(c,pc,n,_):
        a,b,d,e,f=c.reg_read_batch([X0+i for i in range(10,15)])
        if pc==callback:
            traces[c].append(('callback',a))
            return
        if pc==0x375c6:
            value=0 if fail==1 else buf
            traces[c].append(('allocate',a,b,d,e,f,value))
        elif pc==0x387ee:
            value=22 if fail==2 else 0
            traces[c].append(('notify',a,bytes(c.mem_read(b,8)),bytes(c.mem_read(buf,1)),d,value))
        else:
            value=0
            traces[c].append(('free',bytes(c.mem_read(a,8)),b))
        c.reg_write(X0+10,value)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in (0x375c6,0x387ee,0x37742,callback):
            c.hook_add(UC_HOOK_CODE,event,begin=pc,end=pc)
    def put(addr,data):
        for cpu in cpus:cpu.mem_write(addr,data)
    def run(entry,*args,status=True):
        result=[]
        for cpu in cpus:
            traces[cpu].clear()
            result.append(invoke(cpu,entry,(mapped_pc(cpu,args[0]),) if entry==0x3baa6 else args))
        case=(hex(entry),args,counts[hex(entry)])
        if status:check(result[0]==result[1],str((case,result)))
        x,y=map(traces.get,cpus)
        if x!=y:raise ValueError((case,x,y))
        x,y=[c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus]
        if x!=y:raise ValueError((case,[(hex(0x2418+i),a,b)for i,(a,b) in enumerate(zip(x,y))if a!=b][:8]))
        counts[hex(entry)]+=1
        return x
    put(attr,pack('<IIHHI',2,uuid,0,4,clients))
    put(RAM+0x32d8,pack('<I',links))
    put(RAM+0x27ae,pack('<H',0x54))
    put(RAM+0x27ce,pack('<H',0x56))
    put(RAM+0x27de,pack('<H',0x57))
    put(RAM+0x2e30,pack('<H',0x1234))
    fail=0
    for slots in (0,1,4):
        put(RAM+0x6de0,bytes([slots,slots]))
        put(clients,pack('<HBB',65535,0,0x7f)*4)
        for i,id_ in enumerate([2,7,0xffff,11]):
            put(links+i*60,pack('<HHB',i,id_,1)+bytes(55))
        for sub,listener,offset,size,flags in product((0x2902,0x2908),(0,callback),(0,1),(0,1,2,3),(0,1,2,256)):
            for cpu in cpus:cpu.mem_write(RAM+0x3134,pack('<I',mapped_pc(cpu,listener)))
            put(uuid,pack('<H',sub))
            put(payload,pack('<H',flags))
            run(0x2d060,2,attr,payload,size,offset)
        for id_,value in product((2,7,9,11,0xffff),(0,1,2,3,0xff,0xf300)):
            put(payload,pack('<H',value))
            run(0x37a74,id_,attr,payload,2,0,0xff)
            run(0x37a38,id_,clients,value)
            run(0x378c6,id_,clients)
        for id_,event_id in product((2,7,0xfffe,9,0xffff),range(4)):
            run(0x3b828,id_)
            run(0x3ba4e,id_,event_id)
            run(0x2d2b0,id_,event_id,status=False)
        for visitor in (0,callback):run(0x3baa6,visitor,status=False)
        for id_,value,bound,authenticated in product((2,7,0xfffe),(0,1,2,16,18,255),(0,7,16,17),(0,1)):
            put(links+4,bytes([value]))
            put(links+44,pack('<I',params if bound else 0))
            put(params+26,b'\x10')
            run(0x3b858,id_,bound,authenticated)
    for fail,active,subscribed,ready in product((0,1,2),(0,1),(0,1),(0,1)):
        put(links+4,bytes([active]))
        put(RAM+0x3142,bytes([ready]))
        for i,client in enumerate((2,7,11,19)):
            put(clients+i*4,pack('<HBB',client,subscribed,0x55))
        for percent in [0,1,50,100,255]:
            run(0x2d286,percent)
            run(0x2d128,links,status=False)
            for field in range(5):
                put(out,rng.randbytes(10))
                run(0x2d216,field,out)
                put(payload,bytes([(percent+field)&255]))
                run(0x2d1d6,field,1,payload)
    print('PASS Battery Service',sum(counts.values()),dict(counts),flush=True)
