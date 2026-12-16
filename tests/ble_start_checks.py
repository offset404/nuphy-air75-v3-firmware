"""Transport startup and packet queue. Model board callbacks in RV32 RAM only."""
from collections import Counter
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def ble_start_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    traces={c:[] for c in cpus}
    records={c:None for c in cpus}
    counts=Counter()
    cfg=RAM+0x567c
    queue=RAM+0x58dc
    scratch=RAM+0x4900
    alternate=RAM+0x7a00
    shutdown=alternate+4
    rng=Random(0x2c8cc)

    def write(addr,value):
        for c in cpus:c.mem_write(addr,value)
    def word(addr,value):
        write(addr,pack('<I',value))
    def read32(cpu,addr):
        return unpack('<I',cpu.mem_read(addr,4))[0]

    # Actual copy, fill, strlen, elapsed_ms, service startup and callback
    # dispatch run as firmware. Storage and asynchronous peripherals are local.
    noargs=[0x2aab0,0x2dca0,0x2ebf8,0x31c1e,shutdown,0x270d6,0x49588,
            0x2d9d4,0x2fc2c,0x2b0f4,0x20002058,0x2d9a6,0x2c996,0x272f6,0x2ca24,0x2a78e]
    arity={pc:0 for pc in noargs}
    arity.update({0x2ab9a:2,0x3194e:2,alternate:2,0x2c968:1,0x2fc84:2,0x2cece:4,0x20002204:1})
    def service(cpu,pc,size,_):
        a,b,c,d=[cpu.reg_read(X0+i) for i in range(10,14)]
        result=0
        if pc==0x20002178:
            cpu.mem_write(a,records[cpu])
            args=(records[cpu],)
        elif pc==0x20002128:
            records[cpu]=bytes(cpu.mem_read(a,48))
            args=(records[cpu],)
        elif pc==0x154ce:
            check((b,c)==(0,200),'Name buffer size')
            cpu.mem_write(a,bytes(c))
            args=(b,c)
        elif pc==0x20fa6:
            check(cpu.mem_read(b,200)==bytes(200),'Uncleared device name')
            cpu.mem_write(b,name)
            args=(a,name)
            result=len(name)
        elif pc==0x2e758:
            address,n,renew=unpack('<IIB',cpu.mem_read(a,9))
            check(address==cfg+32 and n==len(name),'Advertising name descriptor')
            args=(address,n,renew,bytes(cpu.mem_read(address,n)))
        elif pc==0x2951c:
            nargs={0x57fbc:1,0x57f88:2,0x57f60:2,0x57f9c:3,0x57290:1,0x572b8:2}[a]
            args=(a,b,c)[:nargs]
        else:
            args=(a,b,c,d)[:arity[pc]]
            if pc in (0x2aab0,0x2ca24):result=slot
            if pc==0x20002204:result=trial%2
            if pc in (0x3194e,alternate):result=receiver_result
            if pc==0x20002058:result=counter
            if pc in (0x2d9a6,0x2ebf8) and transition:
                cpu.mem_write(cfg+4,pack('<I',2))
            if pc==0x2fc84 and a and b>=56:
                cpu.mem_write(a,status)
                result=status_result
        traces[cpu].append((hex(pc),*args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    write(alternate,bytes.fromhex('6780000067800000'))
    for cpu in cpus:
        for pc in (*arity,0x20002178,0x20002128,0x154ce,0x20fa6,0x2e758,0x2951c):
            cpu.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)

    def compare(pc,*args,returns=False):
        results=[]
        for cpu in cpus:
            traces[cpu].clear()
            results.append(invoke(cpu,pc,args,budget=200000))
        x,y=cpus
        if traces[x]!=traces[y]:
            mismatch=next((i for i,(a,b) in enumerate(zip(traces[x],traces[y])) if a!=b),
                          min(len(traces[x]),len(traces[y])))
            raise ValueError((hex(pc),trial,mismatch,traces[x][mismatch:mismatch+2],
                              traces[y][mismatch:mismatch+2]))
        if returns:check(results[0]==results[1],f'Return {pc:x} trial {trial}: {results}')
        check(records[x]==records[y],'Settings record differs')
        a,b=(c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus)
        if a!=b:
            raise ValueError((hex(pc),trial,[(hex(RAM+0x2418+i),v,w)
                              for i,(v,w) in enumerate(zip(a,b)) if v!=w][:10]))
        counts[pc]+=1
        return results[1]

    def setup():
        write(cfg,rng.randbytes(232))
        word(cfg+4,app)
        word(cfg+8,rng.choice([0,1,1,2]))
        word(cfg+28,reuse)
        write(RAM+0x3118,pack('<IIB3xIB',shutdown if trial%9 else 0,alternate,
                              trial&255,start,enabled))
    for trial in range(288):
        slot=(trial//4)%4
        app=[1,1,2,3,0,2][trial%6]
        reuse=trial%3
        name=b'N'*[0,1,14,32,128,199][(trial//3)%6]
        transition=trial%7==0
        counter=rng.choice([0,1,0xa8bfffff,rng.randrange(0xa8c00000)])
        start=rng.choice([0,counter,1,0xa8bfffff,rng.randrange(0xa8c00000)])
        enabled=rng.randrange(2)
        status=rng.randbytes(56)
        status_result=rng.choice([1,0x42,0xffffffff])
        receiver_result=rng.getrandbits(32)
        source=rng.randbytes(48)
        for cpu in cpus:records[cpu]=source
        addr=unpack('<I',source[20:24])[0]
        compare(0x2c8cc,source[24] if trial%2 else 0x1fe,addr^(trial%3))
        setup()
        compare(0x2c928,addr,reuse,returns=True)
        compare(0x2ca34,scratch)
        check(cpus[1].mem_read(scratch,232)==cpus[1].mem_read(cfg,232),'Snapshot')
        compare(0x2c9f0)
        compare(0x2ca74,scratch+1 if trial%13 else 0,55 if trial%9==0 else 56,returns=True)
        setup()
        compare(0x2cbb6)
        setup()
        compare(0x2cbfa,returns=True)
        setup()
        compare(0x2ccda)
        setup()
        compare(0x2ceda)
        setup()
        compare(0x2cd2a,3,addr,0x235c4,returns=True)
        setup()
        compare(0x2cde2,trial%4,rng.choice([0,0,1,3]),returns=True)

    # Every state of the circular index, including tail 99 wrapping to zero,
    # full and malformed pushes. Stale length fields survive reset.
    for trial in range(400):
        write(queue,rng.randbytes(4408))
        tail=trial%100
        head=(tail+1)%100 if trial<100 else rng.randrange(100)
        write(queue,pack('<II',head,tail))
        n=trial%29 if trial<200 else rng.choice([0,1,27,28,29,255,0xffffffff])
        dest=queue if trial<200 or trial%9 else 0
        data=scratch if trial<200 or trial%5 else 0
        compare(0x2cf9c,dest,trial,data,n,trial^0xaabbccdd,returns=True)
        if trial%4==0:compare(0x2cf18,queue)

    compare(0x2cf18,queue)
    for trial in range(100):
        result=compare(0x2cf9c,queue,trial,scratch,trial%29,trial+1,returns=True)
        check(result==(0xffffffff if trial==99 else 0),'Queue usable capacity')
    # Cross-module path from the keyboard's four channel keys. Keep both the
    # transport selection table and BLE gate real. Only leaf services are modeled.
    name=b'Air75'
    for trial in range(96):
        target=trial%4
        pair=bool(trial&4)
        app=1+((trial//8)%2)
        slot=(target+1)%4
        transition=False
        setup()
        write(RAM+0x2e1c,bytes([slot,slot,slot,0]))
        key=RAM+0x39f0+12*target
        write(key,pack('<B3xIB3x',int(pair),30 if pair else 1,0))
        compare(0x23680,target)
        new_mode=(target+1)&3
        check(cpus[1].mem_read(RAM+0x2e1c,3)==bytes([new_mode])*3,'Mode mirror')
        table=0x57bc4 if target==3 else 0x57390
        check(read32(cpus[1],RAM+0x2fa8)==table,'Channel transport table')
        called=[e[0] for e in traces[cpus[1]]]
        if target<3:
            check('0x49588' in called,'BLE controller not started')
            check(cpus[1].mem_read(RAM+0x3120,1)==bytes([int(pair)]),'Pairing flag')
        elif pair:
            check('0x3194e' in called and '0x2c968' in called,'Receiver callbacks')
            check(read32(cpus[1],cfg+16)==0x71764129,'Receiver address')
        else:
            check('0x2cece' in called,'Receiver selection')
    return {hex(k):v for k,v in counts.items()}
