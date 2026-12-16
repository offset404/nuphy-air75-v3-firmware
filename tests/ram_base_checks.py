"""SRAM utilities and clock. Test storage uses a private 48-byte record."""
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

def ram_base_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    traces={cpu:[] for cpu in cpus}
    counts=Counter()
    rng=Random(0x204b8)
    src,dst,record=RAM+0x5000,RAM+0x5100,RAM+0x561c
    def mem(c,p,n):return bytes(c.mem_read(p,n))
    def write(p,data):
        for cpu in cpus:cpu.mem_write(p,data)
    def word(p,value):write(p,pack('<I',value & 0xffffffff))
    def service(c,pc,size,data):
        a,b,p,n=c.reg_read_batch([X0+i for i in range(10,14)])
        trace=traces[c]
        rv=0
        if pc==RAM+0x14e:
            assert n==48 and b==0x500
            trace.append((a,b,n,mem(c,p,n) if a==10 else p==0))
            if a==11 and not fail:c.mem_write(p,page)
            rv=fail
        elif pc==RAM+0x13d6:
            trace.append((a,b))
            rv=0 if fail else dst
        else:trace.append(('scheduler',pc))
        c.reg_write(X0+10,rv)
        c.reg_write(PC,c.reg_read(X0+1))
    for cpu in cpus:
        for off in (0x14e,0x13d6,0x6e8):
            cpu.hook_add(UC_HOOK_CODE,service,begin=RAM+off,end=RAM+off)
    def run(off,*args,value=True):
        results=[]
        for cpu in cpus:
            traces[cpu].clear()
            rv=invoke(cpu,RAM+off,args,budget=300000)
            results.append((rv if value else None,mem(cpu,src,512),mem(cpu,record,48),
                            mem(cpu,RAM+0x30b0,4),list(traces[cpu])))
        assert results[0]==results[1],(hex(off),args,results[0][0],results[1][0],
                                            results[0][-1],results[1][-1])
        counts[off]+=1
        return results[0][0]
    for n in (0,1,2,3,4,7,12,31,32,47,48,63,64):
        for fail in (0,1):
            for mode in range(4):
                data=rng.randbytes(255) if mode else b'a'*255
                write(src,data+b'\0')
                write(dst,rng.randbytes(256))
                p=src if mode!=2 else 0
                q=dst if mode!=3 else 0
                run(0x502,src)
                run(0x548,p,q,n)
                run(0x592,p,97,n)
                run(0x4b8,q,p,n,value=False)
                run(0x548,p,q,n)
                run(0x4f0,q,0x1ff,n,value=False)
                run(0x4d8,q,p,n,value=False)
                run(0x576,dst,src,n,value=False)
                run(0x516,p,n)
    # Exhaust one complete fractional cycle, plus wrap and long-uptime cases.
    for i in range(4096+128):
        delta=i if i<4096 else [0xffffffff,0xfffffff0,0,0x80000000,rng.getrandbits(32)][i%5]
        start=rng.getrandbits(32)
        word(RAM+0x30b0,start)
        word(0x40001038,start+delta)
        assert run(0x2066)==(delta*125+2048)//4096
        if i%64==0 or i>=4096:
            run(0x2058)
            run(0x20b2)
            run(0x20c2,start&65535)
            run(0x20da,start)
            run(0x20ee,value=False)
            assert run(0x2066)==0
    for v in range(256):
        write(record+25,bytes([v,255-v]))
        run(0x2188)
        for slot in (0,1,2,3,4,255):
            write(RAM+0x3110,bytes([slot]))
            run(0x219c,slot)
            run(0x21d4)
            run(0x2204,slot)
    for fail in (0,3):
        for same in (True,False):
            page=rng.randbytes(48)
            write(src,page if same else rng.randbytes(48))
            run(0x2178,dst)
            run(0x21da,value=False)
            run(0x2128,src,value=False)
            assert [v[0] for v in traces[cpus[0]]]==[11,9,10]
    run(0x20fe,value=False)
    for units in (1,2,3):
        run(0x1e24,units,value=False)
        run(0x1ebe,units,value=False)
    run(0x1e16,value=False)
    assert len(counts)==25
    print('PASS SRAM primitives, timing and records',sum(counts.values()),'paired cases',flush=True)
    return counts
