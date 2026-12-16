"""Compare the two RV32 runtime helpers and link-layer address setup.
The block answer and initialization subroutine are fixtures. Ordinary
address generation runs the stock and rebuilt pseudorandom generators."""
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_PC as PC, UC_RISCV_REG_X0 as X0
from emulate import RAM
from port import check

def identity_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    rng=Random(0x5173c)
    counts=Counter()
    mask=(1<<32)-1
    for count in list(range(96))+[127,128,255,0x7fffffff]:
        n=count if count<32 else 32+(count&31)
        for value in [0,1,1<<63,(1<<64)-1]+[rng.getrandbits(64) for _ in range(12)]:
            for fn,goal in [(0x51940,value>>n),(0x5196c,(value<<n)&((1<<64)-1))]:
                for cpu in cpus:
                    lo=invoke(cpu,fn,(value&mask,value>>32,count))
                    check(lo | (cpu.reg_read(X0+11)<<32)==goal,'wide shift')
                counts['wide_shift']+=1
    data=RAM+0x6f90
    seed=RAM+0x2e94
    key=RAM+0x4600
    trace=[]
    forced=[]
    def service(cpu,pc,size,user):
        if pc==0x41fb6:
            k,src,dst=[cpu.reg_read(X0+i) for i in (10,11,12)]
            check(k==key and src%4==dst%4==0,'identity block pointers')
            trace.append((bytes(cpu.mem_read(src,16)),bytes(cpu.mem_read(dst,16))))
            cpu.mem_write(dst,reply)
        elif pc==0x4c912:
            trace.append('start')
        else:
            response=forced.pop(0)
            trace.append((pc,cpu.reg_read(X0+10),cpu.reg_read(X0+11),response))
            cpu.reg_write(X0+10,response)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for cpu in cpus:
        for pc in (0x41fb6,0x4c912):
            cpu.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
        cpu.mem_write(RAM+0x6c08,bytes(4))
        cpu.mem_write(RAM+0x3224,bytes(4))
        trace.clear()
        invoke(cpu,0x5173c)
        check(trace==['start'] and cpu.mem_read(RAM+0x6f5c,8)==pack('<II',0x50458,0x505a6)
              and cpu.mem_read(RAM+0x33a8,4)==pack('<I',0x50dfe),'controller setup')
    counts['registration']+=1
    for i in range(256):
        reply=rng.randbytes(16)
        public=rng.randbytes(6)
        state=rng.randbytes(4)
        sentinel=rng.randbytes(32)
        observations=[]
        for cpu in cpus:
            cpu.mem_write(data,sentinel)
            cpu.mem_write(RAM+0x6c02,public)
            cpu.mem_write(seed,state)
            invoke(cpu,0x51812)
            block=bytes(cpu.mem_read(data,32))
            check(block[:12]==public+sentinel[6:12] and block[17]>>6==3
                  and block[23]>>6==0 and block[18:24]!=public and block[24:]==sentinel[24:],
                  'identity address type')
            trace.clear()
            invoke(cpu,0x51776,(key,data+6))
            address=bytes(cpu.mem_read(data+6,6))
            check(address[:3]==reply[13:][::-1] and address[5]>>6==1 and
                  trace==[(bytes(13)+address[3:][::-1],bytes(16))],'private address block')
            observations.append((block,bytes(cpu.mem_read(data,32)),cpu.mem_read(seed,4)))
        check(observations[0]==observations[1],'address results')
        counts['generated']+=1
    # Force both forbidden bit patterns and a collision with the public address.
    attempts=[0,0,0x3fff,mask,1,2,0,0,0x3fff,mask,3,4,5,6]
    logs=[]
    for cpu in cpus:
        for pc in (0x32a82,0x32aa6):
            cpu.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
        trace.clear()
        forced[:]=attempts
        cpu.mem_write(RAM+0x6c02,pack('<IH',4,3))
        invoke(cpu,0x51812)
        check(not forced and cpu.mem_read(data+12,12)==pack('<IHIH',2,0xc001,6,5),'retry sequence')
        logs.append(list(trace))
    check(logs[0]==logs[1],'retry arguments')
    counts['retries']+=1
    print('PASS identity and shifts',sum(counts.values()),dict(counts),flush=True)
