"""Offline board tests. GPIO, records, storage and callbacks are in-memory models."""
from pcmap import code as mapped_pc
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def platform_diff(before,after,init,invoke):
    cpus = [init(before),init(after)]
    rng = Random(0x2664a)
    io = 0x40001000
    page = RAM+0x5800
    callback = RAM+0x1f50  # a verified ret instruction, with entry observation
    traces = {cpu:[] for cpu in cpus}
    tries = {cpu:Counter() for cpu in cpus}
    calls = Counter()
    service_args = {0x17afc:1,0x2f58c:0,0x266d8:0,0x480b8:3,0x2ab9a:2,
                    0x2b0f4:0,0x2fc2c:0,0x20002058:0,0x2a6aa:0,callback:1}
    storage = RAM+0x14e
    def hook(cpu,addr,size,ctx):
        a,b,data,n = [cpu.reg_read(X0+i) for i in range(10,14)]
        result=0
        if addr==storage:
            seen=tries[cpu][a]
            tries[cpu][a]+=1
            if b==5:
                result=trial%3
                if a==11: cpu.mem_write(data,bytes([marker]))
            elif b==0x4f00:
                result=int(seen < failures[a-9])
                if a==11: cpu.mem_write(data,bytes(cpu.mem_read(page,256)))
                if a==10 and not result: cpu.mem_write(page,bytes(cpu.mem_read(data,n)))
            else:
                check(b==0x500,'Storage offset')
                if a==11:cpu.mem_write(data,record)
            entry=(a,b,n,bytes(cpu.mem_read(data,n)) if a==10 else b'',result)
        else:
            entry=(addr,*(a,b,data,n)[:service_args[addr]])
            if addr==0x480b8:entry+=(bytes(cpu.mem_read(RAM+0x6bf0,4)),)
            if addr==0x2a6aa:result=RAM+0x5600 if trial%2 else 0
            if addr==0x20002058:result=tick
        traces[cpu].append(entry)
        if addr!=callback:
            cpu.reg_write(X0+10,result)
            cpu.reg_write(PC,cpu.reg_read(X0+1))
    def io_access(cpu,op,addr,n,value,ctx):
        traces[cpu].append((op,addr,n,value))
    for cpu in cpus:
        for addr in (*service_args,storage):
            cpu.hook_add(UC_HOOK_CODE,hook,begin=addr,end=addr)
        cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,io_access,begin=io,end=io+255)
        cpu.mem_write(RAM+0x561c,pack('<I',mapped_pc(cpu,callback)))

    def write(addr,data):
        for c in cpus:c.mem_write(addr,data)
    def compare(addr,*args):
        results=[]
        for cpu in cpus:
            traces[cpu].clear()
            tries[cpu].clear()
            results.append(invoke(cpu,addr,args))
        x,y=cpus
        if traces[x]!=traces[y]:
            raise ValueError((hex(addr),trial,str(traces[x])[:168],str(traces[y])[:168]))
        if addr==0x267a6:check(results[0]==results[1],'Marker status')
        for base,n in ((io,256),(RAM+0x2418,0x7000-0x2418)):
            check(x.mem_read(base,n)==y.mem_read(base,n),f'Platform state {addr:x}')
        calls[addr]+=1

    for trial in range(360):
        record=bytearray(rng.randbytes(48))
        record[27]=[0,1,2,3,0xfe,0xff][(trial//2)%6]
        record=bytes(record)
        marker=[0xbb,0x88,0,0xff][(trial//3)%4]
        failures=tuple(rng.randrange(3) for _ in range(3))
        tick=rng.getrandbits(32)
        seed=rng.randbytes(256)
        write(page,seed)
        write(io,rng.randbytes(256))
        write(RAM+0x3128,bytes([(trial//2)%2]))
        compare(0x20f68,(0,1,255)[trial%3])
        compare(0x26a3a,trial)
        mode=(0,4,5,6,9,10,79,80,81,159,160,161,255)[trial%13]
        compare(0x2664a,mode)
        expected=bytes([mode])+seed[1:] if mode in (5,10,80,160) else seed
        check(cpus[1].mem_read(page,256)==expected,'Preserving mode-page bytes')
        compare(0x267a6)
        compare(0x26aac)
        compare(0x2cb56,trial,trial^0xaa)
    return {hex(k):v for k,v in calls.items()}
