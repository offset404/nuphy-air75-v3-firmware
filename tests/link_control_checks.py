"""Offline comparison of link-layer PDUs, duplicate tracking and scan transitions."""
from pcmap import fixture as mock_pc
from pcmap import fixture
from collections import Counter
from itertools import product
from random import Random
from struct import pack_into
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

FEATURES,REQUEST,MAP,ENC,POWER,LENGTH,LENGTH_REQ=0x41756,0x417e6,0x4187a,0x418dc,0x41a48,0x41b88,0x41bf0
START,STOP,ADD,CLEAR,BLOCK,RX,TX=0x41c82,0x41dc8,0x41e9c,0x41f58,0x41fb6,0x41ffa,0x42078
BASE,MODEM,TIMER,ENGINE,BANK=0x4000c000,0x4000c100,0x4000c200,0x4000c300,0x4000d000
LINK,CTX,PACKET,JOB,LIST=0x6de4,0x4600,0x5000,0x5500,0x5800

def link_control_diff(before,after,init,invoke):
    rng=Random(0x41c82)
    counts=Counter()
    cpus=[init(before),init(after)]
    trace={cpu:[] for cpu in cpus}
    fixture={}
    arity={0x31fc4:0,0x405ae:1,0x324a6:2,0x324f0:1,0x200013d6:2,
           0x2000149c:1,0x20000962:3,mock_pc(0x2f58c):3}
    def service(cpu,address,size,user):
        args=tuple(cpu.reg_read(X0+10+i) for i in range(arity[address]))
        result=fixture.get(address,0)
        if address==0x31fc4: result=result[len(trace[cpu])]
        trace[cpu].append((address,args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def io(cpu,op,address,size,value,user):
        if op==UC_MEM_READ:
            value=int.from_bytes(cpu.mem_read(address,size),'little')
        trace[cpu].append((address,op,size,value&((1<<(8*size))-1)))
    for cpu in cpus:
        cpu.mem_map(BASE,8192)
        cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,io,begin=BASE,end=BASE+8191)
        for a in arity: cpu.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    memory=bytearray(0x8000)
    def store(offset,*words):
        pack_into('<'+'I'*len(words),memory,offset,*words)
    def seed():
        for start,size in ((CTX,512),(PACKET,80),(LINK,60),(JOB,80),(LIST,256)):
            memory[start:start+size]=rng.randbytes(size)
        store(0x32ec,ENGINE,MODEM,rng.randrange(2),0,TIMER,0,BANK)
        store(CTX+0x114,RAM+PACKET)
        store(0x6f24,RAM+JOB)
        store(LINK+44,mock_pc(0x2f58c))
        fixture[0x31fc4]=(rng.getrandbits(32),rng.getrandbits(32))
    def compare(entry,*args,command=0):
        results=[]
        registers=bytearray(rng.randbytes(8192))
        pack_into('<I',registers,0x200,command)
        for cpu in cpus:
            trace[cpu].clear()
            cpu.mem_write(RAM+0x2418,bytes(memory[0x2418:0x7400]))
            cpu.mem_write(BASE,bytes(registers))
            result=invoke(cpu,entry,args,budget=200000)
            if entry not in (START,STOP,CLEAR):results.append(result)
        a,b=cpus
        if trace[a]!=trace[b] or len(set(results))>1:
            raise ValueError(('LL trace',hex(entry),counts[hex(entry)],results,trace[a],trace[b]))
        for region,size in ((RAM+0x2418,0x7400-0x2418),(BASE,8192)):
            left,right=a.mem_read(region,size),b.mem_read(region,size)
            if left!=right:
                raise ValueError(('LL state',hex(entry),counts[hex(entry)],
                                  [(hex(region+i),x,y)for i,(x,y)in enumerate(zip(left,right))
                                   if x!=y][:15]))
        memory[0x2418:0x7400]=a.mem_read(RAM+0x2418,0x7400-0x2418)
        counts[hex(entry)]+=1
        return results[0] if results else None

    for entry,length in ((FEATURES,9),(REQUEST,9),(MAP,8),(ENC,23),(LENGTH,9),(LENGTH_REQ,9)):
        for role,state,delta,limits,feature in product((0,1),(1,0x30,0x50,0x81),
                                                        (-1,0,1),(0,1,2),(0,32)):
            seed()
            memory[CTX+11]=role
            memory[CTX+16]=state
            memory[CTX+22]=length+delta
            memory[CTX+0x108]=(memory[CTX+0x108]&~32)|feature
            fixture[0x405ae]=limits
            if compare(entry,RAM+CTX)==0 and entry==ENC:
                compare(RX,0,RAM+CTX)
                compare(TX,1,RAM+CTX)
    for mask in range(256):
        seed()
        memory[PACKET+3]=mask
        memory[CTX+22]=4
        compare(POWER,RAM+CTX)
    for step,state in product(range(256),(1,0x85,0x40)):
        seed()
        memory[CTX+22]=4
        memory[CTX+16]=state
        memory[CTX+0x15e:CTX+0x160]=bytes([240,6])
        memory[PACKET+3:PACKET+6]=bytes([1<<(step%4),step,0x7e if step==9 else 20])
        compare(POWER,RAM+CTX)
    for mode,previous,valid,command in product(range(10),(2,3,6,7),(0,1),(0,3)):
        seed()
        memory[LINK+7:LINK+10]=bytes([mode,previous,valid])
        memory[JOB+33:JOB+35]=bytes([mode%3,2 if valid else 255])
        memory[JOB+48:JOB+50]=bytes([255 if valid else 7,255 if command else 4])
        memory[0x6c27]=12
        compare(BLOCK,RAM+CTX+0xcc,RAM+CTX,RAM+PACKET,command=command)
        memory[LINK+7:LINK+10]=bytes([mode,previous,valid])
        compare(START,command=command)
        compare(STOP,command=command)
        compare(RX,mode,RAM+CTX)
        compare(TX,mode,RAM+CTX)
    for count,match,allocate in product(range(9),(-1,0,3,7),(False,True)):
        seed()
        store(0x6f68,RAM+LIST if count else 0)
        memory[0x6f64]=count
        for i in range(count):
            node=LIST+12*i
            memory[node+1]=memory[PACKET+1] if i%2 or i==match else 8
            if i==match:memory[node+2:node+8]=memory[PACKET+2:PACKET+8]
            store(node+8,RAM+node+12 if i+1<count else 0)
        fixture[0x200013d6]=RAM+LIST+12*count if allocate else 0
        compare(ADD,RAM+PACKET)
        compare(CLEAR)
    if len(counts)!=14: raise ValueError('missing LL entry')
    print('PASS link control',sum(counts.values()),dict(counts))
