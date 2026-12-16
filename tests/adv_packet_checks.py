"""RV32 differential tests for BLE advertising PDUs and their dispatch.
The radio and event sinks are fixtures. Frame bytes, task state and ordered
volatile register reads and writes are checked independently."""
from pcmap import fixture
from collections import Counter
from itertools import product
from random import Random
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

A,TX,RX,DATA,IDENT,HOOKS=0x4100,0x4500,0x4700,0x4900,0x5100,0x5200
B,T,M,P=0x4000c000,0x4000c200,0x4000c100,0x4000d000
L=0x6de4
SCAN_RSP,RELEASE,NEXT,SCAN,CONNECT,CHAIN,AUX,PRIMARY,IRQ=(
    0x4a3b8,0x4a758,0x4a79e,0x4a7e2,0x4aaa0,0x4abfc,0x4addc,0x4b788,0x4c0ce)
NOW,GUARD,SCAN_NOTICE,PERIODIC=fixture(0x2f58c),fixture(0x2f58e),fixture(0x2f590),fixture(0x2f592)

def adv_packet_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    rng=Random(0x4addc)
    trace={c:[] for c in cpus}
    memory=bytearray(0x8000)
    counts=Counter()
    fixture={}
    arity={0x4264c:1,0x425d6:0,0x42284:2,0x423d2:3,0x20000d36:3,0x20000c98:4,
           0x4a60a:1,0x4a434:1,0x4bfae:1,0x4cf00:0,0x4bf56:1,0x3402a:1,
           0x46df2:3,0x32548:2,0x3211a:2,NOW:0,GUARD:1,SCAN_NOTICE:1,PERIODIC:1}
    def service(cpu,entry,size,user):
        args=[cpu.reg_read(X0+10+i) for i in range(arity[entry])]
        result=fixture.get(entry,0)
        if entry==0x425d6:
            cpu.mem_write(RAM+L+7,b'\0')
        elif entry==SCAN_NOTICE:
            args[0]=bytes(cpu.mem_read(args[0],9))
        elif entry==PERIODIC:
            cpu.mem_write(RAM+A+11,bytes([0x97]))
            cpu.mem_write(RAM+L+3,b'\1')
        elif entry==0x20000d36:
            mode=args[0]
            if mode==1:cpu.mem_write(RAM+L+3,bytes([fixture['reply']]))
            else:
                cpu.mem_write(RAM+L+2,b'\1')
                if mode==0 and cpu.mem_read(RAM+A+11,1)==bytes([0x96]):
                    bits=cpu.mem_read(RAM+0x6f20,1)[0]
                    if bits&16: cpu.mem_write(RAM+0x6f20,bytes([bits|32]))
            args.append(bytes(cpu.mem_read(RAM+TX,260)))
        elif entry==0x4bfae and fixture['respond']:
            cpu.mem_write(RAM+A+11,bytes([0x93]))
            cpu.mem_write(RAM+L+2,b'\1')
        elif entry==0x20000c98:cpu.mem_write(args[2],b'\x02')
        trace[cpu].append((hex(entry),*args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def bus(cpu,op,address,size,value,user):
        if op==UC_MEM_READ:
            value=int.from_bytes(cpu.mem_read(address,size),'little')
        trace[cpu].append((hex(address),op,size,value&((1<<(8*size))-1)))
    for cpu in cpus:
        cpu.mem_map(B,8192)
        for base,n in ((B,8192),(0x40001000,128)):
            cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,bus,begin=base,end=base+n-1)
        for a in arity:cpu.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def store(offset,*values):pack_into('<'+'I'*len(values),memory,offset,*values)
    def half(offset,*values):pack_into('<'+'H'*len(values),memory,offset,*values)
    def seed():
        memory[0x4000:0x5300]=rng.randbytes(0x1300)
        memory[L:0x6fc0]=rng.randbytes(0x6fc0-L)
        store(0x3224,NOW)
        store(0x32f0,M,0,0,T,0,P)
        store(0x3398,GUARD)
        store(0x33ac,RAM+HOOKS)
        store(HOOKS+4,SCAN_NOTICE)
        store(0x6f08,RAM+A)
        store(0x6f1c,PERIODIC)
        store(0x6f4c,0)
        store(0x6c6c,0x1000000)
        half(0x6c70,32768)
        memory[0x6bff]=3
        memory[0x6f20]=1
        memory[0x6f21]=0
        memory[L+2:L+4]=bytes(2)
        memory[A+10]=37
        memory[A+14]=7
        memory[A+24:A+27]=bytes([3,38,39])
        half(A+28,60,23)
        store(A+40,RAM+DATA,RAM+DATA+600,RAM+IDENT)
        store(A+76,RAM+TX,RAM+RX,0)
        memory[A+95]=3
        memory[A+99:A+101]=bytes([2,0])
        memory[A+106:A+108]=bytes(2)
        half(A+114,83)
        store(A+120,RAM+DATA+300)
        memory[A+127]=memory[A+97]
        memory[RX+8:RX+14]=memory[A+54:A+60]
        fixture.clear()
        fixture.update({0x4a60a:1,0x3402a:0xffffff80,0x32548:68,NOW:0x10000,
                        'respond':False,'reply':1,'countdown':900})
    def compare(entry):
        args=() if entry==IRQ else (RAM+A,)
        registers=bytearray(rng.randbytes(8192))
        pack_into('<II',registers,0x260,fixture['countdown'],0)
        pins=rng.randbytes(128)
        results=[]
        for cpu in cpus:
            trace[cpu].clear()
            cpu.mem_write(RAM+0x2418,bytes(memory[0x2418:0x7400]))
            cpu.mem_write(B,bytes(registers))
            cpu.mem_write(0x40001000,pins)
            value=invoke(cpu,entry,args,budget=150000)
            if entry in (SCAN,CONNECT):results.append(value)
        a,b=cpus
        if trace[a]!=trace[b] or len(set(results))>1:
            left,right=trace[a],trace[b]
            index=next((i for i,(x,y) in enumerate(zip(left,right)) if x!=y),min(len(left),len(right)))
            raise ValueError(('ADV trace',hex(entry),counts[hex(entry)],results,index,
                    str(left[index:index+2])[:160],str(right[index:index+2])[:160]))
        for base,n in ((RAM+0x2418,0x7400-0x2418),(B,8192),(0x40001000,128)):
            x,y=a.mem_read(base,n),b.mem_read(base,n)
            if x!=y:
                raise ValueError(('ADV state',hex(entry),counts[hex(entry)],
                    [(hex(base+i),a,b)for i,(a,b)in enumerate(zip(x,y)) if a!=b][:14]))
        memory[0x2418:0x7400]=a.mem_read(RAM+0x2418,0x7400-0x2418)
        counts[hex(entry)]+=1
    for kind,phy,coding,n,flags in product(range(1,7),range(3),(0,1),
                (0,1,223,225,232,240,245,246,250,490),(0,4,12)):
        seed()
        memory[A+95]=kind
        memory[A+99]=phy
        memory[A+107]=coding
        memory[A+96]=64 if n&1 else 0
        store(A+84,flags)
        store(A+152,0x10000+([1,10,300,8054,16000,0x1000000-13][kind-1]))
        half(A+28,n)
        compare(AUX)
    for kind,pdu,mode,phy in product(range(1,7),(0,1,2,6,7,0x81),range(4),(0,2)):
        seed()
        memory[A+95]=kind
        memory[A+14]=pdu
        memory[A+100]=phy
        memory[A+106]=mode&1
        memory[A+104]=[0,13,14,0xff][mode]
        memory[A+24]=1+kind%3
        half(A+28,0 if mode==0 else 31)
        memory[0x6f20]=mode
        compare(PRIMARY)
        compare(SCAN_RSP)
    for entry,opcode,n,scenario in product((SCAN,CONNECT),(3,5,7),(0,12,34),range(7)):
        seed()
        memory[RX:RX+2]=bytes([opcode|64,n])
        if scenario==0:memory[RX+8]^=1
        if scenario==1:fixture[0x4a60a]=0
        if scenario==2:fixture[0x3402a]=127
        half(A+30,(0,5,17,240,245,247,490)[scenario])
        compare(entry)
    for n in (0,1,158,250,251,252,255,400):
        seed()
        half(A+114,n)
        compare(CHAIN)
    for ch1,ch2,ch3 in product((0,37,38,39),(0,37,38,39),(0,37,38,39)):
        seed()
        memory[A+10]=ch1
        memory[A+25:A+27]=bytes([ch2,ch3])
        compare(NEXT)
        compare(RELEASE)
    for state,scenario in product(range(0x91,0xa0),range(12)):
        seed()
        memory[A+11]=state
        memory[A+16]=scenario%7
        memory[A+103]=scenario%4
        memory[L+2]=int(scenario%3!=0 or state==0x98)
        memory[L+3]=scenario&1
        memory[0x6f20]=(0,5,6,0,5,6,0,0x30,0x30,0,0,0)[scenario]
        memory[0x6f21]=scenario>=9
        if state==0x95:memory[0x6f20]=4
        if state==0x94:
            memory[A+25:A+27]=bytes(2)
            memory[0x6f20]=0
        memory[RX:RX+2]=bytes([3,12] if state==0x9c or memory[0x6f20]==6 else [5,34])
        fixture['respond']=scenario%4==2
        fixture['reply']=int(scenario%4!=0)
        fixture[0x20000c98]=int(scenario==1)
        compare(IRQ)
    print('PASS advertising packets',sum(counts.values()),dict(counts))
