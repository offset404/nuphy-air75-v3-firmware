"""Controller event ABI and advertising scheduling checks."""
from pcmap import fixture as mock_pc
from pcmap import fixture
from collections import Counter
from itertools import product
from random import Random
from struct import pack,pack_into,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

# Argument widths b=byte, h=halfword, w=word, p/x=address.
EVENTS={
    0x46d80:(0x3f5b2,'bhb'),
    0x46d84:(0x3f5fa,'bhb'),
    0x46d88:(0x3f64a,'bhbhh'),
    0x46d8c:(0x3f6a4,'hwp'),
    0x46d90:(0x3f706,'bh'),
    0x46d94:(0x3f7d6,'whh'),
    0x46d98:(0x3f74e,'b'),
    0x46d9c:(0x3f78c,'bh'),
    0x46da2:(0x3f816,'hwwx'),
    0x46da6:(0x3ef1a,'whbbphhhb'),
    0x46db0:(0x3efe4,'bhhhh'),
    0x46db4:(0x3f044,'bhp'),
    0x46db8:(0x3f0aa,'hph'),
    0x46dbc:(0x3f10e,'hhhhh'),
    0x46dc0:(0x3f16e,'whhhh'),
    0x46dc4:(0x3f1b0,'hhhhh'),
    0x46dc8:(0x3f210,'whbbppphhhb'),
    0x46dde:(0x3f338,'bhbb'),
    0x46de2:(0x3f390,'p'),
    0x46de6:(0x3f42c,'h'),
    0x46dea:(0x3f46c,''),
    0x46dee:(0x3f4a6,'bbhb'),
    0x46df2:(0x3f4fe,'bbp'),
    0x46df6:(0x3f56a,'hb'),
}
EMPTY=(0x46da0,0x46dfa,0x46dfc)
def callback_abi(before,after,init,invoke):
    rng=Random(0x46d80)
    cpus=[init(before),init(after)]
    records=[]
    def service(cpu,address,size,user):
        n=len(types)
        regs=[cpu.reg_read(X0+10+i) for i in range(min(8,n))]
        stack=max(n-8,0)
        if stack:regs.extend(unpack('<'+'I'*stack,cpu.mem_read(cpu.reg_read(X0+2),stack*4)))
        records.append((address,regs))
        cpu.reg_write(X0+10,0x42)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for cpu in cpus:
        cpu.mem_map(RAM+0x8000,4096)
        for target,_ in EVENTS.values():
            cpu.hook_add(UC_HOOK_CODE,service,begin=target,end=target)
    for entry,(target,types) in EVENTS.items():
        for n in range(32):
            widths=[{'h':16,'b':8}.get(t,32) for t in types]
            args=[rng.getrandbits(w) for w in widths]
            for cpu in cpus:
                records.clear()
                if len(args)>8:
                    stacked=[a | (0xffffffff<<bits & 0xffffffff)
                             for a,bits in zip(args[8:],widths[8:])]
                    cpu.mem_write(RAM+0x8000,pack('<'+'I'*len(stacked),*stacked))
                result=invoke(cpu,entry,args[:8])
                if records!=[(target,args)] or (entry==0x46da2 and result!=0x42):
                    raise ValueError(('event forwarding',hex(entry),records,args))
    for entry in EMPTY:
        for cpu in cpus:
            snapshot=cpu.mem_read(RAM+0x2418,0x5000)
            if invoke(cpu,entry,(47,))!=47 or snapshot!=cpu.mem_read(RAM+0x2418,0x5000):
                raise ValueError('unused event side effect')
    print('PASS HCI event forwarding',len(EVENTS)*32+len(EMPTY),flush=True)

def ble_advertiser_diff(before,after,init,invoke):
    callback_abi(before,after,init,invoke)
    A,C,I,DATA,TABLE=0x4000,0x4200,0x4400,0x4600,0x4800
    CLOCK=mock_pc(0x2f58c)
    cpus=[init(before),init(after)]
    rng=Random(0x4bd2e)
    trace={cpu:[] for cpu in cpus}
    memory=bytearray(0x8000)
    counts=Counter()
    fixture={}
    arity={0x4b788:1,0x4a758:1,0x501d4:1,0x20001bca:1,0x20001c1e:1,
           0x3211a:2,0x324f0:1,0x323b6:4,0x324a6:2,0x3228e:3,0x32ac6:0,
           0x31fc4:0,0x32a5e:2,0x4a60a:1,0x4a434:1,0x3402a:1,0x4a3b8:1,
           0x425d6:0,0x42284:2,0x4264c:1,0x20000d36:3,0x4cf00:0,0x327a8:1,
           0x4a090:1,0x3f4a6:4,0x3ef1a:9,0x3f210:11,CLOCK:0}
    def service(cpu,address,size,user):
        n=arity[address]
        args=[cpu.reg_read(X0+10+i) for i in range(min(8,n))]
        if n>8:args.extend(unpack('<'+'I'*(n-8),cpu.mem_read(cpu.reg_read(X0+2),(n-8)*4)))
        result=fixture.get(address,0)
        if address==0x323b6:cpu.mem_write(args[3],bytes([8]))
        if address==0x32a5e:result=(args[0]+args[1])//2
        trace[cpu].append((hex(address),*args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for cpu in cpus:
        for a in arity:cpu.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def store(offset,*words):
        pack_into('<'+'I'*len(words),memory,offset,*words)
    def half(offset,*words):pack_into('<'+'H'*len(words),memory,offset,*words)
    def seed():
        memory[A:0x5000]=rng.randbytes(0x1000)
        memory[0x6bf4:0x6fc8]=rng.randbytes(0x3d4)
        store(0x3224,CLOCK)
        store(0x6ef8,RAM+TABLE,RAM+A,RAM+A)
        store(0x6f08,RAM+A)
        store(0x6c6c,0x10000)
        store(A,0)
        memory[A+8]=7
        memory[A+12]=1
        store(A+48,RAM+I)
        store(A+80,RAM+DATA)
        memory[0x6deb]=0
        fixture.clear()
        fixture.update({0x20001bca:RAM+I,0x20001c1e:RAM+I,0x4a60a:1,0x4a434:1,
                        0x3402a:0xffffffce,CLOCK:0x3200})
    def compare(entry,*args):
        results=[]
        for cpu in cpus:
            trace[cpu].clear()
            cpu.mem_write(RAM+0x2418,bytes(memory[0x2418:0x7400]))
            result=invoke(cpu,entry,args,budget=50000)
            if entry in (0x4bd12,0x4bd2e,0x4bfae,0x4c992):results.append(result)
        a,b=cpus
        if trace[a]!=trace[b] or len(set(results))>1:
            raise ValueError(('adv trace',hex(entry),counts[hex(entry)],args,results,trace[a],trace[b]))
        left,right=(cpu.mem_read(RAM+0x2418,0x7400-0x2418) for cpu in cpus)
        if left!=right:
            raise ValueError(('adv state',hex(entry),counts[hex(entry)],args,
                               [(hex(0x2418+i),x,y)for i,(x,y)in enumerate(zip(left,right))
                                if x!=y][:15]))
        memory[0x2418:0x7400]=left
        counts[hex(entry)]+=1
    for slot,tx,rx in product(range(9),range(4),range(4)):
        seed()
        memory[0x6c27]=slot&1
        compare(0x4c912)
        installed=unpack('<4I',memory[0x6f0c:0x6f1c])
        if installed!=(0x4a2d2,0x4bd2e,0x4c5f4,0x4bcd4):raise ValueError('handler table')
        compare(0x4c90c,RAM+DATA)
        compare(0x4c98c,slot)
        store(TABLE+40,0 if slot==8 else RAM+TABLE+80)
        half(TABLE+80+slot*88+24,0x803)
        compare(0x4c992,0x803)
        memory[C+0x146:C+0x148]=bytes([tx,rx])
        half(0x6eca,slot*8)
        half(0x6ed6,slot*5)
        compare(0x4ca80,RAM+C)
        memory[C+38:C+41]=bytes([255 if slot==0 else slot])*3
        compare(0x4c9b2,RAM+C,120)
        compare(0x4ca08,RAM+C,160)
        compare(0x4ca44,RAM+C,200)
        compare(0x4c976,RAM+C if slot else 0)
    for addrtype,kind,identity,scenario in product(range(4),(0,1,7,0x81),range(4),range(8)):
        seed()
        memory[A+12]=scenario==0
        memory[A+14]=kind
        memory[A+53]=addrtype
        memory[A+52]=identity
        memory[A+60]=scenario%2
        memory[A+67]=64 if scenario&2 else 0
        memory[A+22]=255 if scenario&1 else 3
        memory[A+99]=memory[A+100]=scenario%3
        memory[0x6ea9]=scenario&1
        memory[0x6eaa]=scenario>1
        half(A+28,(0,249,250,1024)[identity])
        half(A+110,0 if scenario<4 else 580)
        if identity<2:store(A+48,0)
        if identity==0:fixture[0x20001bca]=0
        memory[I+10]=identity&1
        memory[I+18]=(identity>>1)&1
        compare(0x4bd12,7)
        compare(0x4bd2e,7)
        compare(0x4c86e,RAM+A)
        compare(0x4bf56,RAM+A)
    for n,mask,order,scenario in product((1,2,3),range(8),range(4),range(6)):
        seed()
        memory[0x6deb]=(0,3,0,0,0,0)[scenario]
        memory[A+14]=1 if scenario==0 else 7
        memory[A+15]=mask
        memory[A+24]=n
        memory[A+25]=35+order
        memory[A+105]=1 if scenario==3 else 0
        half(A+32,(0,32,160,200,2000,0xffff)[scenario])
        half(A+112,1)
        memory[A+124]=4 if scenario>=4 else 0
        store(A+152,0x3202 if scenario==4 else 0x2000)
        fixture[0x31fc4]=order
        compare(0x4c5f4)
        memory[0x6f20]=4 if scenario&1 else 1
        compare(0x4bcd4)
    for pdu,request,length,scenario in product((0,1,2,6),(3,4,5),(5,6,12,37,38),range(6)):
        seed()
        memory[DATA]=request|64
        memory[DATA+1]=length
        memory[A+16]=pdu
        memory[A+20]=(-80 if scenario==3 else -40)&255
        memory[0x6bff]=3
        if scenario:memory[DATA+8:DATA+14]=memory[A+54:A+60]
        if scenario==2:fixture[0x4a60a]=0
        if scenario==4:fixture[0x4cf00]=3
        if scenario==5:fixture[0x4a434]=0
        compare(0x4bfae,RAM+A)
    if len(counts)!=16:raise ValueError('advertiser coverage')
    print('PASS advertising and link timing',sum(counts.values()),dict(counts))
