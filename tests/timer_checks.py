"""Timed vendor actions. Observe exact key/layer/record edges and profile reads."""
from collections import Counter
from random import Random
from struct import pack, pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check

RAM = 0x20000000
RECORD,BUFFER,STATE = RAM+0x5000,RAM+0x5800,RAM+0x3494
POLL,RELEASE,HANDLE = 0x197fa,0x19c5c,0x19da4
TICK,PROFILE,LOAD,ITEM,LOG = RAM+0x2066,0x238ac,0x2688e,0x15576,0x2c82c
DOWN,UP,ACTIVATE,DEACTIVATE,VENDOR = 0x161a8,0x1628c,0x16968,0x16996,0x243c2
MASK = 0xffffffff

def timer_diff(before, after, init, invoke):
    cpus = list(map(init,(before,after)))
    rng = Random(0x197fa)
    calls = Counter()
    history = {c:[] for c in cpus}
    trace_counts = Counter()
    now,profile = 0,0xa1
    config = {}
    def intercept(cpu,addr,size,data):
        a,b,n = [cpu.reg_read(X0+10+i) for i in range(3)]
        result = 0
        args = ()
        if addr==TICK: result = now
        elif addr==PROFILE: result = profile
        elif addr==ITEM:
            args=(a,)
            result=(a*43+9)&255
        elif addr==LOAD:
            check(a==RAM+0x2f40 and n==8,'Timer config ABI')
            base = 0x1cc1 if profile==0xa1 else 0x1bc1
            check(0<=b-base<=32*8 and not (b-base)%8,'Timer config offset')
            value=config[(b-base)//8]
            cpu.mem_write(a,value)
            args=(a,b,n,value)
        elif addr==VENDOR:
            check(b==RECORD,'Timer vendor record')
            args=(a,b,bytes(cpu.mem_read(b,16)))
        elif addr==LOG:
            check(a in (0x55584,0x55594),'Timer log argument')
            args=(a,b) if a==0x55594 else (a,)
        else:
            args=(a,cpu.mem_read(RAM+0x2f29,1)[0])
        history[cpu].append((addr,args))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    for c in cpus:
        for a in [TICK,PROFILE,ITEM,LOAD,LOG,DOWN,UP,ACTIVATE,DEACTIVATE,VENDOR]:
            c.hook_add(UC_HOOK_CODE,intercept,begin=a,end=a)

    def put(addr,data):
        for c in cpus:c.mem_write(addr,bytes(data))

    def compare(address,*args):
        for c in cpus:
            history[c].clear()
            result=invoke(c,address,args,budget=100000)
            if address==HANDLE:check(result==1,'Timer handler return')
        a,b=cpus
        if history[a]!=history[b]:
            raise ValueError(('timer calls',hex(address),args,dict(calls),history[a][:10],history[b][:10]))
        left,right=[c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus]
        if left!=right:
            diff=[(hex(i+RAM+0x2418),u,v) for i,(u,v) in enumerate(zip(left,right)) if u!=v]
            raise ValueError(('timer state',hex(address),args,dict(calls),diff[:12]))
        trace_counts.update(addr for addr,_ in history[a])
        calls[address]+=1

    # Two physical configuration windows share a relative cutoff. Include
    # empty, boundary-crossing, fully padded and partial reads with guards.
    for entry,base in [(0x1978e,0x1bc1),(0x19efa,0x1dc1)]:
        for offset in [0,1,255,256,511,512,0x153d,0x153e,0x153f,0x1540,0xffff]:
            for n in (0,1,2,8,16,32,64):
                seed=rng.randbytes(96)
                put(BUFFER-16,seed)
                compare(entry,offset,n,BUFFER)
                expected=bytes((((base+i)*43+9)&255 if i<0x153f else 0)
                               for i in range(offset,offset+n))
                check(cpus[1].mem_read(BUFFER-16,96)==seed[:16]+expected+seed[16+n:],
                      'Timer transfer bounds')

    keys=[0,4,0x8f,0x90,0x98,0x99,0xe3,0x521f,0x5220,0x523f,0x5240,
          0x7dff,0x7e00,0x7e06,0x7e5b,0x7e5c,0x8001,0xffff]
    def setup(pressed,pending,held,age,count,running=1,elapsed=6):
        state=bytearray(rng.randbytes(16+65*4))
        pack_into('<B3xIII',state,0,running,pressed,pending,held)
        for idx in range(32):
            pack_into('<I',state,16+4*idx,(now-age)&MASK)
            pack_into('<I',state,144+4*idx,count)
        put(STATE,state)
        put(RAM+0x2f4c,pack('<II',RECORD,(now-elapsed)&MASK))
        put(RECORD,rng.randbytes(16))
        put(RAM+0x2f29,bytes([rng.randrange(2)]))

    for i in range(33):
        config[i]=pack('>HHHH',keys[i%len(keys)],0,keys[-1-i%len(keys)],140)
    for i in range(66):
        for pressed in (0,1):
            now=rng.getrandbits(32)
            profile=0xa1+pressed
            bit=1<<(i&31)
            for count in (0,1,2,0xffffffff):
                setup(pressed,bit if i%2 else 0,bit,100,count)
                put(RECORD+8,bytes([pressed]))
                compare(HANDLE,0x7f40+i,RECORD)
                compare(RELEASE,i)
    for code in (0,0x7f3f,0x7f80,0xffff):
        compare(HANDLE,code,RECORD)

    # Probe five/six tick poll gating, 100/101 tap threshold, both profiles,
    # hold timeout including equality, 32-bit rollover and multiple set bits.
    for i in range(2400):
        now=rng.choice([3,800,0xfffffff8])
        profile=rng.choice([0xa1,0xa2,0])
        slot=rng.randrange(32)
        age=rng.choice([0,99,100,101,149,150,151,65536,65535,320])
        count=rng.choice([0,1,2,3])
        key=rng.choice(keys)
        config[slot]=pack('>HHHH',key,rng.choice([0,rng.choice(keys)]),
                          rng.choice(keys),rng.choice([0,100,101,150,65535]))
        pending=1<<slot
        if i%35==0:pending=MASK
        elif i%29==0:pending=0
        setup(2 if i%23==0 else i&1,pending,0,age,count,
              running=int(i%37!=0),elapsed=5 if i%19==0 else 6)
        compare(POLL)
    # Continuous key histories on a shared bank without resetting between edges.
    for i,code in enumerate(keys):
        now=0xfffffff0
        slot=i%32
        profile=0xa1+(i&1)
        setup(0,0,0,0,0,running=0)
        config[slot]=pack('>HHHH',code,0x7e06,code,150)
        for delay,level in [(0,1),(40,0),(160,None),(10,1),(30,0),(20,1),
                            (101,None),(50,None),(20,0),(6,None)]:
            now=(now+delay)&MASK
            if level is None:compare(POLL)
            else:
                put(RECORD+8,bytes([level]))
                compare(HANDLE,0x7f40+slot,RECORD)
    for a in (ACTIVATE,DEACTIVATE,VENDOR,DOWN,UP,LOG,LOAD,PROFILE,TICK,ITEM):
        check(trace_counts[a]>0,'Unreached timer path')
    return {hex(a):n for a,n in calls.items()}

if __name__=='__main__':
    from lab_checks import em,init,invoke,port
    print(timer_diff(em.stock(),port.load(),init,invoke))
