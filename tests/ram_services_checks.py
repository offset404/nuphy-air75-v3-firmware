"""Fast IRQ, reset, peer and callback paths against the reference image.

All devices are simulated. The countdown, block output and USB/SPI flags
are inputs to these tests. The hardware's context restore and actual reset
are outside the emulated core, so stop at MRET or the terminal spin loop.
"""
from pcmap import Runtime, body, code, fixture
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM, USB, END

SYS,SPI,TIMER,ENGINE=0x40001000,0x40004000,0x4000c000,0x4000c100
KEY,PEER,SESSIONS=RAM+0x5100,RAM+0x5140,RAM+0x5200
NOTIFY,PAGE,STEP_A,STEP_B=0x271a4,RAM+0x14e,fixture(0x264a2),fixture(0x264ae)
INTERRUPTS={0x1ee4:56,0x1f1c:52,0x2012:70,0x2102:12}
RESULTS=(0x1b5e,0x1bca,0x1c1e,0x1c5a)
MRET=bytes.fromhex('73002030')

def ram_services_diff(before,after,init,invoke):
    cpus=[init(image) for image in (before,after)]
    rng=Random(0x751c5a)
    counts=Counter()
    events={c:[] for c in cpus}

    def read(c,a,n): return int.from_bytes(c.mem_read(a,n),'little')
    def put(a,b):
        for c in cpus: c.mem_write(a,b)
    def word(a,v): put(a,pack('<I',v))
    def byte(a,v): put(a,bytes([v&255]))

    def device(c,op,a,n,v,_):
        nonlocal wait,busy,block_no
        if op==UC_MEM_READ:
            if a==TIMER+100:
                c.mem_write(a,pack('<I',wait))
                wait=max(0,wait-1)
            elif a==ENGINE+4 and busy>=0:
                if not busy: c.mem_write(a,pack('<I',read(c,a,4)&~1))
                busy-=1
            elif a==SPI+0x10:
                c.mem_write(SPI+7,bytes([max(0,read(c,SPI+7,1)-1)]))
            v=read(c,a,n)
        else:
            v&=(1<<(8*n))-1
            if a==ENGINE and v==1:
                busy=2
                answer=bytearray(reply)
                if block_no!=match_at: answer[15-(block_no%3)]^=0x80
                block_no+=1
                c.mem_write(ENGINE+24,bytes(answer))
        events[c].append(('read' if op==UC_MEM_READ else 'write',a,n,v))

    def service(c,pc,n,_):
        nonlocal steps
        if pc in (STEP_A,STEP_B):
            steps-=1
            assert steps>=0
            next_step=STEP_A if pc==STEP_B else STEP_B
            c.mem_write(RAM+0x5614,pack('<I',next_step if steps else 0))
        args=tuple(c.reg_read(X0+10+i) for i in range({PAGE:4,NOTIFY:1}.get(pc,0)))
        events[c].append(('call',pc,args))
        c.reg_write(X0+10,0)
        c.reg_write(PC,c.reg_read(X0+1))

    def stop(c,pc,n,_):
        events[c].append(('mret',))
        c.emu_stop()

    for c in cpus:
        c.mem_map(SPI,4096)
        c.mem_map(TIMER,4096)
        for base in (SYS,SPI,TIMER,USB):
            c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,device,begin=base,end=base+4095)
        for pc in (STEP_A,STEP_B,NOTIFY,PAGE):
            c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
        for base,length in INTERRUPTS.items():
            a,n=body(c,RAM+base,length)
            for pc in map(Runtime,range(a,a+n,2)):
                if bytes(c.mem_read(pc,4))==MRET:
                    c.hook_add(UC_HOOK_CODE,stop,begin=pc,end=pc)

    wait=busy=steps=block_no=0
    reply=bytes(16)
    match_at=0
    def compare(entry,args=(),*,delay=0,turns=0,expected=None):
        nonlocal wait,busy,steps,block_no
        saved=[(X0+i,i*0x123456) for i in (4,8,9,*range(18,28))]
        state=[]
        for c in cpus:
            wait,busy,steps,block_no=delay,-1,turns,0
            events[c].clear()
            c.reg_write_batch(saved)
            target=RAM+entry
            if entry in INTERRUPTS or entry in (0x1e72,0x210e):
                c.reg_write_batch([(X0+2,RAM+0x8000),(X0+1,END)])
                c.emu_start(code(c,target),END,count=1600)
                pc=c.reg_read(PC)
                if entry in INTERRUPTS:
                    assert events[c][-1:]==[('mret',)] and code(c,target)<=pc<code(c,target)+body(c,target,INTERRUPTS[entry])[1]
                    assert c.reg_read(X0+2)==RAM+0x8000
                    assert all(c.reg_read(i)==v for i,v in saved)
                else:
                    assert not steps and bytes(c.mem_read(pc,2))==bytes.fromhex('01a0')
                    c.emu_start(pc,END,count=13)
                    assert pc==c.reg_read(PC)
            else:
                result=invoke(c,target,args)
                assert all(c.reg_read(i)==v for i,v in saved)
                if entry in RESULTS:
                    assert result==expected,(hex(entry),hex(result),hex(expected))
            assert c.reg_read(X0+3)==RAM+0x35e8
            state.append((events[c],bytes(c.mem_read(RAM+0x2418,0x7000-0x2418)),
                          *(bytes(c.mem_read(a,0x200)) for a in (TIMER,SPI,SYS,USB))))
        for i,(left,right) in enumerate(zip(*state)):
            if left!=right:
                mismatch=next((k for k,(x,y) in enumerate(zip(left,right)) if x!=y),min(len(left),len(right)))
                raise ValueError((hex(entry),counts[entry],i,mismatch,left[mismatch:mismatch+4],right[mismatch:mismatch+4]))
        counts[entry]+=1
        return state[0][0]

    word(RAM+0x32fc,TIMER)
    word(RAM+0x32ec,ENGINE)
    for delay in (*range(20),43,255,512):
        assert len(compare(0x1842,delay=delay))==delay+1

    for i in range(180):
        reply=rng.randbytes(16)
        address=reply[15:12:-1]+rng.randbytes(3)
        put(KEY,rng.randbytes(16))
        put(PEER,bytes([i,i^0xa5])+address)
        put(ENGINE,rng.randbytes(56))
        length=i%6
        put(SESSIONS,rng.randbytes(64*6))
        word(RAM+0x6f70,SESSIONS if length else 0)
        match_at=rng.randrange(-1,length+1)
        for j in range(length):
            p=SESSIONS+j*64
            word(p+60,p+64 if j+1<length else 0)
            byte(p+3,(i^0xa5)&1)
            put(p+4,address)
            if j!=match_at:
                if j%2: byte(p+3,i&1)
                else: byte(p+4+j%6,address[j%6]^0x80)
        expected=SESSIONS+64*match_at if 0<=match_at<length else 0
        compare(0x1b5e,(KEY,PEER+2),expected=int(match_at==0))
        for entry in (0x1bca,0x1c1e,0x1c5a):
            compare(entry,(PEER,),expected=expected)

    for i in range(256):
        put(SYS,rng.randbytes(256))
        byte(SYS+0x46,i)
        for entry in (0x1e34,0x1e72):
            trace=compare(entry)
            assert trace[0]==('call',PAGE,(4,0,0,0))
            assert read(cpus[0],SYS+0x46,1)==(i|1)
        for entry in (0x1ee4,0x1f1c):
            put(RAM+0x3040,rng.randbytes(24))
            byte(RAM+0x3041,i)
            trace=compare(entry)
            assert (('call',NOTIFY,(1,)) in trace)==(i==1)
        for release in (0,1,255):
            put(SPI,rng.randbytes(32))
            byte(SPI+6,i)
            byte(SPI+7,i&3)
            word(RAM+0x30a8,(0,0x4200,0x8000a002)[i%3])
            byte(RAM+0x30ac,release)
            byte(RAM+0x30ae,1)
            compare(0x2012)
            assert read(cpus[0],RAM+0x30ae,1)==(0 if i&1 else 1)
        put(USB,rng.randbytes(64))
        byte(USB+6,i)
        byte(USB+7,(0x21,0x01,0x41,0x24,0x11,0x30)[(i>>2)%6])
        compare(0x2102)

    for turns in range(40):
        word(RAM+0x5614,STEP_A if turns else 0)
        trace=compare(0x210e,turns=turns)
        assert [pc for _,pc,_ in trace]==[STEP_A if k%2==0 else STEP_B for k in range(turns)]
    # The default interrupt handler is a 2-byte, terminal self-branch.
    for cpu in cpus:
        origin=bytes(cpu.mem_read(RAM+0x2418,0x4be8))
        cursor=cpu.reg_read(X0+2)
        cpu.emu_start(code(cpu,RAM+0x90),END,count=17)
        assert cpu.reg_read(PC)==code(cpu,RAM+0x90) and cpu.reg_read(X0+2)==cursor
        assert origin==bytes(cpu.mem_read(RAM+0x2418,0x4be8))
    counts[0x90]+=1
    compare(0x2010)
    print('PASS RAM services',sum(counts.values()),{hex(k):v for k,v in counts.items()},flush=True)
