"""Simulated GPIO, encoder FIFO, startup call boundaries and actual print callbacks."""
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

GPIO = 0x400010a0
CONSOLE = 0x2951c
ALLOCATE = 0x54dd4
WAIT = 0x156e8
ACTIVATE = 0x16968
SINK = RAM + 0x1f50

def encoder_diff(before, after, init, invoke):
    cores = [init(before), init(after)]
    rng = Random(0x1a258)
    counts = Counter()
    trace = {c: [] for c in cores}

    def peripheral(cpu, op, addr, n, value, _):
        trace[cpu].append((op, addr, n, value))

    def service(cpu, addr, n, _):
        argc = {WAIT:0, CONSOLE:5, ACTIVATE:1, ALLOCATE:1, 0x17704:1, 0x178d4:1,
                0x2ea16:3, 0x208f0:1, SINK:1, 0x2b57e:1}.get(addr, 0)
        trace[cpu].append((addr, *[cpu.reg_read(X0+10+i) for i in range(argc)]))
        if addr in (WAIT, CONSOLE, ACTIVATE, ALLOCATE):
            if addr==ALLOCATE: cpu.reg_write(X0+10, RAM+0x6800)
            cpu.reg_write(PC, cpu.reg_read(X0+1))

    for cpu in cores:
        cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE, peripheral, begin=GPIO, end=GPIO+63)
        for addr in (WAIT, CONSOLE, ALLOCATE, ACTIVATE, 0x17704, 0x178d4, 0x2ea16, 0x208f0,
                     0x1a414,0x1b2ba,0x15750,SINK,0x2b57e):
            cpu.hook_add(UC_HOOK_CODE, service, begin=addr, end=addr)

    def write(addr, data):
        for c in cores: c.mem_write(addr,data)

    def pair(addr, args=(), result=False):
        for c in cores: trace[c].clear()
        a,b=[invoke(c,addr,args,budget=500000) for c in cores]
        if result: check(a==b,'Return '+hex(addr))
        x,y=[trace[c] for c in cores]
        if x!=y: raise ValueError((hex(addr),x[:15],y[:15]))
        for base,size in [(RAM+0x2418,0x7000-0x2418),(GPIO,64)]:
            left,right=[c.mem_read(base,size) for c in cores]
            if left!=right:
                diff=[(hex(base+i),u,v) for i,(u,v) in enumerate(zip(left,right)) if u!=v]
                raise ValueError((hex(addr),diff[:8]))
        counts[addr]+=1
        return a

    # Run all legal encoder pin changes, clockwise/counterclockwise history,
    # partial rotations, no change, bounce, skipped states and FIFO rollover.
    for i in range(48):
        write(GPIO,rng.randbytes(64))
        write(RAM+0x2f54,rng.randbytes(9))
        pair(0x1a258)
        for second in range(2):
            pair(0x156f4,(0,second))
            pair(0x15730,(0,second),True)
        for bits in (0,1,3,2,0,2,3,1,0,3,3,0,2,0,2,0):
            write(GPIO+36,pack('<I',bits<<20))
            pair(0x157c0)
        pair(0x1b218)
    for i in range(2048):
        write(RAM+0x2ee0,bytes([i&255,0,0,0,rng.randrange(256),i%9!=0]))
        write(RAM+0x2f54,bytes([i&255,0,i%4,(i>>2)%4])+rng.randbytes(4))
        write(GPIO+36,pack('<I',rng.getrandbits(32)))
        pair(0x157c0)
        pair(0x1a3d2,(i&255,i&1),True)
        write(RAM+0x2f09,rng.randbytes(1))
        pair(0x17708,(i&255,))
        write(RAM+0x2f70,pack('<H',(i&1)<<10))
        pair(0x178d8,(i%8,(i>>1)&7))

    pair(0x1a41e)
    pair(0x208f6)
    for i in range(64): pair(0x2d56c,tuple(rng.randrange(65536) for _ in range(4)))
    for value in (0,1,255,256,0xffffffff):
        check(pair(RAM+0x90e,(value,),True)==255,'Unidentified constant')
    text=b'dynamic_keycode: 1234, raw_keycode: 7e06\n'
    check(pair(0x2c82c,(0x5555c,0x1234,0x7e06),True)==len(text),'Formatter length')
    for addr,expected in [(SINK,text),(0x2b57e,text+b'\0')]:
        actual=bytes(event[1] for event in trace[cores[0]] if event[0]==addr)
        check(actual==expected,'Formatted character callback')
    print('PASS encoder, initialization and split callbacks',sum(counts.values()),
          'pairs including',counts[0x157c0],'samples and',len(text),'observed formatted bytes',flush=True)
