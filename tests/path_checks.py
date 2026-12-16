"""Paired RV32 checks for 17 uncommon stock indirect sites.

Only virtual CPUs and virtual registers. The page service, reset request,
clock and SPI controller are intercepted. The USB, LED and GPIO tables and
handler addresses come from the firmware. Three LED paths require a
separately identified, synthetic alternative layout in the emulator's RAM.
"""
from pcmap import code as entry_pc
from collections import Counter
from random import Random
from struct import pack,unpack_from
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM,USB,APP

GPIO,IRQ=0x40001000,0xe000e000
PWM,LAYOUT,FRAME=RAM+0x2418,RAM+0x25cc,RAM+0x2e00
PARAMS,OUT,WIRED=RAM+0x7000,RAM+0x7100,0x5780c
LED,SPARKLE,FLAG2,FLAG1,GROUP=0x1589e,0x1c672,0x1c92c,0x1ca6c,0x1ccc4
READ_FRAME,FLUSH,POLL=0x20146,0x1d870,0x20280
BEGIN,SEND,END=0x26bfc,0x26d8e,0x26eec
PAGE,RESET,WAIT,TIME=RAM+0x14e,RAM+0x1e34,RAM+0x1ebe,RAM+0x2066
SETTINGS=RAM+0x2f98
# The PCs refer solely to exact stock instructions. Nothing jumps into
# the interior of a function in either CPU. Observe the stock call chain.
DEFAULT={0x1c924,0x1d87c,0x1f23e,0x1f258,0x20152,0x2028e,0x20a5e,0x20b26,
         0x26736,0x26750,0x26880,0x2a6d0,0x2a6e4,0x2a716}
ALTERNATE={0x1ca42,0x1cb82,0x1d076}

def path_diff(before,after,init,invoke):
    cpus=[init(image) for image in (before,after)]
    rng=Random(0x1d076)
    counts,hits=Counter(),Counter()
    phase=0
    variant=False
    regs=((RAM+0x2418,0x7300-0x2418),(GPIO,0x100),(USB,0x40),(IRQ+0x100,4))
    def put(addr,data):
        for cpu in cpus: cpu.mem_write(addr,data)
    def byte(addr,v): put(addr,bytes([v&255]))
    def word(addr,v): put(addr,pack('<I',v&0xffffffff))
    def read(cpu,addr,n): return bytes(cpu.mem_read(addr,n))
    trace=[]
    def observe(cpu,pc,size,data):
        hits[variant,pc]+=1
    for a in DEFAULT|ALTERNATE:
        cpus[0].hook_add(UC_HOOK_CODE,observe,begin=a,end=a)
    # These calls are recorded before executing their real code. Callback
    # arguments are logged only where the consumer actually reads them.
    observed={LED:4,0x15b60:0,0x15946:3,0x2a632:0,0x2945c:0,0x29460:0,
              0x2945e:0,0x29620:0,0x2a7f8:0}
    services={BEGIN:4,SEND:2,END:0,PAGE:4,RESET:0,WAIT:1,TIME:0,0x2951c:1,
              0x208f6:0,0x270d6:0}
    def event(cpu,pc,size,user):
        args=[cpu.reg_read(X0+10+i) for i in range(observed.get(pc,services.get(pc,0)))]
        if pc in observed:
            trace.append((pc,*args))
            return
        value=0
        if pc==TIME: value=(0xffe0+phase*13)&0xffffffff
        elif pc==BEGIN: value=int(phase%5!=0)
        elif pc==SEND:
            ptr,length=args
            if length not in (2,216): raise ValueError(('LED payload length',length))
            args=[read(cpu,ptr,length)]
            value=int(phase%7==0)
        elif pc==PAGE:
            # Only a captured operation in the CPU model. No storage API.
            if args!=[9,0x5000,0,0x2000]: raise ValueError(('page call',args))
            value=phase&1
        trace.append((pc,*args,value))
        cpu.reg_write(X0+10,value)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def mmio(cpu,access,addr,width,value,user):
        trace.append((addr,width,value&((1<<(8*width))-1)))
    for cpu in cpus:
        cpu.mem_map(IRQ,4096)
        for addr in (*observed,*services): cpu.hook_add(UC_HOOK_CODE,event,begin=addr,end=addr)
        for base,n in regs[1:]: cpu.hook_add(UC_HOOK_MEM_WRITE,mmio,begin=base,end=base+n-1)
    def run(entry,*args):
        nonlocal trace
        results=[]
        for cpu in cpus:
            trace=[]
            saved=[(X0+i,0x4131*i) for i in (8,9,*range(18,28))]
            cpu.reg_write_batch(saved)
            try: result=invoke(cpu,entry,(entry_pc(cpu,args[0]),) if entry==0x26888 else args,budget=160000)
            except Exception as e:
                raise ValueError((hex(entry),phase,hex(cpu.reg_read(PC)),trace[-5:])) from e
            if not all(cpu.reg_read(k)==v for k,v in saved): raise ValueError(('saved registers',hex(entry)))
            value=result if entry in (POLL,SPARKLE,FLAG2,FLAG1,GROUP) else None
            results.append((value,trace,*(read(cpu,a,n) for a,n in regs)))
        for i,(left,right) in enumerate(zip(*results)):
            if left==right: continue
            if i==0: raise ValueError((hex(entry),phase,'return',left,right))
            j=next((k for k,(x,y) in enumerate(zip(left,right)) if x!=y),min(len(left),len(right)))
            where=('trace',j) if i==1 else hex(regs[i-2][0]+j)
            raise ValueError((hex(entry),phase,where,left[j:j+3],right[j:j+3]))
        counts[entry]+=1
        return results[0][0]
    # Exercise the five cases of each stock GPIO jump table. Preserve the
    # order of pull and direction writes, including modes with two writes.
    for phase in range(24):
        mask=(0,1,0x100,0xc00,0xffffffff,rng.getrandbits(32))[phase%6]
        for pins in (0x20a48,0x20b10):
            for mode in (0,1,2,3,4,5,255):
                put(GPIO+0xa0,rng.randbytes(64))
                run(pins,mask,mode)
                expected=3 if mode<3 else 2 if mode<5 else 0
                if len(trace)!=expected: raise ValueError(('GPIO write count',mode,trace))
    # Copy the actual wired table, activate the report prefix, retrieve
    # lock LEDs, execute lifecycle hooks and issue simulated reset requests.
    for phase in range(12):
        put(RAM+0x55ec,bytes(48))
        word(RAM+0x3108,0)
        run(0x20260,0)
        if run(POLL)!=0: raise ValueError('unselected transport')
        run(0x2673e)
        run(0x2a68a,WIRED)
        run(0x2a71e)
        run(0x2a62c,phase*19)
        if run(POLL)!=phase*19: raise ValueError('host LEDs')
        for entry in (0x2a6c0,0x2a6d4,0x26722,0x2673e,0x2a6e8): run(entry)
        if run(POLL)!=0: raise ValueError('detached transport')
        run(0x26888,0x2a7f8 if phase&1 else 0)
        run(0x2685c)
    # Use the wired-in effect table, retaining the three arguments of its
    # readback function and the two bank flush decisions. Only the SPI
    # interface is substituted, so the submitted bytes can be compared.
    for phase in range(32):
        put(PWM,rng.randbytes(434))
        byte(PWM+216,phase&1)
        byte(PWM+433,(phase>>1)&1)
        run(FLUSH)
        put(OUT,rng.randbytes(320))
        for start,length in ((0,3),(3,51),(0,312),(249,24),(306,12),(309,3),(0,0)):
            run(READ_FRAME,OUT,start,length)
    # A transition from a lit mode to disabled clears all 104 outputs.
    # The stock loop handles output 83 separately due to its reduced drive.
    for phase in range(8):
        byte(RAM+0x36d4,0)
        put(SETTINGS,bytes((0,25,170,120,128,255)))
        put(FRAME,bytes((0,255,0,phase+1,1,0,0,0))+pack('<I',1))
        run(0x1dc66)
        pixels=[item for item in trace if item[0]==LED]
        if pixels!=[(LED,i,0,0,0) for i in range(104)]:
            raise ValueError(('lighting off',len(pixels)))
    # A seed that naturally selects LED 83 on the first sparkle.
    put(PARAMS,bytes((3,255,0)))
    for phase in range(32):
        put(RAM+0x2de8,pack('<H',151))
        word(RAM+0x2f8c,0)
        put(SETTINGS+1,bytes((phase*7,phase*5,255-phase,phase*8)))
        byte(RAM+0x5380,phase&1)
        run(SPARKLE,PARAMS)
        if len(trace)!=1 or trace[0][:2]!=(LED,83): raise ValueError('sparkle seed')
    # Stock metadata: LED 83 has flag 4 only and sits at (3,12), which
    # occurs in none of the eight group lists. Exercise all stock lists.
    layout=read(cpus[0],LAYOUT,408)
    if layout[304+83]!=4 or layout[:96].count(83)!=1 or layout[60]!=83:
        raise ValueError('unexpected ANSI geometry')
    for phase in range(8):
        n=before[0x59690-APP+phase]
        start=0x55fb8-APP+50*phase
        if any(unpack_from('<BB',before,start+i*2)==(3,12) for i in range(n)):
            raise ValueError('unexpected stock membership')
        byte(RAM+0x538d,phase)
        put(RAM+0x538e,bytes((255,128,45,phase%5)))
        for entry in (FLAG2,FLAG1,GROUP): run(entry,PARAMS)
    if {p for variant_flag,p in hits if not variant_flag}!=DEFAULT:
        raise ValueError(('stock sites',hits))
    # Separate alternative-layout fixture. No flash changes. Change one
    # in-memory flag and swap two RAM coordinates, then restore the table.
    variant=True
    try:
        for phase in range(8):
            put(LAYOUT,layout)
            byte(LAYOUT+304+83,7)
            row,col=unpack_from('<BB',before,0x55fb8-APP+50*phase)
            cell=row*16+col
            byte(LAYOUT+cell,83)
            byte(LAYOUT+60,layout[cell])
            byte(RAM+0x538d,phase)
            for entry in (FLAG2,FLAG1,GROUP): run(entry,PARAMS)
    finally:
        put(LAYOUT,layout)
    if {p for variant_flag,p in hits if variant_flag}!=ALTERNATE:
        raise ValueError(('alternate layout sites',hits))
    print('PASS indirect paths',sum(counts.values()),'paired cases,',
          len(DEFAULT),'stock-layout and',len(ALTERNATE),'alternate-layout-only sites',flush=True)
    return counts
