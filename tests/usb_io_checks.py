"""Check both RV32 images through all 88 transport/service entry points.
The USB controller, interrupt controller, GPIO and RAM below the stack are
emulated. Timing, flash, reboot, external callbacks and BLE are synthetic.
No host keyboard, USB device, bootloader or operating system APIs are used.
"""
from pcmap import fixture as fake
from pcmap import code
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM,USB

GPIO,SERIAL,IRQ=0x40001000,0x40003000,0xe000e000
STATE,DMA,PACKET,ACTIVE=RAM+0x30d4,RAM+0x53ac,RAM+0x4900,RAM+0x55ec
TIME,DELAY,WAIT=RAM+0x2066,RAM+0x1e24,RAM+0x1ebe
SAVE,RESTORE=0x20e16,0x20e32
PRIMARY,BITMAP=0x2029a,0x202aa
PUBLISH,RF,POWER=0x39654,0x30274,0x2fc38
DEFER,LEVEL,PARAM=0x3228e,0x2d286,0x47a28
START,DETACH,ACTION,STOP=map(fake,(0x1688a,0x1688c,0x1688e,0x16890))
ENDPOINTS=(0x29820,0x2993a,0x29a54,0x29b6e)
DIRECT=(0x29518,0x29512,0x294ec,0x294e8)
# True void default callbacks and constant-return hooks in this build.
EMPTY=(0x2945c,0x2a7f8,0x2b29c,0x2ceca,0x2cecc,0x2d510,0x2d61e,0x2f58c,0x2f58e)
FIXED=(0x2ef3a,0x2f590,0x2f594,0x2f598)

def usb_io_diff(before,after,init,invoke):
    cpus=[init(data) for data in (before,after)]
    rng=Random(0x2945c)
    counts,edges=Counter(),Counter()
    calls={
        TIME:0, DELAY:1, WAIT:1, SAVE:1, RESTORE:1, PRIMARY:1, BITMAP:1,
        PUBLISH:4, RF:3, POWER:1, DEFER:3, LEVEL:1, PARAM:2,
        START:0, DETACH:0, ACTION:0, STOP:0,
        0x208f6:0,0x270d6:0,0x2951c:1,RAM+0x1e34:0,0x23c3a:0,0x23e78:0,
        0x2cde2:2,0x20260:1,0x2ceda:0,RAM+0x14e:4,RAM+0x1f50:1,
        0x3193c:4,0x3192a:1,0x31d38:0,RAM+0x2058:0,0x2ff68:0,
        0x300ca:0,0x3016c:1,0x2d9b2:4,0x2da88:3,0x39702:2,
    }
    has_result=set(ENDPOINTS+DIRECT+FIXED+(
        0x2967c,0x29c36,0x2a626,0x2a632,0x2a6aa,0x2a746,0x2a750,0x2a75a,
        0x2a764,0x2a7fa,0x2aab0,0x2aaee,0x2c88e,0x2c96c,0x2c9aa,0x2ca24,
        0x2ca28,0x2ca70,0x2cafa,0x2cafe,0x2cb0e,0x2cb26,0x2cb3e,0x2ced6,
        0x2da6c,0x2da82,0x2e048,0x2ef2c))
    def put(addr,data):
        for cpu in cpus: cpu.mem_write(addr,data)
    def byte(addr,v): put(addr,bytes([v&255]))
    def word(addr,v): put(addr,pack('<I',v&0xffffffff))
    def read(cpu,addr,n): return bytes(cpu.mem_read(addr,n))
    trace=[]
    def service(cpu,addr,size,user):
        nonlocal ticks
        args=[cpu.reg_read(X0+10+i) for i in range(calls[addr])]
        result=0
        if addr==TIME:
            result=(now+ticks)&0xffffffff
            ticks+=1
            # An interrupt may arrive even in the timeout check itself.
            if release==ticks: cpu.mem_write(STATE+44+channel,b'\x00')
        elif addr==DELAY and release==-1: cpu.mem_write(STATE+44+channel,b'\x00')
        elif addr==SAVE: cpu.mem_write(args.pop(),pack('<I',0x49230000|phase))
        elif addr in (PRIMARY,BITMAP):
            args=[read(cpu,args[0],8 if addr==PRIMARY else 20)]
            if phase&2: cpu.mem_write(RAM+0x2f70,pack('<H',phase))
        elif addr==RF:
            args[1]=read(cpu,args[1],args[2])
            result=phase&1
        elif addr==PARAM:
            out=args.pop()
            args.append(read(cpu,out,1))
            if phase&1: cpu.mem_write(out,bytes([phase&255]))
        elif addr==RAM+0x2058: result=now
        elif addr==0x23e78: result=0xabc00000|phase
        elif addr in (0x23c3a,0x2ff68,0x300ca,0x3016c,POWER,LEVEL,RAM+0x14e): result=phase&1
        elif addr in (START,DETACH,ACTION): args=[read(cpu,ACTIVE,48)]
        trace.append((addr,*args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def write(cpu,access,addr,size,value,user):
        trace.append((addr,size,value&((1<<(8*size))-1)))
    def poll(cpu,access,addr,size,value,user):
        nonlocal polls
        polls+=1
        if polls>=1+phase%4: cpu.mem_write(addr,b'\x40')
    regions=((RAM+0x2418,0x7000-0x2418),(GPIO,0x100),(USB,64),(IRQ+0x100,4),(SERIAL+0x400,8))
    for cpu in cpus:
        for a in (IRQ,SERIAL): cpu.mem_map(a,4096)
        for a in calls: cpu.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
        for a,n in regions[1:]: cpu.hook_add(UC_HOOK_MEM_WRITE,write,begin=a,end=a+n-1)
        cpu.hook_add(UC_HOOK_MEM_READ,poll,begin=SERIAL+0x405,end=SERIAL+0x405)
    def run(entry,*args):
        nonlocal trace,ticks,polls
        results=[]
        for cpu in cpus:
            trace=[]
            ticks=polls=0
            saved=[(X0+i,i*0x1101) for i in (8,9,*range(18,28))]
            cpu.reg_write_batch(saved)
            try: value=invoke(cpu,entry,args,budget=100000)
            except Exception as error:
                raise ValueError((hex(entry),phase,hex(cpu.reg_read(PC)),trace[-6:])) from error
            if not all(cpu.reg_read(k)==v for k,v in saved):
                raise ValueError(('saved registers',hex(entry)))
            results.append((value if entry in has_result else None,trace,polls,
                            *(read(cpu,a,n) for a,n in regions)))
        for part,(left,right) in enumerate(zip(*results)):
            if left==right: continue
            if part in (0,2): raise ValueError((hex(entry),phase,part,left,right))
            ix=next((i for i,(a,b) in enumerate(zip(left,right)) if a!=b),min(len(left),len(right)))
            item='service/MMIO #'+str(ix) if part==1 else hex(regions[part-3][0]+ix)
            raise ValueError((hex(entry),phase,item,left[ix:ix+4],right[ix:ix+4]))
        edges.update(item[0] for item in trace)
        counts[entry]+=1
        return results[0][0]
    ticks=polls=phase=channel=release=now=0
    # Identity and side effects of every true empty or constant-return hook.
    for entry in EMPTY+FIXED:
        n=2 if entry in EMPTY else 4
        i=entry-0x13000
        if before[i:i+n]!=cpus[1].mem_read(code(cpus[1],entry),n): raise ValueError(('default hook',hex(entry)))
        value=run(entry,0x5a,PACKET,0,4)
        if entry in FIXED and value!=int(entry!=0x2ef3a):
            raise ValueError(('constant',hex(entry)))
    for phase in range(16):
        put(SERIAL+0x400,bytes(8))
        put(GPIO,rng.randbytes(256))
        put(USB,rng.randbytes(64))
        put(RAM+0x2764,rng.randbytes(30))
        if phase&1: byte(RAM+0x2766,ord('N'))
        if phase&2: byte(RAM+0x2772,ord('A'))
        put(RAM+0x2fb4,rng.randbytes(16))
        run(0x29470)
        run(0x2945e if phase&1 else 0x296dc)
        run(0x29460)
        run(0x29620)
        run(0x29646,phase%3,phase//3)
        run(0x2967c)
    # Independent host sleep, readiness, previous transfer, completion and
    # wrapping timestamp schedules. Full USB enable/arm paths execute as RV32.
    for phase in range(160):
        now=(1000,0xfffffffe,0x80000000,0)[phase%4]
        release=(0,-1,1,2,3,4,5,0)[phase%8]
        put(PACKET,rng.randbytes(64))
        for channel,entry in enumerate(ENDPOINTS):
            put(STATE,rng.randbytes(48))
            byte(STATE+8,phase%13!=0)
            byte(STATE+21,(phase//4)&1)
            byte(STATE+44+channel,phase%5!=0)
            word(STATE+24+4*channel,(0,now-10,now+3,now+1)[(phase//8)%4])
            put(DMA,rng.randbytes(576))
            put(USB,rng.randbytes(64))
            run(entry,PACKET,(1,3,8,19,20,64)[phase%6])
            run(DIRECT[channel],PACKET)
        byte(STATE+47,phase&1)
        run(0x29c36,0 if phase%7==0 else PACKET,(0,1,63,64,65,255)[phase%6])
        run(0x2a626)
        run(0x2a62c,phase)
        run(0x2a632)
    for phase in range(48):
        put(PACKET,rng.randbytes(128))
        put(ACTIVE,bytes(48))
        word(RAM+0x3108,0)
        word(PACKET+20,ACTION if phase&1 else 0)
        word(PACKET+28,int(bool(phase&2)))
        word(PACKET+32,START if phase&4 else 0)
        word(PACKET+36,DETACH if phase&8 else 0)
        run(0x2a68a,PACKET if phase%5 else 0)
        for entry in (0x2a6aa,0x2a6c0,0x2a6d4,0x2a6e8,0x2a71e): run(entry)
        byte(RAM+0x2e2d,(phase//4)&1)
        put(RAM+0x2f70,pack('<H',0x80 if phase&1 else 0))
        run(0x2a638)
        for entry in (0x2a746,0x2a750,0x2a75a,0x2a764): run(entry,PACKET)
        for entry in (0x2c96c,0x2ca70,0x2ced2): run(entry,phase%3,PACKET,phase%21)
        run(0x2a7f0)
        run(0x2a7fa,0x7800,phase,PACKET)
        byte(RAM+0x3110,phase%4)
        for entry in (0x2aab0,0x2aaee,0x2ca24): run(entry)
        for entry in (0x2c964,0x2cece,0x2cb9e): run(entry,ACTION,START,DETACH,STOP)
        run(0x2c968,ACTION)
        run(0x2c996)
        word(RAM+0x3118,STOP if phase&1 else 0)
        run(0x2c99a)
        now=(3,0x3000,0xa8bfffff,0x80000000)[phase%4]
        word(RAM+0x3124,(0,0xa8bfa000,now)[phase%3])
        byte(RAM+0x3128,phase%5!=0)
        run(0x2c9aa)
        run(0x2ca28,phase%4)
        run(0x2cba2,0x71764129,phase,2480000,phase&1)
        run(0x2cb0e)
        run(0x2cb26)
        run(0x2cb3e,phase*1000)
        run(0x2cafa,phase)
        put(RAM+0x2e8a,rng.randbytes(3))
        run(0x2cafe,PACKET,PACKET+1,PACKET+2)
        run(0x2fc2c)
        run(0x2fc6a,PACKET+2,PACKET+1,PACKET)
        for entry in (0x2d1a0,0x2d4e8,0x2efa8,0x2d512): run(entry)
        for entry in (0x2d1d0,0x2efd8,0x2e994,0x2ef34): run(entry,ACTION if phase&1 else 0)
        run(0x2ef2c)
        run(0x2e986,START,DETACH)
        run(0x2db42,PACKET,PACKET+16)
        run(0x2db4c,phase,PACKET)
        run(0x2e048)
        run(0x2e196,phase&1)
        run(0x2ced6,phase)
        run(0x2da6c,phase)
        byte(RAM+0x3142,phase)
        run(0x2da82)
        run(0x2d9a6)
        run(0x2da82)
        for entry in (0x2b290,0x2b57e):
            run(entry,(0,0x61,0xffffff80)[phase%3],PACKET,phase%8,4)
        put(PACKET+64,b'%04x=%u\x00')
        put(PACKET+96,pack('<II',phase,0xffffffff-phase))
        run(0x2c88e,PACKET,1+phase%24,PACKET+64,PACKET+96)
    missing=set(calls)-edges.keys()
    if len(counts)!=88 or missing:
        raise ValueError(('transport coverage',len(counts),[hex(x) for x in missing]))
    print('PASS USB and transport callbacks',sum(counts.values()),'paired cases,',
          len(counts),'entries,',len(calls),'service boundaries',flush=True)
    return counts
