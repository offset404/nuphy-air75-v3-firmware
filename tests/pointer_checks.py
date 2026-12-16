"""Compare pointer motion, timers and command-mode handling on two RV32 cores."""
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC

RAM=0x20000000
SETTINGS=RAM+0x2df8
MODIFIERS=RAM+0x2f0b
COMMAND=RAM+0x2f10
KEY_OPTIONS=RAM+0x2f70
FLAGS=RAM+0x2f7c
TIMERS=RAM+0x2f7e
STATE=RAM+0x2f84
TICKS=0x200020b2
STEP,POLL,DOWN,UP=0x1b2ea,0x1b350,0x1b6b6,0x1b962
DISPATCH,HANDLE=0x1803a,0x18186
SUBMIT,RESET,INIT,CLEAR,LAYER=0x202c0,0x17b00,0x1a252,0x167ee,0x16894
PROFILE=bytes((1,20,10,30,5,40,8,40))

def pointer_diff(before,after,init,invoke):
    ref,lab=map(init,(before,after))
    rng=Random(0x75f3)
    stats=Counter()
    events=[[],[]]
    # Limit interception to outward calls. Check order, layer masks and
    # actual five-byte reports before the transient motion is restored.
    def capture(cpu,addr,size,trace):
        value=cpu.reg_read(X0+10)
        data=bytes(cpu.mem_read(value,5)) if addr==SUBMIT else value if addr==LAYER else None
        trace.append((addr,data))
        cpu.reg_write(X0+10,0)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for cpu,trace in zip((ref,lab),events):
        for addr in (SUBMIT,RESET,INIT,CLEAR,LAYER):
            cpu.hook_add(UC_HOOK_CODE,capture,trace,addr,addr)
    def put(addr,b):
        for cpu in (ref,lab):
            cpu.mem_write(addr,b)
    def run(addr,*args):
        for trace in events:
            trace.clear()
        old=invoke(ref,addr,args,budget=50000)
        new=invoke(lab,addr,args,budget=50000)
        start=SETTINGS-16
        size=STATE+12-start
        x=ref.mem_read(start,size)
        y=lab.mem_read(start,size)
        if x!=y or events[0]!=events[1] or (addr in (STEP,DISPATCH,HANDLE,TICKS) and old!=new):
            diff=[(hex(start+i),a,b) for i,(a,b) in enumerate(zip(x,y)) if a!=b]
            raise ValueError(('pointer',hex(addr),stats[addr],args,old,new,diff,events,
                              ref.mem_read(SETTINGS,8).hex(),ref.mem_read(STATE,8).hex()))
        stats[addr]+=1
        return old

    # Exercise the full one-byte input domain both at rest and during motion.
    for i in range(8):
        for key in range(256):
            report=bytes(4) if i==0 else bytes(rng.choice((0,1,127,128,255)) for _ in range(4))
            held=bytes([rng.randrange(256)])+report+bytes([i])+rng.randbytes(2)
            put(SETTINGS,rng.randbytes(8))
            for action in (DOWN,UP):
                put(STATE,held)
                run(action,key)
    for accel in range(8):
        for speed in (0,1,15,16,31,32,127,128,255):
            for ramp in (0,1,2,30,255):
                for repeat in (0,1,2,29,30,31,254,255):
                    put(SETTINGS+2,bytes([speed,ramp]))
                    put(STATE+5,bytes([accel,repeat]))
                    run(STEP)

    # Use the real timer conversion. Set the last activity timestamp relative
    # to its returned value to cover exact deadlines and modular wraparound.
    put(RAM+0x30b0,bytes(4))
    for ticks in (0,32768,0x200123):
        put(0x40001038,pack('<I',ticks))
        now=run(TICKS)
        for repeat in (0,1,2,30,254,255):
            for accel in range(8):
                for gap in (0,9,10,11,19,20,21,39,40,41,49,50,51,65535):
                    put(SETTINGS,PROFILE)
                    put(TIMERS,pack('<HH',*([(now-gap)&65535]*2)))
                    put(STATE,bytes((3,1,255,255,1,accel,repeat,repeat)))
                    run(POLL)
        for _ in range(512):
            axes=bytes(rng.choice((0,0,1,255,127,128)) for _ in range(4))
            put(SETTINGS,rng.randbytes(8))
            put(TIMERS,rng.randbytes(4))
            put(STATE,rng.randbytes(1)+axes+rng.randbytes(3))
            run(POLL)

    for key in range(256):
        for mode,mods in ((0,0),(0,0x22),(1,0),(1,0x22),(2,0),(2,0x22),(3,0)):
            put(MODIFIERS,bytes([mods]))
            put(FLAGS,rng.randbytes(1))
            put(KEY_OPTIONS,rng.randbytes(2))
            put(SETTINGS,rng.randbytes(8))
            put(COMMAND,pack('<IB3xI',mode,2 if mods else 0,SETTINGS+1 if mods else 0))
            run(HANDLE,key)
            run(DISPATCH,key)
    # Enter console using both Shift keys, then use M to start pointer setup.
    # Check all editable fields and clipping at the limits of a byte.
    put(COMMAND,bytes(12))
    put(MODIFIERS,b'\x22')
    run(HANDLE,6)
    put(MODIFIERS,b'\x00')
    run(HANDLE,16)
    for digit in range(30,40):
        run(HANDLE,digit)
        for value in (0,1,9,10,245,246,254,255):
            for arrow in (79,80,81,82):
                put(SETTINGS,bytes([value])*8)
                run(HANDLE,arrow)
    for key in (41,80,30,20,79,7):
        run(HANDLE,key)
    print('pointer differential calls',sum(stats.values()),{hex(k):v for k,v in stats.items()})
    transport_diff(before,after,init,invoke)


def transport_diff(before,after,init,invoke):
    """Replay full key dispatch and motion polling through all three tables.

    USB includes the EP3 DMA payload and transfer-completion ISR. For radios,
    stop at the respective queue entries and observe the complete call ABI.
    """
    usb=0x40008000
    key_down,key_up=0x161a8,0x1628c
    operations=[]
    for key in range(0xcd,0xe0):
        operations.extend(((key_down,key),(key_up,key)))
    # Opposing axes, simultaneous cursor & wheel, acceleration and buttons.
    chord=(0xcd,0xcf,0xd9,0xdc,0xd3,0xdd,0xde,0xdf,0xce,0xd0,0xda,0xdb)
    for key in chord:
        operations.extend(((key_down,key),(POLL,None),(POLL,None)))
    for key in chord:
        operations.extend(((key_up,key),(POLL,None)))
    def replay(image,table,enqueue):
        cpu=init(image)
        invoke(cpu,0x20260,(table,))
        cpu.mem_write(RAM+0x30dc,b'\x01')
        cpu.mem_write(SETTINGS,PROFILE)
        tx=int.from_bytes(cpu.mem_read(RAM+0x2fc0,4),'little')+64
        frames=[]
        def capture(cpu,addr,size,context):
            channel,p,length=cpu.reg_read_batch([X0+10,X0+11,X0+12])
            if channel!=2 or length!=6:
                raise ValueError(('radio pointer ABI',hex(addr),channel,length))
            frames.append(bytes(cpu.mem_read(p,length)))
            cpu.reg_write(X0+10,1)
            cpu.reg_write(PC,cpu.reg_read(X0+1))
        if enqueue:
            cpu.hook_add(UC_HOOK_CODE,capture,None,enqueue,enqueue)
        for i,(entry,key) in enumerate(operations):
            cpu.mem_write(0x40001038,pack('<I',i*3277))
            n=len(frames)
            invoke(cpu,entry,() if key is None else (key,),budget=80000)
            if not enqueue and cpu.mem_read(RAM+0x3102,1)[0]:
                if cpu.mem_read(usb+0x2c,1)[0]!=6:
                    raise ValueError('wrong EP3 pointer report length')
                frames.append(bytes(cpu.mem_read(tx,6)))
                cpu.mem_write(usb+6,b'\x02\x23')
                invoke(cpu,0x29cbc)
                if cpu.mem_read(RAM+0x3102,1)[0]:
                    raise ValueError('EP3 stayed busy after completion')
            if len(frames)!=n+1 and key is not None:
                raise ValueError(('missing pointer transition',hex(table),i,key))
        if frames[0]!=bytes((2,0,0,248,0,0)) or frames[-1]!=bytes((2,0,0,0,0,0)):
            raise ValueError('expected up then neutral pointer sequence')
        return frames
    reference=None
    for table,queue in ((0x5780c,None),(0x57bc4,0x2ca70),(0x57390,0x2ced2)):
        stock=replay(before,table,queue)
        port=replay(after,table,queue)
        if stock!=port or (reference is not None and stock!=reference):
            raise ValueError(('pointer transport mismatch',hex(table)))
        reference=stock
    print('PASS pointer transport',len(reference),'reports each via EP3 and both radio queues',flush=True)
