"""Differential checks of action translation, routing and layer controls."""
import random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC

def action_diff(before,after,init,invoke):
    cpus = (init(before),init(after))
    rng = random.Random(0x16350)
    counts = {}
    options = 0x20002f70
    record = 0x20007200
    def write(addr,data):
        for cpu in cpus:
            cpu.mem_write(addr,data)
    def same(label,context,values):
        if values[0]!=values[1]:
            raise ValueError((label,context,values))
        counts[label]=counts.get(label,0)+1
    # Every raw 16-bit key code, plus the option-dependent substitutions
    # both alone and as the low half of a chord or tap.
    special=[0x29,0x2a,0x31,0x35,0x39,0x82,*range(0xe0,0xe8)]
    for mask in [0,65535,*[1<<i for i in range(12)],*[rng.randrange(4096) for _ in range(24)]]:
        write(options,pack('<H',mask))
        keys=range(65536) if not mask else [chord|key for chord in (0,0x0100,0x1f00,0x2300,0x4000) for key in special]+list(range(0x5000,0x5020))
        for key in keys:
            for fn in ((0x1a92e,0x1ab30) if key<256 else (0x1ab30,)):
                same('keymap' if fn==0x1a92e else 'translation',(hex(key),hex(mask)),[invoke(c,fn,(key,)) for c in cpus])
    # Trace external services and outputs. Leave all layer, modifier, and
    # one-shot state changes running so nested synthetic releases are visible.
    arity={0x1ae16:2,0x17b44:1,0x16c08:2,0x17abe:1,
           0x16a5e:0,0x16892:0,0x1782c:0,0x161a8:1,0x1628c:1,
           0x202d0:1,0x20308:1,0x1b6b6:1,0x1b962:1,0x1baa8:0,
           0x1aeca:1,0x2026e:0,0x2951c:1,0x20001ebe:1,
           0x238e8:0,0x28742:0}
    trace=[]
    def service(cpu,addr,size,data):
        args=[cpu.reg_read(X0+10+i) for i in range(arity[addr])]
        if addr in (0x16c08,0x1ae16):
            args[1]&=65535
        if addr in (0x17b44,0x17abe):
            args=[cpu.mem_read(args[0],16).hex()]
        trace.append((hex(addr),*args))
        result=0
        if addr==0x1ae16: result=action if args[0]<=threshold else 1
        if addr==0x16c08: result=action
        if addr==0x17b44: result=allowed
        if addr==0x2026e: result=5
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for c in cpus:
        for a in arity: c.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def run(cpu,fn,arg):
        trace.clear()
        result=invoke(cpu,fn,(arg,))
        return (None if fn==0x16350 else result,list(trace),cpu.mem_read(record,16).hex(),cpu.mem_read(0x20002eee,32).hex())
    def trial(fn,arg,label):
        results=[]
        for cpu in cpus:
            cpu.mem_write(record,event)
            cpu.mem_write(0x20002eee,state)
            results.append(run(cpu,fn,arg))
        same(label,(hex(action),event.hex(),state.hex(),mask,allowed),results)
    keys=[0,1,4,0x39,0xe0,0xe7,0xe8,*range(0xf0,0xf6)]
    for i in range(12000):
        action=(i%16<<12)|(rng.randrange(16)<<8)|(rng.choice(keys) if i%3 else rng.randrange(256))
        state=bytearray(rng.randbytes(32))
        state[0x2f08-0x2eee]=rng.choice([0,1,2,3,0x12,0x13])
        state=bytes(state)
        mask=rng.choice([0,0x400])
        write(options,pack('<H',mask))
        threshold=rng.randrange(8)
        allowed=int(i%17!=0)
        tap=(rng.choice([0,1,2,4,5,6,15])<<4)|rng.randrange(2)
        event=pack('<HHIII',0x105,50000,int(i%97!=0),rng.randrange(2),tap)
        if i<1280:
            trial(0x16f44,0x105,'live_action')
            trial(0x1681a,record,'is_tap_key')
        trial(0x16350,record,'dispatch_action')
    return counts

if __name__=='__main__':
    from lab_checks import init,invoke,port,em
    print(action_diff(em.stock(),port.load(),init,invoke))
