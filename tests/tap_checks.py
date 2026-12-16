"""Test dual-role key handling on isolated events and continuous sequences."""
from struct import pack,unpack
from random import Random
from collections import Counter
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC

def tap_diff(before,after,init,invoke):
    cpus=(init(before),init(after))
    counts=Counter()
    rng=Random(0x1711a)
    record=0x20007200
    head=0x20002ef4
    pending=0x200033dc
    trace=[]
    def callback(c,addr,size,user):
        arg=c.reg_read(X0+10)
        result=0
        if addr==0x16f44:
            value=arg&65535
            result=actions[value]
        elif addr==0x167ee:
            value=None
        else:
            # The temporary release in stock contains undefined padding.
            # Compare every defined field in both observer and output calls.
            event=c.mem_read(arg,12 if addr==0x1688a else 16)
            value=event[:9].hex()+event[12:13].hex()
            if addr==0x1681a:
                result=int(actions[int.from_bytes(event[:2],'little')]>>12 in (2,3,10,11))
        trace.append((hex(addr),value))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for a in (0x16f44,0x167ee,0x16198,0x16350,0x1681a,0x1688a,0x1688c):
            c.hook_add(UC_HOOK_CODE,callback,begin=a,end=a)
    def trial(fn,ev,label):
        values=[]
        for c in cpus:
            trace.clear()
            c.mem_write(record,ev)
            out=invoke(c,fn,(record,),budget=50000)
            values.append((out if fn==0x1711a else None,list(trace),
                           c.mem_read(record,16).hex(),c.mem_read(head,2).hex(),c.mem_read(pending,144).hex()))
        if values[0]!=values[1]:
            raise ValueError((label,counts,actions,ev.hex(),values))
        counts[label]+=1
    def reset(cursors,state):
        for c in cpus:
            c.mem_write(head,cursors)
            c.mem_write(pending,state)
    def event(pos,time,kind,pressed,flags):
        return pack('<HHIB3xI',pos,time&65535,kind,pressed,flags)
    keys=[0x100,0x101,0x102,0x103]
    for i in range(5000):
        actions={p:rng.randrange(65536) for p in keys}
        actions[0x100]=0x2104
        actions[0x101]=rng.choice([0x100,0x4,0xe3,0x2800,0xa0f0,0xa0f1,0xa0f4,0x3900,0x4102])
        now=rng.randrange(65536)
        def random_event(pos):
            return event(pos,now+rng.choice([0,1,199,200,201,65535]),rng.choice([0,1,1,1,2]),rng.randrange(2),rng.getrandbits(32))
        active=event(keys[0],now,rng.choice([0,1,1,1,2]),rng.randrange(2),rng.choice([0,0,0,1,0x10,0x11,0x20,0xf0]))
        cursors=bytes([rng.randrange(8),rng.randrange(8)])
        queue=b''.join(random_event(rng.choice(keys)) for _ in range(8))
        ev=random_event(rng.choice(keys[:2]))
        for fn,label in [(0x17056,'find_queued_release'),(0x1711a,'process_tap'),(0x1757e,'handle_record')]:
            reset(cursors,active+queue)
            trial(fn,ev,label)
    # Start empty, keep all state across calls. Include rapid typing, idle
    # ticks, multi-taps, unrelated releases, timeout and tick rollover.
    actions={0x100:0x2104,0x101:0xa1f1,0x102:0xe3,0x103:0x04}
    reset(bytes(2),bytes(144))
    now=65500
    pressed=set()
    for i in range(4000):
        now+=rng.choice([1,5,10,30,100,199,200,201,350])
        pos=rng.choice(keys)
        idle=not rng.randrange(5)
        if not idle: pressed.symmetric_difference_update({pos})
        trial(0x1757e,event(pos,now,int(not idle),int(pos in pressed),0),'stream')
    return dict(counts)

if __name__=='__main__':
    from lab_checks import init,invoke,port,em
    print(tap_diff(em.stock(),port.load(),init,invoke))
