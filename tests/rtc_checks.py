"""RTC event queue, sleep, wake and interrupt tests on two RV32 cores.
Flash samples and asynchronous wakeups are fixtures. All accesses to the
emulated power controller and interrupt controller are compared in order.
"""
from pcmap import Runtime, opcode
from struct import pack
from collections import Counter
from unicorn import UC_MEM_READ, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

IO, PFIC, FLAG, TABLE = 0x40001000, 0xe000e000, RAM+0x3114, RAM+0x5400
DEEP, LIGHT, ISR = RAM+0x1cd6, RAM+0x1c96, RAM+0x21ee
CONTROL, START, EVENTS = 0x2b17c, 0x2b0f4, 0x2a8c8
DAY = 86400 * 32768

def rtc_diff(before, after, init, invoke):
    cores = [init(before), init(after)]
    state = {c:{} for c in cores}
    counts = Counter()
    # Firmware services outside this module have deterministic replies.
    arity = {0x271c0:0,0x2303a:0,0x23094:0,0x271c6:0,0x324a6:2,0x32144:2,
             0x3228e:3,0x3211a:2,0x32b28:1,0x31dd2:1,0x31d60:1,0x42926:0,
             RAM+0x14e:4,RAM+0x1e24:1}
    def mmio(c, op, addr, size, value, _):
        if op == UC_MEM_READ: value = int.from_bytes(c.mem_read(addr,size),'little')
        state[c]['trace'].append((op,addr,size,value & ((1 << (size*8))-1)))

    def service(c, addr, size, _):
        s = state[c]
        if addr in s['wfi']:
            s['trace'].append(('wfi',))
            if s['irq'] == 'wake': c.mem_write(FLAG,pack('<I',1))
            c.reg_write(PC,addr+4)
            return
        if addr == s['mret']:
            s['trace'].append(('mret',))
            c.reg_write(PC,c.reg_read(X0+1))
            return
        if addr == 0x20e32:
            s['trace'].append(('restore mask',c.reg_read(X0+10)))
            if s['irq'] == 'early': c.mem_write(FLAG,pack('<I',1))
            return
        args = [c.reg_read(X0+10+k) for k in range(arity[addr])]
        if addr == RAM+0x14e and args[0] == 6:
            target = args[2]
            args[2] = bytes(c.mem_read(target,6))
            c.mem_write(target,pack('<IH',s['samples'].pop(0),0x1234))
        s['trace'].append((addr,*args))
        value = {0x271c0:s['mode'],0x2303a:s['switch'],0x31dd2:s['msg']}.get(addr,0x49)
        c.reg_write(X0+10,value)
        c.reg_write(PC,c.reg_read(X0+1))

    for c in cores:
        c.mem_map(PFIC,4096)
        for address in (PFIC,IO):
            c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mmio,begin=address,end=address+4095)
        s = state[c]
        s['wfi'] = [Runtime(a) for a in range(RAM+0x90, RAM+0x2414, 2)
                    if c.mem_read(a,4) == pack('<I',0x10500073)]
        s['mret'] = opcode(c,ISR,22,pack('<I',0x30200073))
        if len(s['wfi']) != 2 or c.mem_read(s['mret'],4) != pack('<I',0x30200073):
            raise ValueError('RTC sleep/ISR instructions')
        for a in [*arity,*s['wfi'],s['mret'],0x20e32]:
            c.hook_add(UC_HOOK_CODE,service,begin=a,end=a)

    def compare(category, entry, args=(), *, mode=0, switch=0, msg=0, now=0,
                irq='none', retry=False, count=1, capacity=4, result=True):
        outputs=[]
        for c in cores:
            s=state[c]
            s.update(trace=[],mode=mode,switch=switch,msg=msg,irq=irq,
                     samples=[0x12345678]+([123] if retry else [])+[0x12345678])
            c.mem_write(IO,b'\x95'*4096)
            c.mem_write(PFIC,b'\x72'*4096)
            c.mem_write(IO+0x38,pack('<I',now))
            c.mem_write(RAM+0x3111,b'\x07')
            c.mem_write(RAM+0x2e28,b'\x0b')
            c.mem_write(RAM+0x3230,pack('<I',TABLE))
            c.mem_write(TABLE,b'\xa6'*64)
            c.mem_write(RAM+0x6c25,bytes([count,capacity]))
            c.mem_write(FLAG,b'\0'*4)
            value = invoke(c,entry,args,budget=150000)
            regions = [(IO,4096),(PFIC,4096),(RAM+0x2418,0x4be8)]
            outputs.append((value if result else None,s['trace'],[bytes(c.mem_read(a,n)) for a,n in regions]))
        if outputs[0] != outputs[1]:
            x,y=outputs
            raise ValueError((category,hex(entry),args,x[0], y[0],len(x[1]),len(y[1]),[(a,b) for a,b in zip(x[1],y[1]) if a!=b][:4],
                [(hex(a+k),v,w) for (a,n),m1,m2 in zip(regions,x[2],y[2])
                 for k,(v,w) in enumerate(zip(m1,m2)) if v!=w][:8]))
        counts[category] += 1
        return outputs[0][0]

    for count,capacity in ((0,0),(0,4),(3,4),(4,4),(8,4)):
        compare('start',START,count=count,capacity=capacity)
    for mask in (0,1,2,0x2000,0x2001,0x8000,0x8001,0xa000,0xffff,0x10022):
        for msg in (0,RAM+0x5200):
            compare('events',EVENTS,(9,mask),msg=msg)
    compare('interrupt',ISR,result=False)
    for mode,switch in ((1,0),(0,1),(1,1)):
        compare('mode',CONTROL,(0x100,),mode=mode,switch=switch)
    for now,deadline in ((0,0),(0,32),(0,33),(0,0xa6f63c80),(0,0xa6f63c81),
                        (DAY-50,3),(DAY-32,0),(100,DAY-46),(0x4001,0x6000),
                        (DAY-600,DAY-10),(0xffffffff,0),(0x3000,0x6000)):
        for irq in ('none','early','wake'):
            compare('sleep',CONTROL,(deadline,),now=now,irq=irq,retry=True)
    for now in (0,0x3fff,0x4000,0x53335477,0xffffffff):
        compare('power',DEEP,(0x1a,),now=now,result=False)
    compare('power',LIGHT,result=False)
    return dict(counts)
