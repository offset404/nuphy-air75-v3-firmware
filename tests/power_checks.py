"""Battery measurements, shutdown timers, input transitions and wakeup masks."""
from collections import Counter
from struct import pack, unpack_from
from unicorn import UC_MEM_READ, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

IO, PFIC = 0x40001000, 0xe000e000
MEASURE, BATTERY, INTERVALS, SUPPLY, WAKE = 0x21038,0x21188,0x2634c,0x26422,0x22f8a
ADC_OFFSET,NOW,ELAPSED,TRANSPORT,REPORT = 0x20902,RAM+0x2066,RAM+0x20da,0x20266,0x2ced6
CURVE = 0x56358

def power_diff(before, after, init, invoke):
    cores = [init(b) for b in (before, after)]
    counts = Counter()
    state = {c:{} for c in cores}
    arity = {ADC_OFFSET:0,NOW:0,ELAPSED:1,TRANSPORT:0,REPORT:1,
             0x20a48:2,0x20b10:2,0x20bd8:2,0x20caa:2,0x20d84:3}

    def service(cpu, addr, n, _):
        s=state[cpu]
        args = [cpu.reg_read(X0+10+k) for k in range(arity[addr])]
        s['trace'].append((addr,*args))
        if addr == ELAPSED: result = s['delays'].pop(0)
        elif addr == NOW: result = s['clock']
        elif addr == ADC_OFFSET: result = s['offset'] & 0xffffffff
        elif addr == TRANSPORT: result = s['selected']
        else: result = 0
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    def io(cpu, op, addr, n, value, _):
        s=state[cpu]
        if op==UC_MEM_READ:
            if addr == IO+0x5a:
                # The ADC peripheral finishes, dropping its busy bit before
                # the real conversion loop reads it. Exercise 12-bit masking.
                cpu.mem_write(addr,b'\0')
                cpu.mem_write(IO+0x5c,pack('<H',0xf000 | s['samples'].pop(0)))
            if addr == IO+0xa4:
                cpu.mem_write(addr,pack('<I',s['gpio'].pop(0)))
            value=int.from_bytes(cpu.mem_read(addr,n),'little')
        s['trace'].append((op,addr,n,value & ((1 << (8*n))-1)))

    for cpu in cores:
        cpu.mem_map(PFIC,4096)
        for addr in arity: cpu.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
        for addr in (IO,PFIC):
            cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,io,begin=addr,end=addr+4095)

    def compare(category,entry,*,offset=0,samples=(2048,)*20,delays=(0,0),gpio=(0,0,0),fields=()):
        outputs=[]
        for c in cores:
            s=state[c]
            s.update(trace=[],samples=list(samples),offset=offset,delays=list(delays),
                     gpio=list(gpio),clock=0x12345678,selected=2)
            c.mem_write(IO,b'\x55'*4096)
            c.mem_write(PFIC,b'\x77'*4096)
            c.mem_write(RAM+0x2e00,b'\x00'*0x300)
            c.mem_write(RAM+0x3970,b'\x55'*0x60)
            for addr,fmt,value in fields: c.mem_write(RAM+addr,pack('<'+fmt,value))
            result=invoke(c,entry,budget=350000)
            ranges=[(RAM+0x2418,0x4be8),(IO,4096),(PFIC,4096)]
            outputs.append((result if entry==MEASURE else None,
                            s['trace'],[bytes(c.mem_read(a,n)) for a,n in ranges]))
        x,y=outputs
        if x!=y:
            raise ValueError((category,hex(entry),offset,samples[:3],delays,gpio,fields,
                x[0],y[0],len(x[1]),len(y[1]),[(u,v) for u,v in zip(x[1],y[1]) if u!=v][:5],
                [(hex(a+k),u,v) for (a,n),l,r in zip(ranges,x[2],y[2])
                 for k,(u,v) in enumerate(zip(l,r)) if u!=v][:8]))
        counts[category]+=1
        return x[0]

    # Visit both sides of all thresholds using realizable 20-sample totals.
    levels=unpack_from('<101H',before,CURVE-0x13000)
    if levels!=unpack_from('<101H',after,CURVE-0x13000):
        raise ValueError('Battery calibration curve changed')
    seen=set()
    for mv in (*levels,4100,100):
        for delta in (-1,0,1):
            total=round((1+(mv+delta)/2112)*20480)
            base,rem=divmod(total,20)
            samples=[base+1]*rem+[base]*(20-rem)
            seen.add(compare('curve',MEASURE,samples=samples))
    if seen != set(range(101)): raise ValueError(('Untested percentages',set(range(101))-seen))
    for value in (0,1,100,1024,2047,4095):
        for offset in (-32768,-83,-1,0,3,129,32767):
            compare('offset',MEASURE,samples=(value,)*20,offset=offset)
    for phase in (0,1,2,3,4,0xffffffff):
        for delay in (0,1999,2000,399999,400000):
            for mode in (1,4):
                for level in (0,16):
                    fields=((0x2fd0,'I',phase),(0x2fc4,'I',55),(0x2fc8,'I',99),(0x2e1c,'B',mode))
                    adc=3072 if delay%2 else 1024
                    compare('sampler',BATTERY,delays=(delay,),gpio=(level,level),
                            samples=(adc,)*20,fields=fields)
    for reset in (0,1):
        for delay in ((9,),(10,10),(10,20),(10,21),(21,0xffffffff)):
            for counter in (0,1,299,300,65534,65535):
                for mode,link,active in ((4,1,0),(2,3,1),(2,1,1),(2,1,0)):
                    fields=((0x2e26,'B',reset),(0x3068,'I',0xfffffffa),(0x3090,'H',counter),
                            (0x307c,'H',counter),(0x3092,'H',counter),(0x39ce,'B',active),
                            (0x2e1c,'B',mode),(0x2e1f,'B',link))
                    compare('timers',INTERVALS,delays=delay,fields=fields)
    for delay,last in ((0,0),(499,123),(500,123)):
        for supplied in (0,1):
            for mode in (0,1,3):
                for full in (0,1):
                    for pins in ((0,0,0),(16,16,16),(0,16,0),(16,0,16),(128,0,0),(144,16,16)):
                        fields=((0x306c,'I',last),(0x3072,'B',supplied),
                                (0x2e20,'B',mode),(0x2fcc,'B',full))
                        compare('supply',SUPPLY,delays=(delay,),gpio=pins,fields=fields)
    compare('gpio',WAKE)
    return dict(counts)
