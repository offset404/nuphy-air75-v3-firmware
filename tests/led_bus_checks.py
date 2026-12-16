"""SPI differential tests. No SPI device or physical interrupts are used.
Only the time source and progression of peripheral state are simulated."""
from collections import Counter
from itertools import product,zip_longest
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM


def led_bus_diff(before,after,init,invoke):
    rng=Random(0x26bfc)
    cores=[init(b) for b in (before,after)]
    gpio,spi,irq=0x40001000,0x40004000,0xe000e000
    select,busy=RAM+0x30a8,RAM+0x30ae
    calls=Counter()
    state={cpu:Counter() for cpu in cores}
    traces={cpu:[] for cpu in cores}
    def clock(cpu,pc,size,_):
        st=state[cpu]
        if pc==0x200020b2:
            result=st['time']
            traces[cpu].append(('start',result))
        else:
            start=cpu.reg_read(X0+10)
            st['time']=(st['time']+25)&65535
            result=(st['time']-start)&65535
            traces[cpu].append(('elapsed',start,result))
            if result>=complete:
                cpu.mem_write(busy,b'\0')
                if not st['dma']:cpu.mem_write(select,bytes(4))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def bus(cpu,op,reg,n,value,_):
        st=state[cpu]
        if op==UC_MEM_READ:
            if reg==spi+6:
                st['poll']+=1
                cpu.mem_write(reg,bytes([0x40 if st['poll']>=ready else 0]))
            if reg==spi+7:
                cpu.mem_write(reg,bytes([max(0,fifo-st['read'])]))
                st['read']+=1
            if reg==gpio+13:
                st['protect']+=1
                if st['protect']==2 and retry:
                    cpu.mem_write(reg,bytes([cpu.mem_read(reg,1)[0]^1]))
            value=int.from_bytes(cpu.mem_read(reg,n),'little')
        else:
            value &= (1<<(n*8))-1
            if reg==spi+2:st['dma']+=1
            if reg==spi+12:
                start=int.from_bytes(cpu.mem_read(spi+24,2),'little')
                end=int.from_bytes(cpu.mem_read(spi+28,2),'little')
                check((end-start)&65535==value,'DMA range')
                traces[cpu].append(('DMA bytes',bytes(cpu.mem_read(RAM+start,value))))
        traces[cpu].append((op,reg,n,value))
    for cpu in cores:
        cpu.mem_map(spi,4096)
        cpu.mem_map(irq,4096)
        for base in (spi,irq,gpio):
            cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,bus,begin=base,end=base+4095)
        for pc in (0x200020b2,0x200020c2):
            cpu.hook_add(UC_HOOK_CODE,clock,begin=pc,end=pc)

    def put(addr,data):
        for cpu in cores:cpu.mem_write(addr,data)
    def run(entry,args=(),selected=0,occupied=0,initialized=0):
        put(gpio,rng.randbytes(256))
        put(spi,rng.randbytes(32))
        put(select,pack('<IBBB',selected,0,initialized,occupied))
        result=[]
        for cpu in cores:
            traces[cpu].clear()
            state[cpu].clear()
            state[cpu]['time']=65500
            result.append(invoke(cpu,entry,args,budget=300000))
        case=(hex(entry),args,selected,occupied,complete,ready,retry,fifo)
        if entry in (0x26bfc,0x26d8e): check(result[0]==result[1],str((case,result)))
        for i,(x,y) in enumerate(zip_longest(*map(traces.get,cores))):
            if x!=y:raise ValueError((case,i,x,y))
        for addr,n in [(gpio,256),(spi,32),(irq+256,4),(RAM+0x2418,0x7000-0x2418)]:
            x,y=[cpu.mem_read(addr,n) for cpu in cores]
            if x!=y:raise ValueError((case,[(hex(addr+i),a,b) for i,(a,b) in enumerate(zip(x,y)) if a!=b][:10]))
        calls[hex(entry)]+=1
    complete,ready,retry,fifo=25,1,0,0
    for initialized in (0,1):run(0x26b50,initialized=initialized)
    for retry,fifo,selected in product((0,1),(0,1,7),(0,1,0x80400000)):
        run(0x20001f52,selected=selected)
    for select_mask,reverse,mode,divider in product((0,0x11,0x80400000),(0,1),
                                                    (0,1,2,3),(0,1,2,6,255,256)):
        for selected,complete in ((0,25),(0x10,75),(0x80800000,125)):
            run(0x26bfc,(select_mask,reverse,mode,divider),selected)
    put(RAM+0x5800,rng.randbytes(4096))
    for size,occupied,complete,ready in product((0,1,2,216,4095,4096),(0,1),(25,75,100,125),(1,2,5)):
        run(0x26d8e,(RAM+0x5800,size),occupied=occupied)
    # Retain the real call chain from RGB routing to the bus and RAM release.
    # Compare both DMA addresses and the complete bytes read by the controller.
    for complete in (25,75,125):
        ready=1
        run(0x159d8,(0x12,0x34,0x56))
        put(RAM+0x24f0,b'\1')
        put(RAM+0x25c9,b'\1')
        run(0x15b60)
        check(state[cores[0]]['dma']==(2 if complete>=100 else 4),'both PWM banks submitted')
    print('PASS LED SPI',sum(calls.values()),dict(calls),flush=True)
