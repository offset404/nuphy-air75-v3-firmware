"""Differential tests for the option filters, profile transfer, macro player,
PWM transactions and GPIO/ADC. Calls crossing the listed boundaries are
observed in order and supply the same deterministic data to both CPUs."""
from collections import Counter
from itertools import zip_longest
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM


def controls_diff(before,after,init,invoke):
    cpus = [init(before),init(after)]
    io = 0x40001000
    buf = RAM + 0x5800
    rng = Random(0x15946)
    trace = {cpu:[] for cpu in cpus}
    calls = {cpu:Counter() for cpu in cpus}
    count = Counter()
    # Do not intercept the callback selector. Both images really jump to
    # the function pointer selected by the Shift keys.
    services = {0x1a11a:0,0x1a120:1,0x1a128:1,0x167ee:0,0x176aa:0,
        0x1fd36:0,0x1fdb0:1,0x1fdee:0,0x1fe34:0,0x1fed4:0,0x1ff20:0,0x1ff6c:0,
        0x1ffd2:0,0x20026:0,0x2008a:0,0x200f8:0,0x20120:0,0x26f0c:0,0x1bbee:0,
        0x1a258:0,0x1b218:0,0x1a0ea:0,0x1a252:0,0x1a10e:0,0x1a114:0,0x16894:1,
        0x16900:1,0x1aec8:0,0x1fcac:0,0x264ce:0,0x1ae2c:3,0x1ae68:3,
        0x15576:1,0x15638:2,0x155ca:3,0x155b2:1,0x238ac:0,0x2721e:1,
        0x2723a:0,0x161a8:1,0x1628c:1,0x26b50:0,0x26bfc:4,0x26d8e:2,0x26eec:0,0x20001ebe:1}
    values = {}
    def service(cpu,pc,n,_):
        args = tuple(cpu.reg_read(X0+10+i) for i in range(services[pc]))
        result = values.get(pc,0)
        k = calls[cpu][pc]
        calls[cpu][pc] += 1
        if pc in (0x1ae2c,0x1ae68):
            layer,row,col = args
            result = (0x50e3 + layer*3511 + row*317 + col*13) & 65535
        elif pc == 0x15576:
            result = ((offset >> (8 if not k else 0)) & 255) if addr==0x1924c else (args[0]*71 + 7)&255
        elif pc == 0x238ac and k and switch_profile:
            result ^= 1
        elif pc == 0x26bfc:
            result = int(not fail_every or k % fail_every != 0)
        elif pc == 0x26d8e:
            ptr,size = args
            args = (size, bytes(cpu.mem_read(ptr,size)))
            result = int(bool(fail_every and k % fail_every == 1))
        elif pc == 0x155ca:
            args += (bytes(cpu.mem_read(args[0],args[2])),)
        elif pc in (0x167ee,0x1a120,0x1a128,0x16894,0x1fcac):
            args += (bytes(cpu.mem_read(RAM+0x2f70,14)),)
            if pc == 0x167ee and disturb:
                cpu.mem_write(RAM+0x2f70,b'\x6c\xb1')
        trace[cpu].append((pc,args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    def peripheral(cpu,op,reg,size,value,_):
        if op==UC_MEM_READ:
            k = calls[cpu][reg]
            calls[cpu][reg] += 1
            if reg==io+0x5a:
                cpu.mem_write(reg,bytes([int(k % busy != busy-1)]))
            if reg==io+0x5c:
                cpu.mem_write(reg,pack('<H',samples[k]))
            value=int.from_bytes(cpu.mem_read(reg,size),'little')
        # Unicorn can report the entire source register for a byte/halfword store.
        trace[cpu].append((op,reg,size,value & ((1 << (size*8))-1)))

    for cpu in cpus:
        for pc in services:
            cpu.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
        cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,peripheral,begin=io,end=io+255)
    addr=offset=fail_every=disturb=switch_profile=0
    busy=1
    samples=[0]*16
    def put(a,data):
        for cpu in cpus: cpu.mem_write(a,data)
    def run(group,entry,*args,returns=False):
        nonlocal addr
        addr=entry
        results=[]
        for cpu in cpus:
            trace[cpu].clear()
            calls[cpu].clear()
            result=invoke(cpu,entry,args,budget=200000)
            results.append(result)
        context=(group,hex(entry),count[group],args)
        left,right=map(trace.get,cpus)
        if left!=right:
            for i,(x,y) in enumerate(zip_longest(left,right)):
                if x!=y: raise ValueError((context,'event',i,x,y))
        if returns:check(results[0]==results[1],str((context,results)))
        for a,n in [(RAM+0x2418,0x7000-0x2418),(io,256)]:
            x,y=[cpu.mem_read(a,n) for cpu in cpus]
            if x!=y:
                raise ValueError((context,[(hex(a+i),j,k) for i,(j,k) in enumerate(zip(x,y)) if j!=k][:10]))
        count[group]+=1
        return results[0]

    for mask in [*range(256),0xffff,0x80000000,0xffffffff]:
        run('bit index',0x17c92,mask,returns=True)
    for _ in range(256):run('HSV',0x2021c,buf,rng.getrandbits(32))
    for flags in (0,0xffff,0x0104,0x0208,0xc0,0x5555):
        values[0x1a11a]=flags
        for pressed in (0,1,2):
            put(buf+8,bytes([pressed]))
            for disturb in (False,True):
                for key in range(0x6fff,0x7024):
                    run('options',0x1bcd2,key,buf,returns=True)
    for shift in (0,2,0x20,0x22,0xdd,0xff):
        values[0x176aa]=shift
        for pressed in (0,1,3):
            put(buf+8,bytes([pressed]))
            for key in range(0x781f,0x7836):
                run('lighting keys',0x1bf9e,key,buf,returns=True)
    for valid in (0,1):
        for _ in range(16):
            values.update({0x1a0ea:valid,0x1a11a:rng.getrandbits(16),0x1a10e:rng.getrandbits(8),
                           0x1a114:rng.getrandbits(8)})
            put(RAM+0x2ef3,rng.randbytes(1))
            run('input init',0x1a45c)
    for start in [0,1,31,189,190,191,192,193,194,195,196,391,1566,1568,1760,256*196+190,65534]:
        for length in (0,1,2,3,8,57,196,402):
            put(buf,rng.randbytes(420))
            for entry in (0x188c8,0x189c4,0x18b60):
                run('layers',entry,start,length,buf)
    for start in (0,3,7,8,255):
        for length in (0,1,2):run('reset',0x18f7e,start,length)
    run('erase macros',0x19176)
    for start in (0,1,0xfff,0x153c,0x153f,0x2000):
        for length in (0,1,8,32):run('read macros',0x191c4,start,length,buf)
    for profile in (0xa1,0xa2):
        values[0x238ac]=profile
        for switch_profile in (0,1):
            for offset in (0,0xff,0x100,0xffff,0xff00):
                for index in range(34):run('select macro',0x1924c,index)
    for delay in (0,1,4,5,6,255,256,65535):
        for flags in (0,0x40,0x80,0xc0,0xff):
            for key in (0,4,0xe3,255):
                values[0x155b2]=delay|(flags<<16)|(key<<24)
                run('macro step',0x192d6)
    for i in range(10):
        put(RAM+0x2418,rng.randbytes(434))
        for entry in (0x159d8,0x15a9c):
            color=rng.randbytes(3)
            run('PWM fill',entry,*color)
            put(RAM+0x24f0,b'\0')
            put(RAM+0x25c9,b'\0')
            run('PWM unchanged',entry,*color)
        for start in (0,1,2,251,252,308,309,311,312):
            for size in (0,1,3,17,312):run('frame',0x15946,buf,start,size)
        run('null frame',0x15946,0,0,312)
    for fail_every in (0,1,2,7):
        for dirty in range(4):
            put(RAM+0x24f0,bytes([dirty&1]))
            put(RAM+0x25c9,bytes([dirty>>1]))
            run('PWM send',0x15b60)
        for high in (0,1,2,3,47,95,96,97,255):
            run('LED current',0x15ed0,high*256+81)
        put(RAM+0x24f0,b'\x01')
        run('LED chip',0x15c0e,0x80800000)
        run('LED power',0x15e86)
    for _ in range(20):
        put(io,rng.randbytes(256))
        for entry in (0x20bd8,0x20caa):
            for mode in (0,1,2,3,4,255):
                run('GPIO',entry,rng.getrandbits(32),mode)
        for enable in (0,1,2):
            for mode in (0,1,2):run('protected',0x20d84,enable,rng.getrandbits(8),mode)
    for busy in (1,2,5):
        for samples in [[0]*16,[4095]*16,[2048]*16]+[[rng.getrandbits(16) for _ in range(16)] for _ in range(24)]:
            result=run('ADC',0x20902,returns=True)
            expected=2048-((sum(~v & 4095 for v in samples)+8)//16)
            check(result==expected & 0xffffffff and calls[cpus[0]][io+0x5a]==busy*17,'ADC samples')
    print('PASS controls',sum(count.values()),dict(count),flush=True)
