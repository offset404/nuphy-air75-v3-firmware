"""Auxiliary LED, charge animation, option reports and timer comparisons."""
from collections import Counter
from random import Random
from struct import pack_into,pack

from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC

from emulate import RAM
from port import check

def indicator_diff(before, after, init, invoke):
    cpus = [init(before),init(after)]
    rng = Random(0x21462)
    totals = Counter()
    trace = {c:[] for c in cpus}
    arity = {
        0x20002066:0,0x200020da:1,0x20f62:0,0x20280:0,0x21032:0,0x20f68:1,
        0x1d87e:4,0x1d8b8:3,0x1d870:0,0x20001ebe:1,0x1fd5c:0,0x200dc:1,
        0x1fdb0:1,0x1fe80:3,0x29b6e:2,
    }
    def service(cpu, addr, size, data):
        calls = trace[cpu]
        args = tuple(cpu.reg_read(X0+10+i) for i in range(arity[addr]))
        if addr==0x29b6e:
            args = (bytes(cpu.mem_read(args[0],args[1])),args[1])
        result = 0
        if addr==0x20002066: result = now
        if addr==0x200020da: result = (now - args[0]) & 0xffffffff
        if addr==0x20f62: result = power
        if addr==0x20280: result = host[len(calls)%len(host)]
        if addr==0x21032: result = can_limit
        calls.append((hex(addr),args))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for c in cpus:
        for address in arity:
            c.hook_add(UC_HOOK_CODE,service,None,address,address)

    def compare(address, args=()):
        for c in cpus:
            trace[c].clear()
            invoke(c,address,args,budget=100000)
        left,right = [trace[c] for c in cpus]
        if left!=right:
            raise ValueError((hex(address),totals[address],left[:40],right[:40]))
        a,b = [c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus]
        if a!=b:
            differences = [(hex(i+0x2418),x,y) for i,(x,y) in enumerate(zip(a,b)) if x!=y]
            raise ValueError((hex(address),totals[address],differences[:10]))
        totals[address]+=1

    delays = (0,1,124,125,249,250,359,360,361,499,500,501,999,1000,1001,
              2000,2001,2799,2800,2999,3000,3260,3261,65535,0xffffffff)
    def set_clock(buf, offset, delay):
        pack_into('<I',buf,offset,(now-delay)&0xffffffff)
    for i in range(640):
        now = (i*311-50000) & 0xffffffff
        power = (i>>1)&1
        host = [rng.getrandbits(8) for _ in range(7)]
        can_limit = i%3
        state = bytearray(rng.randbytes(0x4000))
        for lo,hi in ((0x2e13,0x2e17),(0x3000,0x3006),(0x3010,0x3015),(0x301c,0x301f),
                      (0x3024,0x3025),(0x302c,0x3030),(0x3036,0x3037),(0x3050,0x305b),
                      (0x3080,0x3087),(0x308e,0x308f)):
            for j in range(lo,hi):state[j] = rng.randrange(2)
        for j in [0x2fe1,0x2ff5,0x3070]: state[j] = rng.randrange(2)
        state[0x2e12] = rng.choice([0,1,2,10,50,96,100])
        state[0x2e22] = state[0x2e12] if i%3 else rng.randrange(101)
        state[0x2e17] = rng.randrange(10)
        state[0x2e18] = rng.randrange(10)
        state[0x2e1c] = rng.randrange(5)
        state[0x2e1f] = rng.randrange(3)
        state[0x2e20] = rng.randrange(4)
        state[0x2fec] = state[0x2e20] if i%3 else rng.randrange(4)
        state[0x2e23] = rng.choice([0xa1,0xa2,0])
        state[0x3071] = rng.randrange(104)
        state[0x308f] = rng.randrange(3)
        pack_into('<H',state,0x3090,rng.choice([0,299,300,301]))
        for j in (0x2fd8,0x2fdc,0x2fe4,0x2fe8,0x2ff0,0x3008,0x300c,0x3020,0x3028,0x3038):
            set_clock(state,j,rng.choice(delays))
        if i%4==0: pack_into('<I',state,0x3038,0)
        state[0x39cc] = i%3
        state[0x39cd] = i&255
        state[0x39c9] = 0 if i%3==0 else (i&255)
        state[0x39ce] = i%2
        for c in cpus:
            c.mem_write(RAM+0x2418,bytes(state[0x2418:]))
            c.mem_write(0x400010a4,pack('<I',16 if i&1 else 0))
        for addr in (0x21462,0x214e0): compare(addr,((i>>2)&1,))
        for addr in (0x21518,0x2169c,0x217da,0x219b2,0x21cc0,0x21e20):
            compare(addr)
        compare(0x21f5e,(i%101,))
        for addr in (0x220c2,0x2265e,0x226ba,0x287a4):
            compare(addr)
    for i in range(400):
        now = (0xfffff000+i*137) & 0xffffffff
        for c in cpus:
            c.mem_write(0x400010a4,pack('<I',16 if (i//30)%2 else 0))
            c.mem_write(RAM+0x2e20,bytes([(i//30)%4]))
            c.mem_write(RAM+0x2e22,bytes([(i//25)%10]))
            c.mem_write(RAM+0x3050,b'\1')
        compare(0x220c2)
    return dict(total=sum(totals.values()), entries=len(totals),continuous=400)
