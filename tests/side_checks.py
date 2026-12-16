"""Run the full side-light scheduler through indicator and gauge overlays."""
from random import Random
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

def side_diff(before, after, init, invoke):
    cpus=[init(before),init(after)]
    rng=Random(227)
    trace={c:[] for c in cpus}
    arity={0x20002066:0,0x200020da:1,0x20f62:0,0x20280:0,0x21032:0,0x20f68:1,0x1d87e:4}
    def service(cpu,addr,size,data):
        args=tuple(cpu.reg_read(X0+10+i) for i in range(arity[addr]))
        value=0
        if addr==0x20002066: value=now
        if addr==0x200020da: value=(now-args[0])&0xffffffff
        if addr==0x20280: value=leds
        if addr==0x20f62: value=power
        if addr==0x21032: value=1
        trace[cpu].append((hex(addr),args))
        cpu.reg_write(X0+10,value)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for c in cpus:
        for a in arity:c.hook_add(UC_HOOK_CODE,service,None,a,a)
    calls=0
    def compare(address):
        nonlocal calls
        for c in cpus:
            trace[c].clear()
            invoke(c,address,budget=100000)
        a,b=(trace[c] for c in cpus)
        if a!=b:
            j=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
            raise ValueError((hex(address),calls,j,a[j:j+4],b[j:j+4]))
        left,right=[c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus]
        check(left==right, 'side LED memory differences '+str(calls))
        calls+=1

    for i in range(768):
        now=rng.getrandbits(32)
        power=i&1
        leds=(i>>2)&3
        buf=bytearray(rng.randbytes(0x5400))
        for lo,hi in ((0x3000,0x3006),(0x3010,0x3015),(0x301c,0x301f),(0x3024,0x3026),
                      (0x302c,0x3032),(0x3050,0x305b),(0x3080,0x3087)):
            for j in range(lo,hi): buf[j]=rng.randrange(2)
        buf[0x2e17:0x2e19]=bytes([rng.randrange(10),rng.randrange(10)])
        buf[0x2e12]=rng.randrange(101)
        buf[0x2e22]=rng.randrange(101)
        buf[0x2e1c]=rng.randrange(5)
        buf[0x2e1f]=rng.randrange(3)
        buf[0x3071]=rng.randrange(104)
        buf[0x39c8:0x39d0]=bytes([i&1,i%6,rng.randrange(101 if i&1 else 6),
                                  rng.randrange(5),rng.randrange(2),rng.randrange(8),
                                  rng.randrange(2),rng.randrange(2)])
        buf[0x3014]=rng.randrange(224)
        buf[0x3001]=rng.randrange(128)
        buf[0x3013]=rng.randrange(256)
        buf[0x2ff4]=rng.randrange(11)
        buf[0x302e]=int(i%11!=0)
        for offset in (0x2ff8,0x2ffc,0x3018,0x3020,0x3028,0x300c):
            pack_into('<I',buf,offset,(now-rng.choice([0,30,90,99,100,150,250,1000]))&0xffffffff)
        for c in cpus:
            c.mem_write(RAM+0x2418,bytes(buf[0x2418:]))
            c.mem_write(0x400010a4,pack('<I',16 if i%3 else 0))
        compare(0x21266)
        compare(0x2276e)
        compare(0x227d0)
    for i in range(512):
        now=(0xfffff000+i*33)&0xffffffff
        for c in cpus:
            if i%64==0:
                c.mem_write(RAM+0x39c9, bytes([(i//64)%5,4,3,(i//64)%2,7,0,0]))
                c.mem_write(RAM+0x3014,b'\0')
                c.mem_write(RAM+0x2ff4,b'\x0a')
                c.mem_write(RAM+0x3095,b'\1')
        compare(0x227d0)
    return dict(total=calls,continuous=512)
