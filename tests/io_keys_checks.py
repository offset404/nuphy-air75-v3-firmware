"""Switch, power, profile and radio-key traces on isolated RV32 CPUs."""
from pcmap import code
from collections import Counter
from random import Random
from struct import pack, unpack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def io_keys_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    traces={c:[] for c in cpus}
    storage={c:bytearray(0x500) for c in cpus}
    rng=Random(0x23ea2)
    counts=Counter()
    io=0x40001000
    irq=0xe000e000
    keys=RAM+0x39f0
    mode=RAM+0x2e1c
    primary=RAM+0x4800
    bitmap=RAM+0x4820
    def write(a,v):
        for c in cpus:c.mem_write(a,v)
    def put(offset,value):
        write(RAM+offset,bytes([value]))
    def half(offset,value):
        write(RAM+offset,pack('<H',value))
    def word(offset,value):
        write(RAM+offset,pack('<I',value))

    # Hook the adjacent drivers. Internal calls, including profile recovery,
    # slot loops and the sleep transitions, execute directly in both images.
    no_args=[0x20f62,0x2a626,0x22f8a,0x2968e,0x2710a,0x23bd4,0x23bfc,
             0x23c26,0x2116c,0x2100c,0x21150,0x296dc,0x15b60,0x272f6,
             0x2ca24,0x2a78e,0x2265e,0x1a252,0x226ba,0x19176,0x2a92e,
             0x2877a,0x22712,0x200021d4,0x27c6e,0x1d128,0x2967c,0x176fe,
             0x176d4,0x167ee,0x272a0,0x2ceda,0x28742,0x20002066]
    args={a:0 for a in no_args}
    args.update({0x20f68:1,0x20a48:2,0x20001cd6:1,0x20a02:1,
                 0x200020da:1,0x1d8b8:3,0x20260:1,0x2cd2a:3,0x29646:2,
                 0x2cece:4,0x20002204:1,0x15ed0:1,0x20001ebe:1,0x2e6a8:1,0x16894:1})
    def service(cpu,pc,size,_):
        a,b,n,d=[cpu.reg_read(X0+i) for i in range(10,14)]
        result=0
        if pc==0x2688e:
            data=bytes(storage[cpu][b:b+n])
            cpu.mem_write(a,data)
            call=(a,b,n,data)
        elif pc==0x155ca:
            data=bytes(cpu.mem_read(a,n))
            storage[cpu][b:b+n]=data
            call=(b,n,data)
        elif pc==0x28564:
            call=(bytes(cpu.mem_read(a,16)),)
        elif pc==0x2951c:
            call=(a,b) if a==0x572b8 else (a,)
        elif pc in (0x202aa,0x2029a):
            length=20 if pc==0x202aa else 8
            call=(a,bytes(cpu.mem_read(a,length)),bytes(cpu.mem_read(RAM+0x2f70,2)))
            check(call[1]==bytes(length),'Switch report was not released')
            check(bool(call[2][0]&128)==(length==20),'Report format')
        else:
            call=(a,b,n,d)[:args[pc]]
            if pc==0x200020da:result=elapsed
            if pc==0x20002066:result=tick
            if pc==0x2ca24:result=slot
            if pc==0x20002204:result=(a+trial//4)&1
            if pc==0x2a626:result=suspended
            if pc==0x20f62:result=powered
            if pc==0x2967c:result=trial%2
            if pc==0x200021d4:result=(trial//8)%2
        traces[cpu].append((hex(pc),*call,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def access(cpu,op,addr,size,value,_):
        if op==UC_MEM_READ:
            value=int.from_bytes(cpu.mem_read(addr,size),'little')
        traces[cpu].append((hex(addr),op,size,value))
    for c in cpus:
        c.mem_map(irq,4096)
        for base in [io,irq]:
            c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access,begin=base,end=base+4095)
        for pc in (*args,0x2688e,0x155ca,0x28564,0x2951c,0x202aa,0x2029a):
            c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
        check(unpack('<I',c.mem_read(0x56158,4))[0]==code(c,0x15b60),'Light callback pointer')
    def compare(addr,*params):
        for c in cpus:
            traces[c].clear()
            invoke(c,addr,params)
        x,y=cpus
        if traces[x]!=traces[y]:
            idx=next((i for i,(a,b) in enumerate(zip(traces[x],traces[y])) if a!=b),
                     min(len(traces[x]),len(traces[y])))
            raise ValueError((hex(addr),trial,idx,traces[x][idx:idx+2],traces[y][idx:idx+2]))
        check(storage[x]==storage[y],f'Profile storage {addr:x} case {trial}')
        for base,n in [(io,256),(irq+0x180,4),(RAM+0x2418,0x7000-0x2418)]:
            a,b=x.mem_read(base,n),y.mem_read(base,n)
            if a!=b:
                raise ValueError((hex(addr),trial,[(hex(base+i),v,w)
                                 for i,(v,w) in enumerate(zip(a,b)) if v!=w][:10]))
        counts[addr]+=1
        return list(traces[x])

    def setup():
        for off,n in [(0x2e1c,10),(0x2ee0,24),(0x2f70,64),(0x303c,160),
                      (0x39c0,112),(0x5230,18)]:
            write(RAM+off,rng.randbytes(n))
        write(io,rng.randbytes(256))
        word(0x2dec,primary)
        word(0x2df0,bitmap)
        write(primary,rng.randbytes(64))
        write(mode,bytes([trial%5,(trial//5)%6,0,trial%4]))
        put(0x2e23,rng.choice([0,0xa1,0xa2]))
        put(0x2e25,int(trial%7==0))
        put(0x2eef,rng.choice([0,1,16]))
        put(0x2f9b,rng.choice([0,0,0,1,49,50,100,149,150,200,249]))
        put(0x39ca,rng.choice([0,0,1,8]))
        put(0x39ce,rng.randrange(2))
        put(0x3045,rng.choice([0,48,49,50,255]))
        put(0x3055,rng.randrange(2))
        put(0x3052,rng.randrange(2))
        put(0x3086,rng.randrange(2))
        put(0x3089,rng.randrange(8))
        put(0x308b,rng.randrange(8))
        put(0x308c,rng.randrange(2))
        if trial%7==0:word(0x3060,0)
        half(0x307c,rng.choice([0,99,100,5999,6000,12000,65535]))
        half(0x3092,rng.choice([0,11999,12000,65535]))
        put(0x30bd,int(trial%4==0))
        write(RAM+0x30c0,bytes([rng.randrange(3),rng.randrange(2),2,rng.randrange(2),4]))
        for i in range(4):
            key=rng.randrange(2)
            held=rng.choice([0,1,29,30,31,0x7fffffff,0xffffffff])
            write(keys+i*12,pack('<B3xIB3x',key,held,rng.randrange(2)))

    for trial in range(384):
        elapsed=rng.choice([0,49,50,99,100,101,250,0xffffffff])
        tick=rng.getrandbits(32)
        slot=rng.randrange(4)
        suspended=rng.randrange(2)
        powered=rng.randrange(2)
        setup()
        compare(0x232c2)
        for addr in [0x230ee,0x23194,0x231fe,0x23450,0x234fa]:
            compare(addr)
        setup()
        compare(0x239a6)
        compare(0x23680,trial%4)
        for a,b in [(0x3048,0x3053),(0x3096,0x3057)]:
            half(a,rng.choice([0,28,29,30,65535]))
            put(b,rng.randrange(2))
        compare(0x238f6)
        setup()
        nv=bytearray(rng.randbytes(0x500))
        for off in (0x425,0x461):
            nv[off]=rng.choice([0,1,3,4,8,255])
            nv[off+3]=rng.randrange(250)
        nv[0x25]=rng.choice([0,0xa5])
        for c in cpus:storage[c][:]=nv
        compare(0x23a50)
        compare(0x23c46)
        compare(0x24374,trial%2)
        setup()
        contacts=(trial//3)%4
        write(io+0xa4,pack('<I',contacts<<5))
        put(0x2e24,contacts if trial%8 else contacts^2)
        put(0x3046,int(trial%11==0))
        compare(0x23ea2)
    # The original writes a 5-byte table to the stack but divides an 8-bit
    # brightness by 50. Verify all five defined buckets, then demonstrate the
    # six exceptions with two different initial contents for the padding.
    elapsed=100
    def brightness(value):
        put(0x2e25,0)
        put(0x30bd,0)
        put(0x2f9b,value)
        write(RAM+0x39d0,bytes(16))
        put(0x2f98,4)
    for trial in range(250):
        brightness(trial)
        compare(0x23c46)
    for trial in range(250,256):
        for padding in (0,0x5a):
            brightness(trial)
            write(RAM+0x8000-19,bytes([padding]))
            for cpu,expected in zip(cpus,(padding,185)):
                traces[cpu].clear()
                invoke(cpu,0x23c46,())
                check(cpu.mem_read(RAM+0x2ee8,2)==bytes([expected])*2,
                      'Out-of-domain brightness policy')
                check(traces[cpu][-1]==('0x15ed0',expected*257,0),'Drive command')
    # The padding-dependent results above are deliberately excluded from
    # equivalence counts. Restore equal RAM before the next comparison.
    write(RAM+0x2ee8,bytes(2))
    for slot_index in range(4):
        setup()
        put(0x2e1c,1)
        write(keys+slot_index*12,bytes([1])+bytes(11))
        for trial in range(1,34):
            events=compare(0x23680,slot_index)
            check(bool(events)==(trial==31),'Long press must pair exactly once')
        put(0x39f0+slot_index*12,0)
        check(not compare(0x23680,slot_index),'A held key must not also select on release')
    return {hex(a):n for a,n in counts.items()}
