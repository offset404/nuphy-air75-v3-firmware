"""RAM radio routines against the original CPU image.

Synthetic register banks record every read and write. Their finite countdown,
write-to-clear IRQ flags and block responses exercise firmware behavior without
a model of the RF medium or a device connection.
"""
from pcmap import fixture as fake
from pcmap import opcode
from collections import Counter
from itertools import product
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM, END

MODEM,TIMER,ENGINE,BANK=0x4000c000,0x4000c200,0x4000c300,0x4000c400
LINK,DATA=RAM+0x6de4,RAM+0x5000
CLOCK=fake(0x2d512)
OPS={CLOCK:0,0x42284:2,0x4264c:1,0x42ac2:2}
RESULTS=(0x914,0x962,0xc98,0xe2e,0x1300)
WRAPPERS=(0xc14,0x11b0)

def radio_ram_diff(before,after,init,invoke):
    cpus=[init(image) for image in (before,after)]
    rng=Random(0x61475)
    log={c:[] for c in cpus}
    count=Counter()
    def word(c,p): return int.from_bytes(c.mem_read(p,4),'little')
    def service(c,pc,n,_):
        values=tuple(c.reg_read(X0+10+i) for i in range(OPS[pc]))
        log[c].append(('service',hex(pc),values))
        c.reg_write(X0+10,now if pc==CLOCK else 0)
        c.reg_write(PC,c.reg_read(X0+1))

    def access(c,op,addr,width,value,_):
        nonlocal pending,remaining,busy,iteration
        if op==UC_MEM_READ:
            if addr==TIMER+8:
                c.mem_write(addr,pack('<I',pending))
            elif addr==TIMER+100:
                remaining=max(0,remaining-1)
                c.mem_write(addr,pack('<I',remaining))
            elif addr==ENGINE+4 and routine==0x962 and busy>=0:
                if busy==0: c.mem_write(addr,pack('<I',word(c,addr)&~1))
                busy-=1
            elif addr==MODEM+0x58 and routine==0xe2e:
                c.mem_write(addr,pack('<H',iteration))
            elif addr==MODEM+0x60 and routine==0xe2e:
                c.mem_write(addr,pack('<H',iteration*257))
            elif addr==MODEM+0x30 and routine==0xe2e:
                level=levels[(word(c,MODEM)&127)+iteration]
                c.mem_write(addr,pack('<I',level<<15))
            value=int.from_bytes(c.mem_read(addr,width),'little')
        else:
            value &= (1<<(width*8))-1
            if addr==TIMER+8: pending &= ~value
            if addr==TIMER+100:
                remaining=2 if routine==0xe2e else wait
                iteration+=1
            if addr==MODEM+0x58: iteration=0
            if addr==ENGINE and routine==0x962 and value==1:
                c.mem_write(ENGINE+24,answer)
                busy=wait
        log[c].append(('read' if op==UC_MEM_READ else 'write',hex(addr),width,value))

    for c in cpus:
        c.mem_map(MODEM,4096)
        c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access,begin=MODEM,end=MODEM+4095)
        for pc in OPS: c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def put(p,b):
        for c in cpus: c.mem_write(p,b)
    def u32(p,x): put(p,pack('<I',x&0xffffffff))
    def u8(p,x): put(p,bytes([x&255]))
    def sample():
        nonlocal now,levels,answer
        now=rng.getrandbits(32)
        levels=rng.randbytes(64)
        answer=rng.randbytes(16)
        put(MODEM,rng.randbytes(0x500))
        put(LINK,rng.randbytes(128))
        put(DATA,rng.randbytes(1024))
        put(RAM+0x6f20,rng.randbytes(2))
        u32(RAM+0x32ec,ENGINE)
        u32(RAM+0x32f0,MODEM)
        u32(RAM+0x32fc,TIMER)
        u32(RAM+0x3304,BANK)
        u32(RAM+0x3224,CLOCK)
        u32(LINK+24,DATA)
    pending=remaining=busy=iteration=routine=wait=now=0
    answer=levels=b''
    def compare(entry,args=(),*,delay=2,irq=0):
        nonlocal pending,remaining,busy,iteration,routine,wait
        routine=entry
        wait=delay
        results=[]
        for c in cpus:
            pending,remaining,busy,iteration=irq,delay,-1,0
            log[c].clear()
            pc=RAM+entry
            # Stop just before MRET. Verify restoration of all interrupted
            # registers and the hardware-visible actions of each ISR body.
            if entry in WRAPPERS:
                stop=opcode(c,pc,74,bytes.fromhex('73002030'))
                assert bytes(c.mem_read(stop,4))==bytes.fromhex('73002030')
                state=[(X0+i,i*0x414141) for i in range(4,32)]
                c.reg_write_batch(state)
            else:
                stop=END
                state=[(X0+i,i*0x414141) for i in (8,9,*range(18,28))]
                c.reg_write_batch(state)
            try: ret=invoke(c,pc,args,until=stop,budget=40000)
            except Exception as error:
                raise ValueError((hex(entry),count[hex(entry)],args,hex(c.reg_read(PC)),log[c][-8:])) from error
            for r,v in state+[(X0+2,RAM+0x8000),(X0+1,END)] if entry in WRAPPERS else state:
                if c.reg_read(r)!=v: raise ValueError(('restore',entry,r))
            results.append((ret if entry in RESULTS else None,log[c][:],
                bytes(c.mem_read(RAM+0x2418,0x7000-0x2418)),bytes(c.mem_read(MODEM,0x500))))
        left,right=results
        if left!=right:
            first=next((i for i,(a,b) in enumerate(zip(left[1],right[1])) if a!=b),
                       min(len(left[1]),len(right[1])))
            changed=[(hex(base+i),a,b) for base,j in ((RAM+0x2418,2),(MODEM,3))
                     for i,(a,b) in enumerate(zip(left[j],right[j])) if a!=b]
            raise ValueError((hex(entry),count[hex(entry)],args,left[0],right[0],
                              left[1][first:first+4],right[1][first:first+4],changed[:8]))
        count[hex(entry)]+=1
        return left[0]

    for i in range(128):
        sample()
        key=rng.randbytes(6)
        kind=i%2
        length=i%7
        u32(RAM+0x6f68,DATA if length else 0)
        for j in range(length):
            put(DATA+12*j,pack('<BB6sI',0,kind^(i//7%2),key if j==i%5 else rng.randbytes(6),
                               DATA+12*(j+1) if j+1<length else 0))
        peer=bytes([0xaa,0xec|kind])+key
        found=compare(0x914,(int.from_bytes(peer[:4],'little'),int.from_bytes(peer[4:],'little')))
        assert found==int(i%5<length and not i//7%2)
        dest=DATA+64 if i%2 else DATA+9
        assert compare(0x962,(DATA+1,DATA+9,dest),delay=i%5)==0
        assert bytes(cpus[0].mem_read(dest,16))==answer

    for i in range(512):
        sample()
        u32(MODEM+56,i)
        u8(LINK+6,0x80 if i&1 else i)
        u8(LINK,i>>1)
        u8(LINK+4,i//3)
        compare(0xc14 if i&256 else 0xb14)
    for i in range(1024):
        sample()
        irq=(i&15)|((i&0xf0)<<8)
        u32(TIMER+12,0x4000 if i&0x100 else 0)
        u32(MODEM,(i%7%4)<<12)
        u32(TIMER+80,(i//5%2)<<5)
        u8(DATA+1,i%6)
        compare(0x11b0 if i&512 else 0xfc6,irq=irq)

    for a,b,delay in product((0,1,2,0x80),(0,1,2,0x40),(0,1,5)):
        sample()
        u8(LINK,a)
        u8(LINK+1,b)
        compare(0xc5e,delay=delay)
    for i in range(2048):
        sample()
        u32(MODEM+48,(i&1023)<<5 | rng.randrange(256)<<15)
        u32(MODEM+56,(i%4)<<27 | (32 if i%17==0 else 0))
        u8(LINK+6,0 if i%7==0 else 0x40)
        length=i%256
        u8(DATA+1,length)
        u8(DATA+9+length,(i//8)&255)
        put(DATA+320,pack('<h',rng.randrange(-32768,32768) if i%3 else 0))
        compare(0xc98,(DATA,i%5,DATA+300 if i%11 else 0,DATA+320 if i%13 else 0))
    for mode,phy,sent,reply in product(range(5),range(4),(0,1,128),(0,1,128)):
        sample()
        u32(MODEM,phy<<12)
        u8(LINK+2,sent)
        u8(LINK+3,reply)
        compare(0xd36,(mode,phy,42))
    for i in range(64):
        sample()
        if i<40: put(DATA,(1<<i).to_bytes(5,'little'))
        threshold=rng.randrange(-110,-10)
        compare(0xe2e,(threshold&0xffffffff,DATA))
    for i in range(1024):
        sample()
        mask=rng.getrandbits(32) if i%3 else (0xffffffff if i%2 else 0)
        u32(LINK+48,mask)
        u8(LINK+55,i)
        u8(LINK+77,i%32)
        u8(LINK+81,bin(mask).count('1') if i%5 else 0)
        compare(0x11fa)
        period=(0x10000,0xfff00000,0x1fffe)[i%3]
        u32(RAM+0x6c6c,period)
        anchor=period-90
        u32(LINK+68,anchor)
        u8(LINK+54,1+i%17)
        u8(LINK+5,int(i%7==0))
        now=(anchor+(0,1,31,32,33,129,522,3400)[i%8])%period
        compare(0x1300 if i%5 else 0x1268)
    for flags,delay in product(range(4),range(6)):
        sample()
        u32(BANK+144,flags<<25)
        compare(0x13a4,delay=delay)
    print('PASS radio RAM',sum(count.values()),dict(count),flush=True)
