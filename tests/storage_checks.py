"""Exercise the RAM serial code inside Unicorn. All writes terminate at a
bytearray or private emulated MMIO. Never opens a port or device file."""
from collections import Counter
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0
from emulate import RAM
from port import check

SYS=0x40001000
PORT=SYS+0x800
IRQ=0xe000e000
DATA=RAM+0x4800
ENTRY=RAM+0x14e

class Serial:
    def __init__(self,cpu):
        self.cpu=cpu
        self.pages=bytearray([255])*0x8000
        self.trace=[]
        self.busy=self.delay=self.pending=0
        self.status=0
        self.command=None
        self.word=self.address=0
        self.sent=[]
        cpu.mem_map(IRQ,4096)
        for a,n in ((IRQ,0x188),(SYS+0x40,8),(PORT,8)):
            cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.bus,begin=a,end=a+n-1)

    def transfer(self,value):
        if self.command is None:
            self.command=value
            self.sent=[]
            self.address=self.word=0
            return
        self.sent.append(value)
        if len(self.sent)==3:
            self.address=int.from_bytes(bytes(self.sent),'big')
            if self.command in (0xd8,0x20,0x81) and 0xf0000<=self.address<0xf8000:
                i=self.address-0xf0000
                n={0xd8:65536,0x20:4096,0x81:256}[self.command]
                check(i+n<=len(self.pages),'modeled erase outside settings')
                self.pages[i:i+n]=bytes([255])*n
        if len(self.sent)>3 and self.command==2:
            if 0xf0000<=self.address<0xf8000:self.pages[self.address-0xf0000]&=value
            self.address+=1

    def receive(self):
        if self.command==5:
            answer=self.status | int(self.pending>0)
            if self.pending:self.pending-=1
        elif 0xf0000<=self.address<0xf8000 and self.command==11:
            answer=self.pages[self.address-0xf0000]
        else:answer=(self.address*17+41)&255
        self.address+=1
        self.word=(self.word>>8)|(answer<<24)
        return answer

    def bus(self,c,kind,a,width,data,_):
        # Unicorn may pass the full source register for SB or SH.
        data&=(1<<(width*8))-1
        if kind==UC_MEM_READ:
            if a==PORT+6:
                data=0x80 if self.busy else 0
                if self.busy:self.busy-=1
            elif a==PORT+4:data=self.receive()
            elif a==PORT:data=self.word
            else:data=int.from_bytes(c.mem_read(a,width),'little')
            c.mem_write(a,data.to_bytes(width,'little'))
        elif a==PORT+6:
            if not data:self.command=None
            if data==5:self.busy=self.delay
            if data==21:
                self.transfer(self.word&255)
                self.word>>=8
        elif a==PORT+4:
            self.transfer(data)
            self.busy=self.delay
        elif a==PORT:self.word=data
        self.trace.append((kind,a,width,data))

def storage_diff(before,after,init,invoke):
    rng=Random(0x2000014e)
    pair=[init(b) for b in (before,after)]
    devices=[Serial(c) for c in pair]
    counts=Counter()
    def put(addr,data):
        for c in pair:c.mem_write(addr,data)
    def run(tag,addr,args,result=True):
        initial=rng.randbytes(8)
        put(IRQ,initial)
        put(IRQ+0x100,bytes(8))
        for s in devices:
            s.trace.clear()
            s.command=None
            s.pending=2
            s.busy=0
        values=[invoke(c,addr,args,budget=600000) for c in pair]
        if result:check(values[0]==values[1],(tag,args,values))
        a,b=[s.trace for s in devices]
        if a!=b:
            i=next((i for i,(u,v) in enumerate(zip(a,b)) if u!=v),min(len(a),len(b)))
            raise ValueError((tag,args,i,a[i:i+6],b[i:i+6],len(a),len(b)))
        check(devices[0].pages==devices[1].pages,(tag,'settings bytes'))
        for start,n in ((RAM+0x2418,0x4700),(SYS+0x40,8),(PORT,8),(IRQ,0x188)):
            x,y=[c.mem_read(start,n) for c in pair]
            if x!=y:raise ValueError((tag,args,[(hex(start+i),u,v) for i,(u,v)in enumerate(zip(x,y)) if u!=v][:12]))
        if a:
            check(pair[0].mem_read(IRQ+0x100,8)==initial,'interrupt mask restoration')
        counts[tag]+=1
        return values[0]

    # All operation selectors. Extra rows cross page and area boundaries,
    # the two address windows and both explicit wait/error paths.
    for op in range(256):
        put(SYS+0x40,rng.randbytes(8))
        put(DATA,rng.randbytes(1024))
        status=run('selector',ENTRY,(op,4,DATA,32))
        if op==5 or op>13:check(status==0xfffffffc,'unknown command')
    for op in (1,2,3,9,10,11):
        for a,n in ((0,0),(1,0),(0,1),(4,3),(0,4),(32,12),(252,8),(0x1fc,261),
                    (0x7f00,256),(0x7fff,2),(0x8000,0),(0x77ff0,16),(0x77ff0,17),
                    (0x7ff00,256),(0x80000,4),(0xf0000,8),(0xffffc,4)):
            for chip,opt in ((0,0),(0x83,0x20)):
                put(SYS+0x40,bytes([0,chip,0,0,0x10,opt,0,0]))
                put(DATA,rng.randbytes(800))
                for dev in devices:dev.delay=(a+n)%3
                run('window',ENTRY,(op,a,DATA,n))
    for op,a,n in ((1,0,65536),(1,0x12000,0x14000),(9,0x701,0x1012),
                   (9,0x1000,0x4000),(9,0,0x8000),(1,0,0x70000)):
        run('erase',ENTRY,(op,a,0,n))
    for i in (0,1,2,3,4,0x2000,0x1234,0x4321):
        for op in (4,6,7,8,12,13):
            for dev in devices:
                dev.status=(0,0x44,0x50,0x3c)[i%4]
                dev.delay=i%3
            run('special',ENTRY,(op,i,DATA,0))
    # Verify the stock mismatch result is the remaining byte count.
    expected=bytes((i*17+41)&255 for i in range(48))
    for i in range(13):
        payload=bytearray(expected)
        if i<12:payload[4*i]^=1
        put(DATA,bytes(payload))
        check(run('verify',ENTRY,(3,0,DATA,48))==(45-4*i if i<12 else 0),'verify result')
    # No mocked read_nv, write_nv, storage_command, copy or IRQ procedures.
    # A second write over non-erased bytes must leave neighbors untouched.
    for i in range(8):
        base=(0,250,255,256,0x4a1,0x4fe,0x1fee,0x2000)[i]
        n=(33,36,2,308,192,77,33,1)[i]
        initial=bytes([255])*0x8000
        for dev in devices:
            dev.pages[:]=initial
            dev.delay=0
        goal=bytearray(initial)
        count=max(0,min(n,0x2000-base))
        for j in range(2):
            payload=rng.randbytes(n)
            src=DATA+i%4
            put(src,payload)
            run('write_nv',0x26918,(src,base,n),False)
            goal[0x5000+base:0x5000+base+count]=payload[:count]
            check(devices[0].pages==goal,('page neighbors',i,j))
            put(src,bytes([0xcc])*n)
            run('read_nv',0x2688e,(src,base,n),False)
            check(pair[1].mem_read(src,n)==payload[:count]+bytes([0xcc])*(n-count),'storage round trip')
    # A separate CPU leaves the last status response at 5 (busy).
    # Run the full 0x80000 attempts without any hook shortening the loop.
    for image in (before,after):
        cpu=init(image)
        cpu.reg_write(X0+8,0x40002000)
        check(invoke(cpu,RAM+0x116,budget=40000000)==0,'serial timeout')
    counts['timeout']+=1
    print('PASS serial storage',sum(counts.values()),dict(counts),flush=True)
