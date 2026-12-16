"""Run the cross-compiled readable branch and the exact binary in separate emulated CPUs."""
import os,sys,random,struct,collections
from pathlib import Path
import port
from port import check,ROOT,sha
sys.path.insert(0,str(ROOT/'tests'))
import emulate as em
from pcmap import code
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32
from emulate import APP,RAM,USB,END,BUF,pack,unpack
def init(b,on_ready=None):
    cpu=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    cpu.mem_map(APP,0x48000);cpu.mem_write(APP,b)
    for a,n in [(RAM,0x8000),(USB,4096),(0x40001000,4096)]:cpu.mem_map(a,n)
    if on_ready:on_ready(cpu)
    cpu.emu_start(APP,APP+0x2496,count=80000)
    check(cpu.reg_read(PC)==APP+0x2496,'startup')
    # Set up the DMA fixture by ABI. usb_io_diff tests usb_initialize from entry.
    cpu.mem_write(RAM+0x2fb4,pack('<4I',BUF,BUF+192,BUF+320,BUF+448))
    invoke(cpu,0x20e8c)
    return cpu
def invoke(c,a,args=(),budget=20000,until=END,stack_words=()):
    # The outgoing argument area is 16-byte aligned below the top of SRAM.
    top=RAM+0x8000-((4*len(stack_words)+15)&~15)
    if stack_words:c.mem_write(top,pack('<'+'I'*len(stack_words),*stack_words))
    regs=[(X0+1,END),(X0+2,top)]+[(X0+10+k,v)for k,v in enumerate(args)]
    c.reg_write_batch(regs)
    until=code(c,until)
    c.emu_start(code(c,a),until,count=budget)
    if c.reg_read(PC)!=until:raise ValueError(f'Run {a:#x} stopped at {c.reg_read(PC):#x}')
    if until==END:
        check(c.reg_read(X0+2)==top and c.reg_read(X0+3)==RAM+0x35e8,'SP or GP damaged')
    return c.reg_read(X0+10)
def usb_diff(before,after):
    ref,lab=map(init,(before,after))
    # Compare actual peripheral registers, transfer and DMA state, and all
    # addressable globals below the stack. Polling and clock are deterministic.
    def once(usb,dma,ram,case,until=END):
        for c in (ref,lab):
            c.mem_write(USB,usb);c.mem_write(BUF,dma);c.mem_write(RAM+0x30d4,ram)
            for k in range(8,10):c.reg_write(X0+k,k+0x7777)
            invoke(c,0x29cbc,until=until)
            if until==END:check(all(c.reg_read(X0+k)==k+0x7777 for k in (8,9)),'saved registers')
        for addr,n in [(USB,0x40),(RAM+0x2418,0x7000-0x2418)]:
            left=ref.mem_read(addr,n);right=lab.mem_read(addr,n)
            if left!=right:raise ValueError((case,[(hex(addr+i),x,y) for i,(x,y)in enumerate(zip(left,right))if x!=y][:12]))
        if until!=END:
            check([ref.reg_read(X0+k)for k in (10,11)]==[lab.reg_read(X0+k)for k in (10,11)],'EP4 arguments')
        stats[case[0]]+=1
    stats=collections.Counter()
    rng=random.Random(75323)
    def input_data(token,flags=2):
        usb=bytearray(rng.randbytes(64));usb[6:9]=bytes((flags,token,8))
        ram=bytearray(rng.randbytes(52));ram[0x28:0x2c]=pack('<I',0x57ae8)
        return bytes(usb),bytes(64),ram
    def request(bm,req,value=0,idx=0,length=0):
        usb,dma,ram=input_data(0xb0)
        data=pack('<BBHHH',bm,req,value,idx,length)
        once(usb,data+dma[8:],bytes(ram),('setup',bm,req,value,idx,length))
    for desc,indices in [(1,[0]),(2,[0]),(3,range(5)),(0x21,range(5)),(0x22,range(4)),(0x7f,[0])]:
        for index in indices:
            for length in (0,1,2,8,9,18,33,34,57,62,63,64,65,122,123,150,255):
                request(0x81 if desc>=0x21 else 0x80,6,desc*256+(index if desc==3 else 0),index if desc!=3 else 0,length)
    for req in (0,1,3):
        for ep in (0,1,2,3,4,0x81,0x82,0x83,0x84):
            for recipient in (0,1,2):
                for i in range(5):
                    request((128 if not req else 0)|recipient,req,i%2,ep,2 if req==0 else 0)
    for req in range(14):
        for interface in range(4):
            for value in (0,1,2,255,0x200,0x600):
                get=req in (1,2,3)
                request(0xa1 if get else 0x21,req,value,interface,1 if get else 0)
    for req in (2,4,5,7,8,9,10,11,12,255):
        for value in (0,1,2,8,15,127):
            request(0x80 if req in (8,10) else 0,req,value,0,int(req in (8,10)))
    for token in (0,1,2,3,4,0x40,0x41,0x42,0x43,0x44,0x20,0x21,0x22,0x23,0x24,0x25,0x30):
        for req in (0,3,5,6,9,11):
            for size in (0,8,64,65):
                usb,dma,ram=input_data(token);ram[16]=req;ram[18:20]=pack('<H',size)
                once(usb,dma,bytes(ram),('token',token,req,size),0x289d2 if token==0x44 else END)
    for flag in (0,1,4,5):
        for power in range(8):
            for bus in (0,4):
                for ready in (0,1):
                    usb,dma,ram=input_data(0,flag);usb=bytearray(usb);usb[5]=bus
                    ram[8]=ready;ram[20]=power
                    once(bytes(usb),dma,bytes(ram),('power_reset',flag,power,bus,ready))
    print('PASS USB differential',sum(stats.values()),dict(stats),flush=True)
def arithmetic_diff(before,after):
    import json
    from vectors import cases,is_math,bits_out
    ref,lab=map(init,(before,after))
    saved=[(X0+k,k*0x1717171)for k in (8,9,*range(18,28))]
    for c in ref,lab:c.reg_write_batch(saved)
    total=0
    for name,value in json.loads((port.HERE/'entries.json').read_text()).items():
        if not is_math(name):continue
        addr=int(value,16);wide=bits_out(name)==64
        def run(c):
            lo=invoke(c,addr,args,budget=80000)
            return lo|(c.reg_read(X0+11)<<32) if wide else lo
        for count,(x,y,args) in enumerate(cases(name,1500),1):
            left,right=run(ref),run(lab)
            if left!=right:raise ValueError((name,hex(x),hex(y),hex(left),hex(right)))
        for c in ref,lab:check(all(c.reg_read(r)==v for r,v in saved),'ABI '+name)
        total+=count
        print('PASS',name,count,flush=True)
    print('PASS arithmetic differential',total,flush=True)
def input_diff(before,after):
    """Observe coordinates, flags, ordering and clock samples at callback boundaries."""
    from unicorn import UC_HOOK_CODE
    ref,lab=map(init,(before,after))
    trace={ref:[],lab:[]}
    counts=collections.Counter()
    rng=random.Random(7506)
    # Stub the outer services. The dispatch loop, event construction, encoder
    # queue and modifier reset execute on the two respective RISC-V images.
    def service(c,a,size,_):
        x=c.reg_read(X0+10)
        reply=0
        values=()
        if a in (0x286e6,0x1d95c):values=(x,c.reg_read(X0+11),c.reg_read(X0+12))
        if a==0x20001ebe:values=(x,)
        if a in (0x17a60,0x1757e):
            record=c.mem_read(x,16)
            # Three bytes of stack padding and idle coordinates are unspecified.
            values=(bytes(record[0 if record[4] else 2:9]),bytes(record[12:16]))
            if a==0x17a60:
                reply=accept
                c.mem_write(x+12,pack('<I',0x12))
        if a==0x1a41a:reply=scan
        if a==0x1a442:reply=keys
        if a==0x1a256:reply=knob
        if a in (0x200020b2,0x20002066):
            reply=(seed+len(trace[c])) & (0xffff if a==0x200020b2 else 0xffffffff)
        trace[c].append((a,values,reply))
        c.reg_write(X0+10,reply)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in (ref,lab):
        for a in (0x286e6,0x1d95c,0x20001ebe,0x17a60,0x1757e,0x1a41a,0x1a442,
                  0x1a256,0x200020b2,0x20002066,0x157c0,0x1b24c,0x1b2d4,0x1b350,0x197fa,0x1aee2):
            c.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    for i in range(640):
        scan,keys,knob,accept=(int(bool(i&(1<<n))) for n in range(4))
        seed=rng.choice((0,1,0xffff,0xafffffff,rng.getrandbits(32)))
        rows=rng.randbytes(12)
        nxt=rows if i%5==0 else rng.randbytes(12)
        queue=bytes((5,255,rng.randrange(4),rng.randrange(4)))+rng.randbytes(4)+bytes([int(i%7==0)])
        for c in ref,lab:
            trace[c].clear()
            c.mem_write(RAM+0x3624,rows+nxt)
            c.mem_write(RAM+0x2f54,queue)
            c.mem_write(RAM+0x2f7c,bytes([i%4]))
            c.mem_write(RAM+0x2f0c,b'\x70')
            c.mem_write(RAM+0x2f60,bytes(12)+pack('<H',(seed+1)&65535 if i%3==0 else 2))
            invoke(c,0x1a4be,budget=80000)
        if trace[ref]!=trace[lab]:
            x,y=trace[ref],trace[lab]
            at=next((j for j,v in enumerate(zip(x,y))if v[0]!=v[1]),min(len(x),len(y)))
            raise ValueError((i,at,x[at:at+3],y[at:at+3]))
        for p,n in ((RAM+0x3624,24),(RAM+0x2f54,26),(RAM+0x2f0c,1)):
            check(ref.mem_read(p,n)==lab.mem_read(p,n),f'input state {i} {p:#x}')
        counts.update(a for a,v,r in trace[ref])
    check(counts[0x1757e]>0 and counts[0x20001ebe]>0,'missing input traffic')
    print('PASS input dispatch',i+1,'iterations,',counts[0x1757e],'event deliveries,',
          counts[0x20001ebe]//2,'encoder steps',flush=True)

def key_diff(before,after):
    ref,lab=map(init,(before,after))
    stats=collections.Counter()
    rng=random.Random(0xf375)
    for c in (ref,lab):
        invoke(c,0x20260,(APP+0x4480c,))
        c.mem_write(RAM+0x30dc,b'\x01')
        c.mem_write(RAM+0x2f70,bytes(2))
        c.mem_write(RAM+0x2e2c,b'\x01')
    tx=unpack('<4I',lab.mem_read(RAM+0x2fb4,16))
    def sync(label,addr,args,returns=False):
        x,y=[invoke(c,addr,args,budget=80000)for c in (ref,lab)]
        if returns:check(x==y,f'key result {label} {args} {x} {y}')
        for p,n in ((USB,64),(RAM+0x2418,0x3800)):
            a,b=[c.mem_read(p,n) for c in (ref,lab)]
            if a!=b:raise ValueError((label,args,stats,[(hex(p+i),l,r) for i,(l,r) in enumerate(zip(a,b)) if l!=r][:6]))
        stats[label]+=1
        return x
    def both(address,data):
        for c in ref,lab:c.mem_write(address,data)
    def fetch():
        packets=[]
        for i,busy in enumerate(lab.mem_read(RAM+0x3100,4),1):
            if not busy:continue
            check(i<=3,'unexpected endpoint')
            length=lab.mem_read(USB+0x20+i*4,1)[0]
            packets.append((i,bytes(lab.mem_read(tx[i]+64,length))))
            both(USB+6,bytes((2,0x20+i)))
            sync('ACK',0x29cbc,())
        return packets
    mission=sync('keymap',0x1ae2c,(0,0,3),True)
    f3=sync('keymap',0x1ae2c,(1,0,3),True)
    check((mission,f3)==(0x7e06,0x3c),'F3 mapping')
    event=RAM+0x7100
    for key,mask in [(0xe3,8),(0xe7,128)]:
        for mapped in (mission,f3):
            sync('press',0x161a8,(key,))
            check(fetch()==[(1,bytes([mask])+bytes(7))],'command down')
            for down in (1,0):
                if mapped==mission:
                    both(event+8,bytes([down]))
                    sync('vendor',0x243c2,(mapped,event))
                    expected=[(3,pack('<BH',4,0x29f if down else 0))]
                else:
                    sync('plain',0x161a8 if down else 0x1628c,(mapped,))
                    expected=[(1,bytes([mask,0,f3 if down else 0])+bytes(5))]
                got=fetch()
                check(got==expected and lab.mem_read(RAM+0x2ef8,1)[0]==mask,
                      f'command + {mapped:#x} expected {expected} saw {got}')
            sync('release',0x1628c,(key,))
            check(fetch()==[(1,bytes(8))],'command up')
    print('PASS Command L/R + factory Mac F3 and Fn-F3, packet bytes and releases',flush=True)
    # No physical host here. Complete each transfer before sending the next.
    for nkro in (0,1):
        both(RAM+0x2f70,pack('<H',nkro<<7))
        for k in range(256):
            sync('press',0x161a8,(k,))
            fetch()
            sync('release',0x1628c,(k,))
            fetch()
    for i in range(1800):
        k=rng.randrange(256)
        both(RAM+0x2e2c,bytes([i&1]))
        both(RAM+0x2f70,pack('<H',128 if i&2 else 0))
        both(RAM+0x2f29,bytes([int(bool(i&4))]))
        both(RAM+0x308e,bytes([int(bool(i&8))]))
        both(RAM+0x2ef8,b'\0\0'+bytes(rng.choice((0,0,k,rng.randrange(256)))for _ in range(6)))
        both(RAM+0x346c,rng.randbytes(20))
        both(RAM+0x2f0a,rng.randbytes(3))
        sync('occupied',0x20340,(),True)
        sync('held',0x2038a,(k,),True)
        sync('insert',0x20410,(RAM+0x2ef8,k))
        sync('include',0x2053a,(k,))
        sync('exclude',0x2075a,(k,))
        sync('flush',0x1782c,())
        fetch()
    print('PASS key differential',sum(stats.values()),dict(stats),flush=True)

def matrix_diff(before,after):
    from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    ref,lab=map(init,(before,after))
    gpio=0x400010a0
    timers=RAM+0x7000
    pending,stable=RAM+0x363c,RAM+0x3630
    ports=unpack('<16I',before[0x42e28:0x42e68])
    rng=random.Random(0x753)
    trace={ref:[],lab:[]}
    def bus(c,op,a,size,value,_):
        trace[c].append((op,a,size,value))
    for c in (ref,lab):
        c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,bus,begin=gpio,end=gpio+63)
        c.mem_write(RAM+0x2f1c,pack('<IIII',0,timers,0,0))
        c.mem_write(RAM+0x30c8,b'\x01')
        c.mem_write(RAM+0x30b0,bytes(4))
        c.mem_write(stable,bytes(24))
        c.mem_write(timers,bytes(96))
    stats=collections.Counter()
    def sync(name,addr,args=(),result=False):
        for t in trace.values():t.clear()
        left,right=[invoke(c,addr,args,budget=80000)for c in (ref,lab)]
        if result:check(left==right,'matrix result '+name)
        if trace[ref]!=trace[lab]:raise ValueError((name,trace[ref][:10],trace[lab][:10]))
        for base,count in [(gpio,64),(stable,24),(RAM+0x2f1c,16),(timers,96)]:
            a,b=[c.mem_read(base,count)for c in (ref,lab)]
            if a!=b:raise ValueError((name,stats,hex(base),a.hex(),b.hex()))
        stats[name]+=1
        return left
    for i in range(32):
        values=rng.randbytes(64)
        for c in (ref,lab):c.mem_write(gpio,values)
        sync('pins',0x1af38)
    # Exercise the actual 16-column wiring, all six row outputs, and 6x16
    # debounce counters. These are simulated electrical levels, not hardware.
    def levels(bits):
        pins=[0xffffffff,0xffffffff]
        for k,pin in enumerate(ports):
            if bits&(1<<k):pins[pin>>31]&=~(pin&0x7fffffff)
        for c in (ref,lab):
            for bank,word in enumerate(pins):c.mem_write(gpio+bank*32+4,pack('<I',word))
    for row in range(6):
        for pressed in [0,65535]+[1<<i for i in range(16)]+[rng.getrandbits(16)for _ in range(32)]:
            levels(pressed)
            sync('row',0x1b0a8,(pending,row))
            check(lab.mem_read(pending+row*2,2)==pack('<H',pressed),'wrong column')
    for c in (ref,lab):c.mem_write(pending,bytes(12))
    for t,bits,expected in [(0,1,1),(33,0,1),(295,0,1),(328,0,0),(656,3,3),(657,7,7)]:
        levels(bits)
        for c in ref,lab:c.mem_write(0x40001038,pack('<I',t))
        sync('scan',0x1b24c,result=True)
        check(lab.mem_read(stable,12)==pack('<H',expected)*6,'10 ms holdoff '+str(t))
    for i in range(512):
        levels(rng.getrandbits(16) if i%3 else 0)
        for c in ref,lab:c.mem_write(0x40001038,pack('<I',(i*71-240)&0xffffffff))
        sync('scan',0x1b24c,result=True)
    for i in range(2500):
        tick=rng.choice((0,1,5,10,11,254,255,256,1024))
        until=(tick*32768+500)//1000
        header=pack('<BBBBIIB',0,rng.randrange(2),0,0,timers,rng.choice((0,tick,0xfffffff0)),rng.randrange(2))
        keys=rng.randbytes(24)
        delays=bytes(rng.choice((0,0,1,5,10,15,255)) for _ in range(96))
        for c in ref,lab:
            c.mem_write(0x40001038,pack('<I',until))
            c.mem_write(RAM+0x2f1c,header)
            c.mem_write(RAM+0x30c8,bytes([i%27]))
            c.mem_write(stable,keys)
            c.mem_write(timers,delays)
        sync('debounce',0x1837e,(pending,stable,rng.randrange(7),rng.randrange(2)),True)
    print('PASS matrix differential',sum(stats.values()),dict(stats),flush=True)

def color_diff(before,after):
    import itertools
    ref,lab=map(init,(before,after))
    rng=random.Random(0xC01075)
    edges=[0,1,2,42,43,44,85,86,127,128,129,171,172,199,200,214,215,254,255]
    samples=[a|b<<8|c<<16 for a,b,c in itertools.product(edges,repeat=3)]
    samples.extend(x*0x010101 for x in range(256))
    samples.extend(rng.getrandbits(32) for _ in range(3200))
    for addr in (0x17d92,0x17f16):
        for x in samples:
            l,r=(invoke(c,addr,(x,),budget=80000) for c in (ref,lab))
            if l!=r:raise ValueError(('color',hex(addr),hex(x),hex(l),hex(r)))
        print('PASS color',hex(addr),len(samples),flush=True)

def pool_diff(before,after):
    ref,lab=map(init,(before,after))
    start,large,end=(RAM+k for k in (0x4000,0x4140,0x5000))
    rng=random.Random(7532)
    for c in ref,lab:
        c.mem_write(RAM+0x3384,pack('<III',end,large,start))
        c.mem_write(RAM+0x6c18,pack('<I',0))
        c.mem_write(RAM+0x6c2a,pack('<H',end-start-16))
        for p,t in [(start,large),(large,end)]:c.mem_write(p,pack('<IHH',t,t-p-8,0))
    active=[];counts=collections.Counter()
    for i in range(4500):
        free=bool(active and (rng.random()<0.45 or i+len(active)>=4499 or len(active)>35))
        if not active and i==4499:
            for c in ref,lab:invoke(c,0x2000149c,(0,))
            counts["null release"]+=1
        elif free:
            args=(active.pop(rng.randrange(len(active))),)
            for c in ref,lab:invoke(c,0x2000149c,args)
            counts['release']+=1
        else:
            size=rng.choice((0,4,8,10,24,51,52,53,64,192,400,2048,4200,rng.randrange(250)))
            args=(size,rng.choice((1,2,3,0x8001,77,9,8,0)))
            l,r=[invoke(c,0x200013d6,args) for c in (ref,lab)]
            check(l==r,f'pool result at {i}')
            if l:
                check(l not in active and start<l<end,'allocated block')
                active.append(l)
                for c in ref,lab:c.mem_write(l,bytes([i&255])*size)
            counts['reserve' if l else 'declined']+=1
        for a,n in [(start,end-start),(RAM+0x6c2a,2),(RAM+0x32c4,1),(RAM+0x3384,12)]:
            check(ref.mem_read(a,n)==lab.mem_read(a,n),f'pool state at {i}/{a:#x}')
    check(not active,'pool not drained')
    for p,t in [(start,large),(large,end)]:
        check(lab.mem_read(p,8)==pack('<IHH',t,t-p-8,0),'coalescing failed')
    for c in ref,lab:
        c.mem_write(RAM+0x6c18,pack('<I',END-4))
        invoke(c,0x200013d6,(5000,50),until=END-4)
        check([c.reg_read(X0+r) for r in (10,11)]==[1,5000<<16|50],'error callback')
    print('PASS memory pool',sum(counts.values()),dict(counts),'and failure callback',flush=True)

def gatt_diff(before,after):
    ref,lab=map(init,(before,after))
    temp=RAM+0x7200
    count=0
    for reader,base,rows in [(0x2d0ca,0x27a4,5),(0x2d2fa,0x2800,19),(0x2dd5a,0x2974,42)]:
        for row in range(rows):
            for offset in (0,1,2,6,7,8,12,13,17,21,248,249,250):
                for limit in (1,5,64,249):
                    def run(c):
                        c.mem_write(temp,b'\xa5'*272)
                        status=invoke(c,reader,(0,RAM+base+16*row,temp+4,temp,offset,limit))
                        return status,c.mem_read(temp,272)
                    check(run(ref)==run(lab),f'GATT {reader:x}/{row}/{offset}/{limit}')
                    count+=1
    # One mismatched table row followed by a match. Verify the six callback arguments.
    for uuid in (0x2a4d,0x2a22,0x2a32,0x2a33):
        for proto in (0,1):
            for c in (ref,lab):
                c.mem_write(RAM+0x3148,b'\x02')
                c.mem_write(RAM+0x3160,pack('<I',temp+48))
                c.mem_write(RAM+0x3158,pack('<I',temp+68))
                c.mem_write(RAM+0x2e53,bytes([proto]))
                c.mem_write(temp,pack('<IIHHI',2,temp+32,1,57,0))
                c.mem_write(temp+32,pack('<H',uuid))
                c.mem_write(temp+48,pack('<HHBBBB',57,0,3,2,1-proto,0)+pack('<HHBBBB',57,0,5,1,proto,0))
                c.mem_write(temp+68,pack('<I',END))
                invoke(c,0x2dd5a,(0,temp,temp+80,temp+76,0,8))
                check([c.reg_read(X0+r)for r in range(10,16)]==[5,1,uuid,1,temp+76,temp+80],'report callback')
    print('PASS GATT differential',count,'and 8 callback dispatches',flush=True)

def replay(image):
    # Only this test process uses the alternate, hash-checked application.
    em.cpu_init=init
    import cpu_tests,setup_test,extra_endpoints
    em.test(image);cpu_tests.controls(image);setup_test.sequence(image)
    cpu_tests.replay(image);cpu_tests.keymap_test(image)
    extra_endpoints.endpoints(image)
    import ble_cpu
    ble_cpu.stock=lambda: image
    ble_cpu.test()
def main():
    before=em.stock()
    check(sha(before)==em.BASE,'need original')
    after=port.load()
    from key_helpers_checks import key_helpers_diff
    from board_checks import board_diff
    from usb_io_checks import usb_io_diff
    from key_entry_checks import key_entry_diff
    from hci_post_checks import hci_post_diff
    from time_entry_checks import time_entry_diff
    from format_entry_checks import format_entry_diff
    from hci_cmd_checks import hci_cmd_diff
    from link_services_checks import link_services_diff
    from path_checks import path_diff
    from ram_base_checks import ram_base_diff
    from secure_flow_checks import secure_flow_diff
    for suite in (key_helpers_diff,board_diff,usb_io_diff,path_diff,secure_flow_diff,ram_base_diff,hci_cmd_diff,link_services_diff,format_entry_diff,time_entry_diff,key_entry_diff,hci_post_diff):
        results=suite(before,after,init,invoke)
        total=sum(results.values()) if isinstance(results,dict) else results
        print('PASS',suite.__name__,total,flush=True)
    from l2cap_signal_checks import l2cap_signal_diff
    l2cap_signal_diff(before,after,init,invoke)
    from smp_checks import smp_diff
    cases=smp_diff(before,after,init,invoke)
    print('PASS SMP tasks',sum(cases.values()),cases,flush=True)
    from session_checks import session_diff
    session_diff(before,after,init,invoke)
    from smp_flow_checks import smp_flow_diff
    print('PASS SMP flow',smp_flow_diff(before,after,init,invoke),flush=True)
    from ll_controller_checks import ll_controller_diff
    ll_controller_diff(before,after,init,invoke)
    from peer_checks import peer_diff
    peer_diff(before,after,init,invoke)
    from hci_receive_checks import hci_receive_diff
    hci_receive_diff(before,after,init,invoke)
    from l2cap_checks import l2cap_diff
    l2cap_diff(before,after,init,invoke)
    from gap_advertising_checks import gap_advertising_diff
    cases=gap_advertising_diff(before,after,init,invoke)
    print('PASS gap_advertising',sum(cases.values()),cases,flush=True)
    from att_checks import att_diff
    cases=att_diff(before,after,init,invoke)
    print('PASS att',sum(cases.values()),cases,flush=True)
    from att_packet_checks import att_packet_diff
    att_packet_diff(before,after,init,invoke)
    from adv_task_checks import adv_task_diff
    adv_task_diff(before,after,init,invoke)
    from adv_packet_checks import adv_packet_diff
    adv_packet_diff(before,after,init,invoke)
    from ll_session_checks import ll_session_diff
    ll_session_diff(before,after,init,invoke)
    from gatt_server_checks import gatt_server_diff
    gatt_server_diff(before,after,init,invoke)
    from gatt_read_checks import gatt_read_diff,gatt_sequence_diff
    gatt_read_diff(before,after,init,invoke)
    gatt_sequence_diff(before,after,init,invoke)
    from att_flow_checks import att_flow_diff
    print('PASS ATT subscription flow',att_flow_diff(before,after,init,invoke),flush=True)
    from ll_transmit_checks import ll_transmit_diff
    ll_transmit_diff(before,after,init,invoke)
    from ble_advertiser_checks import ble_advertiser_diff
    ble_advertiser_diff(before,after,init,invoke)
    from gap_observer_checks import gap_observer_diff
    cases=gap_observer_diff(before,after,init,invoke)
    print('PASS GAP observer',sum(cases.values()),cases,flush=True)
    from ll_parameters_checks import ll_parameters_diff
    ll_parameters_diff(before,after,init,invoke)
    from ble_host_checks import ble_host_diff
    ble_host_diff(before,after,init,invoke)
    from bond_checks import bond_diff
    bond_diff(before,after,init,invoke)
    from gap_links_checks import gap_links_diff
    cases=gap_links_diff(before,after,init,invoke)
    print('PASS GAP links',sum(cases.values()),cases,flush=True)
    from ram_services_checks import ram_services_diff
    ram_services_diff(before,after,init,invoke)
    from identity_checks import identity_diff
    identity_diff(before,after,init,invoke)
    from storage_checks import storage_diff
    storage_diff(before,after,init,invoke)
    from radio_ram_checks import radio_ram_diff
    radio_ram_diff(before,after,init,invoke)
    from link_control_checks import link_control_diff
    link_control_diff(before,after,init,invoke)
    from ble_matrix_checks import ble_matrix_diff
    cases=ble_matrix_diff(before,after,init,invoke)
    print('PASS BLE matrix',sum(cases.values()),cases,flush=True)
    from libc_checks import libc_diff
    libc_diff(before,after,init,invoke)
    from stack_items_checks import stack_items_diff
    from gap_settings_checks import gap_settings_diff
    for label,case in [('item store',stack_items_diff),('GAP parameters',gap_settings_diff)]:
        cases=case(before,after,init,invoke)
        print('PASS',label,sum(cases.values()),cases,flush=True)
    from radio_path_checks import radio_path_diff
    radio_path_diff(before,after,init,invoke)
    from scheduler_checks import scheduler_diff
    scheduler_diff(before,after,init,invoke)
    from ble_peripheral_checks import ble_peripheral_diff
    cases=ble_peripheral_diff(before,after,init,invoke)
    print('PASS BLE peripheral',sum(cases.values()),cases,flush=True)
    from rf_link_checks import rf_link_diff
    rf_link_diff(before,after,init,invoke)
    from rf_control_checks import rf_control_diff
    rf_control_diff(before,after,init,invoke)
    from battery_service_checks import battery_service_diff
    results=battery_service_diff(before,after,init,invoke)
    if results is not None:print("PASS battery_service",results,flush=True)
    from controls_checks import controls_diff
    results=controls_diff(before,after,init,invoke)
    if results is not None:print("PASS controls",results,flush=True)
    from keyboard_task_checks import keyboard_task_diff
    results=keyboard_task_diff(before,after,init,invoke)
    if results is not None:print("PASS keyboard_task",results,flush=True)
    from led_bus_checks import led_bus_diff
    results=led_bus_diff(before,after,init,invoke)
    if results is not None:print("PASS led_bus",results,flush=True)
    from config_checks import config_diff
    results=config_diff(before,after,init,invoke)
    if results is not None:print("PASS config",results,flush=True)
    from usb_trace_checks import usb_trace_diff
    results=usb_trace_diff(before,after,init,invoke)
    if results is not None:print("PASS usb_trace",results,flush=True)
    from startup_modes_checks import startup_modes_diff
    results=startup_modes_diff(before,after,init,invoke)
    if results is not None:print("PASS startup_modes",results,flush=True)
    from format_checks import format_diff
    results=format_diff(before,after,init,invoke)
    if results is not None:print("PASS format",results,flush=True)
    from rtc_checks import rtc_diff
    results=rtc_diff(before,after,init,invoke)
    if results is not None:print("PASS rtc",results,flush=True)
    from power_checks import power_diff
    results=power_diff(before,after,init,invoke)
    if results is not None:print("PASS power",results,flush=True)
    from io_keys_checks import io_keys_diff
    results=io_keys_diff(before,after,init,invoke)
    if results is not None:print("PASS io_keys",results,flush=True)
    from stack_checks import stack_diff
    results=stack_diff(before,after,init,invoke)
    if results is not None:print("PASS stack",results,flush=True)
    from ble_start_checks import ble_start_diff
    results=ble_start_diff(before,after,init,invoke)
    if results is not None:print("PASS ble_start",results,flush=True)
    from hid_task_checks import hid_task_diff
    results=hid_task_diff(before,after,init,invoke)
    if results is not None:print("PASS hid_task",results,flush=True)
    from radio_stack_checks import radio_stack_diff
    results=radio_stack_diff(before,after,init,invoke)
    if results is not None:print("PASS radio_stack",results,flush=True)
    from radio_nv_checks import radio_nv_diff
    results=radio_nv_diff(before,after,init,invoke)
    if results is not None:print("PASS radio_nv",results,flush=True)
    from boot_checks import boot_diff,fill_diff
    from platform_checks import platform_diff
    print('PASS platform',platform_diff(before,after,init,invoke),flush=True)
    from vendor_checks import vendor_diff,priority_diff
    priority_diff(before,after,init,invoke)
    vendor_diff(before,after,init,invoke)
    from timer_checks import timer_diff
    print('PASS timer',timer_diff(before,after,init,invoke),flush=True)
    from state_checks import state_diff
    print('PASS state',state_diff(before,after,init,invoke),flush=True)
    from indicator_checks import indicator_diff
    print('PASS indicator',indicator_diff(before,after,init,invoke),flush=True)
    from side_checks import side_diff
    print('PASS side',side_diff(before,after,init,invoke),flush=True)
    from encoder_checks import encoder_diff
    encoder_diff(before,after,init,invoke)
    boot_diff(before,after)
    fill_diff(before,after,init,invoke)
    from link_checks import link_diff
    from sequence_checks import sequence_diff
    link_diff(before,after,init,invoke)
    print('PASS integrated sequences',sequence_diff(before,after,init,invoke),flush=True)
    from action_checks import action_diff
    print('PASS action', action_diff(before,after,init,invoke),flush=True)
    from pointer_checks import pointer_diff
    pointer_diff(before,after,init,invoke)
    from light_checks import light_diff
    print('PASS light', light_diff(before,after,init,invoke),flush=True)
    from tap_checks import tap_diff
    print('PASS tap', tap_diff(before,after,init,invoke),flush=True)
    from profile_checks import profile_diff
    profile_diff(before,after,init,invoke)
    from filter_checks import filter_diff
    print('PASS filter', filter_diff(before,after,init,invoke),flush=True)
    from chord import chord_diff,layer_diff
    chord_diff(before,after,init,invoke)
    layer_diff(before,after,init,invoke)
    input_diff(before,after)
    key_diff(before,after)
    matrix_diff(before,after)
    from event_checks import event_diff
    print('PASS controller events',event_diff(before,after),flush=True)
    color_diff(before,after)
    pool_diff(before,after)
    gatt_diff(before,after)
    usb_diff(before,after)
    arithmetic_diff(before,after)
    replay(after)
if __name__=='__main__':main()
