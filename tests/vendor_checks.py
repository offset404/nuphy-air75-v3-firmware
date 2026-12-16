"""Compare the vendor event filter and priority pairing on two isolated RV32 cores."""
from collections import Counter
from random import Random
from struct import pack, pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

# Service arity is the number of arguments the original callee actually
# consumes. Integrations (sequence_checks, chord) execute these services.
SERVICES = {
    0x155ca:3, 0x161a8:1, 0x1628c:1, 0x167ee:0, 0x16968:1, 0x16996:1,
    0x176d4:0, 0x176fe:0, 0x17758:0, 0x17792:0, 0x19360:0, 0x194e6:1, 0x19612:1,
    0x2029a:1, 0x202aa:1, 0x202d0:1, 0x20308:1, 0x20410:2, 0x204ee:2,
    0x20f62:0, 0x20f68:1, 0x21406:1, 0x21438:1, 0x21462:1, 0x214e0:1,
    0x21c98:1, 0x22712:0, 0x23450:0, 0x234fa:0, 0x2688e:3, 0x27b10:0, 0x27b16:0,
    0x287a4:0, 0x2951c:1, 0x2967c:0, 0x297bc:0, 0x2ceca:0, 0x2cecc:0,
    0x200004f0:3, 0x20001ebe:1, 0x20002066:0, 0x200020da:1,
    0x2664a:1, 0x17b22:0, 0x2f594:2
}

def vendor_diff(before,after,init,invoke):
    pair = (init(before),init(after))
    trace = {c:[] for c in pair}
    rng = Random(0x243c2)
    record = RAM+0x7000
    start = RAM+0x2de0
    stop = record+16
    used = set()
    counts = Counter()
    def service(c,addr,size,data):
        used.add(addr)
        args = tuple(c.reg_read(X0+10+i) for i in range(SERVICES[addr]))
        entry = (addr,*args)
        if addr==0x155ca:
            entry += (bytes(c.mem_read(args[0],args[2])),)
        if addr==0x2688e:
            c.mem_write(args[0],storage[args[1]:args[1]+args[2]])
        if addr==0x200004f0:
            c.mem_write(args[0],bytes([args[1]&255])*args[2])
        if addr==0x176fe: c.mem_write(RAM+0x2f70,pack('<H',new_options))
        if addr in (0x2029a,0x202aa):
            entry += (bytes(c.mem_read(args[0], 8 if addr==0x2029a else 20)),)
        if addr in (0x20308,0x167ee,0x2029a,0x202aa):
            entry += (bytes(c.mem_read(RAM+0x2f70,2)),)
        trace[c].append(entry)
        c.reg_write(X0+10,returns.get(addr,0))
        c.reg_write(PC,c.reg_read(X0+1))

    for c in pair:
        for addr in SERVICES: c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)

    def run(entry,code,pressed):
        results=[]
        for cpu in pair:
            trace[cpu].clear()
            cpu.mem_write(start,seed)
            cpu.mem_write(record+8,bytes([pressed]))
            value=invoke(cpu,entry,(code,record),budget=80000)
            results.append((value,trace[cpu],cpu.mem_read(start,stop-start)))
        a,b=results
        if a!=b:
            diff = [(hex(start+i),x,y) for i,(x,y) in enumerate(zip(a[2],b[2])) if x!=y]
            raise ValueError((trial,hex(entry),hex(code),pressed,a[:2],b[:2],diff[:6]))
        counts[entry]+=1

    # Exhaust every input code in a fixed mode. Revisit both edges with
    # independent state, including out-of-band flag values on certain inputs.
    targets = [0,1,0x2b,0x3d,0xe3,0x5221,0x5225,0xffff,*range(0x8f,0xa6),
               *range(0x7820,0x782c),*range(0x7dff,0x7e5e),0x7eff,0x7f00,0x7f20,0x7f3f,0x7f40]
    for trial in range(49):
        data=bytearray(rng.randbytes(stop-start))
        def put(offset,fmt,*args):pack_into('<'+fmt,data,RAM+offset-start,*args)
        put(0x2dec,'II',RAM+0x5a00,RAM+0x5a20)
        put(0x2e1c,'B',(4,1,2,3)[trial%4])
        put(0x2e1f,'B',trial%3)
        put(0x2e23,'B',(0xa1,0xa2,0,255,0xa1,0xa2)[trial%6])
        put(0x2e27,'B',(1,255,0)[trial%3])
        put(0x2f70,'H',(0,0x80,0x1234,0xffff)[(trial//2)%4])
        for pos in [0x3050,0x308c,0x308d,0x30a4,0x30c0,0x30c1,0x30c2,0x30c3,0x30c4,0x30c9,0x30ca,0x30cb]:
            put(pos,'B',rng.randrange(2) if trial else 1)
        put(0x39ca,'BB',rng.randrange(6),rng.randrange(5))
        seed=bytes(data)
        storage=rng.randbytes(8192)
        returns={0x2967c:trial%2,0x27b10:(trial//2)%2,0x17758:trial%2,
                 0x20002066:rng.getrandbits(32),0x200020da:[0,199,200,201,0xffffffff][trial%5],
                 0x20f62:(trial//4)%2}
        new_options=rng.getrandbits(16)
        if not trial:
            for code in range(65536):run(0x243c2,code,1)
        else:
            for code in targets:
                for pressed in (0,1,2) if trial%8==0 else (0,1):
                    run(0x2732e,code,pressed)
    print('PASS vendor',dict((hex(k),n) for k,n in counts.items()),'including all 65536 codes and',
          len(used),'service targets',flush=True)

def priority_diff(before,after,init,invoke):
    pair = (init(before),init(after))
    trace = {c:[] for c in pair}
    rng = Random(0x194e6)
    counts=Counter()
    def service(c,addr,n,ctx):
        a,b,length=[c.reg_read(X0+i) for i in (10,11,12)]
        result=0
        if addr==0x2688e:
            c.mem_write(a,bytes(nv[b:b+length]))
            event=(addr,b,length)
        elif addr==0x155ca:
            event=(addr,b,bytes(c.mem_read(a,length)))
        elif addr==0x15576:
            event=(addr,a)
            result=(a*13+0x17)&255
        elif addr==0x2c82c:
            event=(addr,a,b)
        else:
            event=(addr,a)
        trace[c].append(event)
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))
    for cpu in pair:
        for addr in (0x2688e,0x155ca,0x15576,0x2c82c,0x161a8,0x1628c):
            cpu.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
    def run(addr,*args):
        for c in pair:
            trace[c].clear()
            invoke(c,addr,args)
        a,b=pair
        if trace[a]!=trace[b] or a.mem_read(RAM+0x2de0,0x4210)!=b.mem_read(RAM+0x2de0,0x4210):
            raise ValueError((hex(addr),args,trial,trace[a][:6],trace[b][:6]))
        counts[addr]+=1
    for trial in range(1152):
        index=trial%36
        platform=(0xa1,0xa2,0,255)[(trial//36)%4]
        nv=bytearray(rng.randbytes(8192))
        base=0x1b41 if platform==0xa1 else 0x1ac1
        partner=rng.randrange(32) if trial%9 else 255
        nv[base+index*4+2:base+index*4+4]=bytes([partner,(trial//36)%3])
        nv[base+partner*4+3]=rng.choice([0,1,2,0xff])
        mask=rng.getrandbits(32)
        for c in pair:
            c.mem_write(RAM+0x2e23,bytes([platform]))
            c.mem_write(RAM+0x2f30,pack('<I',mask))
        run(0x194e6,index)
        run(0x19612,index)
        if trial%13==0:run(0x19360)
        if trial%9==0:
            for addr in (0x1947a,0x1978e):
                run(addr,rng.choice([0,1,255,0x153d,0x153f,0x1540,0xffed]),rng.randrange(0,32),RAM+0x5900)
    print('PASS priority',dict((hex(k),n) for k,n in counts.items()),flush=True)
