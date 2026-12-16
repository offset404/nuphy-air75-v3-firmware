"""Board services compared at their hardware and application boundaries.
MMIO, NV storage and callbacks are synthetic. No device access is used."""
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0
from adv_task_checks import Bench
from emulate import RAM, USB

IO=0x40001000
IRQ=0xe000e000
BUFFER=RAM+0x4800
TABLE=RAM+0x5000

def board_diff(before,after,init,invoke):
    # Inject callbacks on otherwise unused ROM entries. Log output payload,
    # not the compiler-dependent address of a packet in a stack frame.
    leds,keys,bitmap,pointer,usage,reboot,on_erase,read_effect = range(0x5a000,0x5a020,4)
    hooks={leds:0, keys:1, bitmap:1, pointer:1, usage:1, reboot:0, on_erase:0,
           read_effect:3, 0x208f0:1, 0x2ced2:3, 0x200004f0:3,
           0x200004b8:3, 0x155ca:3, 0x2688e:3, 0x2967c:0, 0x20001ebe:1,
           0x1d8b8:3, 0x1d870:0, 0x2000014e:4, 0x20001e34:0, 0x17048:0,
           0x29b6e:2, 0x296dc:0, 0x20002066:0, 0x2c85e:4, 0x267a6:0,
           0x26aac:0, 0x2a6d4:0, 0x1a41e:0, 0x1af24:0, 0x2951c:2,
           0x2a62c:1, 0x2ced6:1, 0x231fe:0, 0x2ca24:0, 0x20002204:1,
           0x2cbb6:0, 0x2a7f0:0, 0x2ccda:0, 0x2ceda:0, 0x2a6aa:0,
           0x20001f52:0, 0x200020ee:0, 0x327a8:1, 0x3228e:3, 0x3211a:2,
           0x1dc62:0, 0x2f590:0, 0x17a58:1, 0x2f598:0,
           **dict.fromkeys([0x2634c,0x239a6,0x238f6,0x232c2,
                            0x23c46,0x23ea2,0x26422,0x21188],0)}
    t=Bench(before,after,init,invoke,hooks,0x20fc2)
    m=t.mem
    def clear(c,args):
        ptr,value,size=args
        c.mem_write(ptr,bytes([value])*size)
        return args
    def copy(c,args):
        dst,src,size=args
        c.mem_write(dst,bytes(c.mem_read(src,size)))
        return args
    def nv(c,args):
        op,address,data,length=args
        if op==11:c.mem_write(data,header)
        return op,address,bytes(c.mem_read(data,length)) if data else None,length
    t.special.update({
        usage:lambda c,a:[bytes(c.mem_read(a[0],3))],
        0x200004f0:clear,0x200004b8:copy,0x2000014e:nv,
        0x2951c:lambda c,a:a if a[0]==0x572fc else a[:1],
        0x29b6e:lambda c,a:[a[1],bytes(c.mem_read(a[0],a[1]))],
    })

    # In addition to comparing RAM, check every device access including width
    # and order. Complete conversions on the third poll and exercise a torn
    # clock sample followed by a stable pair.
    def access(c,kind,addr,width,value,user):
        trace=t.trace[c]
        if kind==UC_MEM_READ:
            if addr==IO+0x5a and len(trace)==3:c.mem_write(addr,b'\0')
            if addr==IO+0x38 and len(trace)==1:c.mem_write(addr,pack('<I',0xdeadbeef))
            value=int.from_bytes(c.mem_read(addr,width),'little')
        trace.append((kind,hex(addr),width,value & ((1 << (8*width))-1)))
    for c in t.cpus:
        c.mem_map(IRQ,8192)
        c.mem_map(0x40003000,4096)
        c.mem_write(0x56160,pack('<I',read_effect))
        for addr,n in [(IRQ,8192),(IO,4096),(USB,4096),(0x40003000,4096)]:
            for event in (UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE):
                c.hook_add(event,access,begin=addr,end=addr+n-1)
    def peripherals():
        for addr,n in [(IRQ,512),(IRQ+0x1008,8),(IO,256),(USB,64),(0x40003401,1)]:
            bits=t.rng.randbytes(n)
            for c in t.cpus:c.mem_write(addr,bits)
    def call(entry,*args):
        t.run(entry,*args,void=True)
    for i in range(12):
        t.seed()
        peripherals()
        t.defaults[0x20002066]=0x981201fe
        call(0x20996,i%4,i//4)
        call(0x209ba)
        t.run(0x209e2)
        call(0x20a02,i)
        t.run(0x20a30)
        for bank in (0x20a48,0x20b10):
            for mode in range(6):call(bank,t.rng.getrandbits(32),mode)
        call(0x20e16,BUFFER)
        call(0x20e32,unpack('<I',m[0x4800:0x4804])[0])
        t.run(0x20e46)
        high=[c.reg_read(X0+11) for c in t.cpus]
        if len(set(high))!=1:raise ValueError(('counter high',high))
        call(0x20e7e)
        call(0x20e8c)
        for pc in (0x20f0a,0x20f20,0x20f36,0x20f4c):call(pc,i*6)
        call(0x2100c)
        t.run(0x238b2)
        t.run(0x238e8)
        for mode in (0xa1,0xa2,0):
            m[0x2e23]=mode
            t.run(0x23e78)
        call(0x23028)
        for monitor,mode,edge in product(range(2),(1,4),range(2)):
            m[0x3040]=monitor
            m[0x2e1c]=mode
            m[0x3043]^=edge
            t.run(0x2303a)
        call(0x23094)
        call(0x26b42)

    for connected,nkro,enabled in product(range(2),repeat=3):
        t.seed()
        t.store(0x5000,leds,keys,bitmap,pointer,usage)
        t.store(0x2dec,BUFFER,BUFFER+32)
        t.defaults[leds]=82
        m[0x2e2c]=enabled
        t.half(0x2f70,nkro*128)
        call(0x20260,TABLE if connected else 0)
        for pc in (0x20266,0x2026e,0x20280):t.run(pc)
        for pc in (0x2029a,0x202aa,0x202c0):call(pc,BUFFER)
        for value in (0,0x1234,0x1234,0xffff,0,0):
            for pc in (0x202d0,0x20308):call(pc,value)
        m[0x4802:0x4808]=bytes([6,4,5,4,6,4])
        call(0x204ee,BUFFER,4)
        call(0x20858)
        call(0x208f2,0x98)
        t.defaults[0x2ced2]=25
        for pc in (0x27248,0x27252,0x2728e):t.run(pc,BUFFER)
        for j,value,prior in product(range(5),(0,5,255),(0,5,128)):
            m[0x4800:0x480a]=bytes(10)
            m[0x4800+j],m[0x4805+j]=value,prior
            t.run(0x20898,BUFFER,BUFFER+5)

    for value in (0,1,2,3,4,5,6,9,10,19,20,63,64,100,128,191,192,254,255):
        t.seed()
        call(0x200dc,value)
        t.run(0x200f2)
        call(0x200f8)
        m[0x2f9c]=value
        call(0x20120)
        call(0x20146,BUFFER,value,8)
        m[0x39c9]=m[0x39cb]=value
        call(0x212f8,7)
        call(0x213f0,6)
        call(0x21400,value)
        call(0x21324,value)
        call(0x23082,value)
        t.run(0x2307c)
        t.run(0x2308e)
        for raw,up in product(range(3),range(2)):
            m[0x39c8]=raw
            m[0x39ca]=m[0x39cb]=value
            t.run(0x21308)
            call(0x21406,up)
            call(0x21438,up)
        for mode,event in product((3,4),(0,1)):
            m[0x39c9]=mode
            m[0x2ff4]=value
            call(0x21c98,event)
    for bank,custom,index in product(range(2),range(3),range(8)):
        t.seed()
        t.defaults[0x2967c]=bank
        m[0x39cf],m[0x39cd]=custom,index
        call(0x21334,BUFFER,0x98,custom<<24|index<<8)
        call(0x21370,BUFFER)
        call(0x213aa,BUFFER)
    call(0x22712)
    t.run(0x23e36)
    for offset,count in product((0,1,0x3af,0x3b0,0x3b1,0xffffffff),(0,1,2,64,944,945)):
        for pc in (0x23e3c,0x23e5a):call(pc,offset,count,BUFFER)
    for mode,current in product((0,0x55,0xac,0xff),repeat=2):
        t.seed()
        header=bytes([current,0xaa,0xbb,0xcc])
        call(0x26758,mode)
        call(0x267fc)
        call(0x26888,on_erase if mode else 0)
        call(0x2685c)
        m[0x30d5]=current
        t.run(0x27b10)
        call(0x27b16)
        t.defaults[0x17048]=mode
        t.defaults[0x2967c]=current
        call(0x28742)
        call(0x2877a)
    for channel,enabled in product(range(5),range(2)):
        t.seed()
        m[0x2e1c]=channel
        m[0x2e20]=enabled
        t.defaults.update({0x2ca24:channel,0x20002204:enabled,
                           0x20002066:t.rng.getrandbits(32),0x2c85e:17,
                           0x2a6aa:TABLE if enabled else 0,
                           0x327a8:channel if enabled else 255,
                           0x1dc62:13,0x2f590:enabled,0x17a58:0x123})
        for pc in (0x20f62,0x21006,0x21032,0x238ac,0x23c3a,0x23bd4):
            t.run(pc)
        t.run(0x20fa6,channel,BUFFER)
        for pc in (0x21150,0x2116c,0x235c4,0x235e4,0x23600,0x23bfc,0x23c26,0x26622):
            call(pc)
        call(0x23620,channel)
        call(0x23624,BUFFER)
        call(0x23660,channel)
        t.store(0x5000+44,reboot)
        call(0x26722)
        call(0x2673e)
        call(0x2685a)
        t.run(0x26a36)
        call(0x26b4e)
        t.store(0x30a8,channel)
        m[0x30ac]=0
        m[0x30ae]=enabled
        call(0x26eec)
        call(0x26f0c)
        call(0x270d6)
        call(0x271a4,channel)
        t.run(0x271c0)
        call(0x271c6)
        for ms in (0,1,5,65535,0xffffffff):call(0x2721e,ms)
        call(0x2723a)
        call(0x272f6)
        t.run(0x272fe,21,42)
        t.run(0x27302,0x344,BUFFER)
        m[0x30a4]=channel
        call(0x273a8,0x344,BUFFER)
    # Early return, then ordinary boot until entry into the perpetual
    # callback loop. Observe all initialization callbacks along the way.
    t.seed()
    t.run(0x20fc2)
    t.defaults[0x267a6]=1
    t.invoke=lambda c,entry,args,budget:invoke(c,entry,args,budget,until=0x2000210e)
    call(0x20fc2)
    if len(t.counts)!=107:raise ValueError(('board entry coverage',len(t.counts)))
    print('PASS board I/O, settings and report routing',len(t.counts),'entries,',
          sum(t.counts.values()),'paired cases',flush=True)
    return t.counts
