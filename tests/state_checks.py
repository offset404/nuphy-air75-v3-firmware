"""Settings defaults and the 0x7f80..0x7fbf toggle family, offline."""
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC

RAM = 0x20000000
EVENT = RAM + 0x7100
SLOTS = RAM + 0x35a4
READ = 0x2688e
REGION = 0x155ca
VENDOR = 0x243c2
EXTENSION = 0x1a090

def state_diff(before, after, init, invoke):
    cores = [init(before), init(after)]
    rng = Random(0x7f80)
    traces = {c: [] for c in cores}
    arity = {
        READ:3, REGION:3, VENDOR:2, 0x2c82c:2,
        0x161a8:1, 0x1628c:1, 0x16968:1, 0x16996:1,
        0x15638:2, 0x15676:2, 0x156b4:2,
        0x27a44:0, 0x1a18a:0, 0x1bb38:1, 0x1bb8e:0, 0x1a0d0:0
    }
    def service(c, addr, size, data):
        args = [c.reg_read(X0+10+i) for i in range(arity[addr])]
        if addr == READ:
            dest, offset, size = args
            if size!=2 or dest!=RAM+0x2f48:
                raise ValueError('Unexpected toggle read')
            c.mem_write(dest,pack('>H',value))
        if addr == REGION:
            # Compare the payload, not frame-relative addresses.
            args[0] = bytes(c.mem_read(args[0],args[2]))
        if addr == VENDOR:
            args.append(bytes(c.mem_read(args[1],16)))
        traces[c].append((addr,*args))
        c.reg_write(X0+10,0)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cores:
        for addr in arity:
            c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)

    total = 0
    def compare(addr, args=()):
        nonlocal total
        outputs = []
        for c in cores:
            traces[c].clear()
            ret = invoke(c, addr, args)
            outputs.append((ret if addr==EXTENSION else None, traces[c],
                            c.mem_read(RAM+0x2418,0x7000-0x2418), c.mem_read(EVENT,16)))
        if outputs[0] != outputs[1]:
            raise ValueError((hex(addr),args,total,outputs[0][:2],outputs[1][:2]))
        total += 1
        return outputs[0][0], outputs[0][1]

    value = 0
    chunks = [(0x25,219),(0x100,256),(0x200,256),(0x300,256),(0x400,37)]
    for addr in (0x1a130,0x1a1b8):
        _, events = compare(addr)
        if [(i,n) for op, *args in events if op==REGION for data,i,n in [args] if i>=0x25] != chunks:
            raise ValueError('Settings page split')
        if any(args[0]!=bytes(args[2]) for op,*args in events if op==REGION):
            raise ValueError('Nonzero defaults')

    for profile in (0xa1,0xa2,0):
        base = 0x1e01 if profile==0xa1 else 0x1dc1
        for c in cores:
            c.mem_write(RAM+0x2e23,bytes([profile]))
        for index in range(64):
            request = 0x7f80 + index
            record = bytearray(rng.randbytes(16))
            for pressed in (0,1):
                record[8] = pressed
                for c in cores: c.mem_write(EVENT,bytes(record))
                ret, events = compare(EXTENSION,(request,EVENT))
                if ret!=0 or (not pressed and events):
                    raise ValueError('Extension filtering')
                if pressed:
                    expected = (READ,RAM+0x2f48,base+index*2,2) if index<=32 else (0x2c82c,0x55594,index)
                    if events[0]!=expected:
                        raise ValueError(('Wrong slot',events,expected))

        for index in (0,1,7,15,31,32):
            for value in (0,4,0xff,0x521f,*range(0x5220,0x5228),0x5228,0x7dff,
                          0x7e00,0x7e06,0x7e5b,0x7e5c,0xffff,rng.randrange(65536)):
                for held in (0,1):
                    mask = 1 << (index & 31)
                    word = (rng.getrandbits(32) & ~mask) | (mask if held else 0)
                    for c in cores:
                        c.mem_write(SLOTS+index*4,pack('<I',word))
                        c.mem_write(EVENT+8,b'\x01')
                    ret, events = compare(EXTENSION,(0x7f80+index,EVENT))
                    if 0x7e00<=value<=0x7e5b:
                        if events[-1][0]!=VENDOR or events[-1][-1][8]!=1-held:
                            raise ValueError('Vendor synthetic edge')
                    elif cores[1].mem_read(SLOTS+index*4,4)!=pack('<I',word^mask):
                        raise ValueError('Toggle mask')
                    compare(0x19f66,(index,))
    for code in (0,0x7e80,0x7f7f,0x7fc0,0x7fff,0xffff):
        ret, events = compare(EXTENSION,(code,EVENT))
        if ret != 1 or events: raise ValueError('Unrelated key consumed')
    return total
