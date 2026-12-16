"""Exercise both EP4 programs on RV32 with identical synthetic peripherals.

The external services below record requests and supply deterministic results.
The packet parser, both lighting encoders and writers, pixel cache, marker and
report generation all execute inside each CPU. No local devices are opened.
"""
from collections import Counter
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

# Number of input arguments consumed at each *external* service boundary.
SERVICES = {
    0x155ca:3, 0x188c8:3, 0x18b60:3, 0x189c4:3, 0x18f7e:2,
    0x19176:0, 0x191c4:3, 0x1922e:3, 0x193dc:1, 0x1945a:3,
    0x1947a:3, 0x196f0:1, 0x1976e:3, 0x1978e:3, 0x19e5c:1,
    0x19eda:3, 0x19efa:3, 0x1fd5c:0, 0x1fd88:0, 0x1fdb0:1,
    0x1fe80:3, 0x1fec2:0, 0x1fec8:0, 0x1fece:0, 0x200dc:1,
    0x200f2:0, 0x20146:3, 0x20154:1, 0x20198:1, 0x201da:2,
    0x2021c:3, 0x20e16:1, 0x20e32:1, 0x212f8:1, 0x21308:0,
    0x21324:1, 0x21334:3, 0x21370:1, 0x213aa:1, 0x213f0:1,
    0x21400:1, 0x2307c:0, 0x23082:1, 0x23e36:0, 0x23e3c:3,
    0x23e5a:3, 0x24374:1, 0x267fc:0, 0x2688e:3, 0x27140:2,
    0x273b8:1, 0x2768a:1, 0x278fc:0, 0x2951c:1, 0x2967c:0,
    0x29b6e:2, 0x2c82c:3, 0x2c9aa:0, 0x2ca74:2, 0x2cafa:1,
    0x2cafe:3, 0x2f08a:1, 0x54dd4:1, 0x54dde:1,
    0x2000014e:4, 0x20001ebe:1, 0x20002066:0, 0x20002178:1,
}

def config_diff(before,after,init,invoke):
    pair=(init(before),init(after))
    rng=Random(0x289d2)
    report=RAM+0x7100
    trace={c:[] for c in pair}
    allocations={}
    counts=Counter()
    seen=set()
    def service(c,addr,size,user):
        seen.add(addr)
        args=tuple(c.reg_read(X0+10+i) for i in range(SERVICES[addr]))
        result=returns.get(addr,0)
        if addr==0x29b6e:
            args=(args[1],bytes(c.mem_read(args[0],args[1])))
        elif addr==0x155ca:
            args+= (bytes(c.mem_read(args[0],args[2])),)
        elif addr==0x2688e:
            c.mem_write(args[0],storage[args[1]:args[1]+args[2]])
        elif addr==0x54dd4:
            allocations[c]+=1
            result=0 if allocations[c]==fail_allocation else RAM+0x7200+allocations[c]*32
        elif addr==0x20002178:
            c.mem_write(args[0],identity)
            args=()
        elif addr==0x2000014e:
            if args[0]==11: c.mem_write(args[2],marker)
            if args[0]==10: args+=(bytes(c.mem_read(args[2],args[3])),)
        elif addr==0x20e16:
            c.mem_write(args[0],pack('<I',0x56ad03))
            args=()
        elif addr in (0x20198,0x21370,0x2021c,0x21334):
            c.mem_write(args[0],bytes((addr&255,0x37,0xfa)))
        elif addr==0x201da:
            c.mem_write(args[1]+1,bytes(c.mem_read(args[0],3)))
        elif addr==0x2c82c and args[0]==0x577d0:
            args+=tuple(c.reg_read(X0+10+i) for i in range(3,7))
        elif addr==0x2cafe:
            for i,p in enumerate(args): c.mem_write(p,bytes([0x20+i]))
        elif addr in (0x188c8,0x191c4,0x1947a,0x1978e,0x19efa,0x23e5a):
            c.mem_write(args[2],storage[:args[1]])
        trace[c].append((hex(addr),*args))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    for c in pair:
        for addr in SERVICES: c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)

    def setup(seed=0):
        nonlocal storage,identity,marker,returns,fail_allocation
        storage=bytearray(rng.randbytes(0x500))
        storage[0x443]=storage[0x47f]=0xa5 if seed&2 else 0
        storage=bytes(storage)
        marker=bytes((0xaa if seed&1 else 0x80,0xfb))
        identity=bytearray(rng.randbytes(48))
        if seed&1: identity[20:24]=b'\xff'*4
        if seed&2: identity[24]=255
        identity=bytes(identity)
        fail_allocation=0
        returns={0x2967c:seed&1,0x20002066:0xaacc2277,0x23e36:0x2234,0x2307c:0x78,
                 0x278fc:1,0x273b8:1,0x2768a:1,0x2c9aa:0x78654321,
                 0x1fec2:0x4a,0x1fec8:0xac,0x1fece:147,0x200f2:63,0x21308:80,
                 0x2cafe:seed&1,0x2cafa:seed&2,0x2ca74:seed&1,0x27140:seed&1}
        initial=rng.randbytes(0x7600-0x2418)
        for c in pair:
            c.mem_write(RAM+0x2418,initial)
            c.mem_write(RAM+0x308c,bytes([1,seed&1]))
            c.mem_write(RAM+0x30bc,bytes([seed&1,0,0,0,0,0,seed&1,(seed>>1)&1,0]))

    storage=identity=marker=returns=fail_allocation=None

    def run(tag,entry,*args):
        results=[]
        for c in pair:
            allocations[c]=0
            trace[c].clear()
            results.append(invoke(c,entry,args))
        a,b=pair
        key=(tag,hex(entry),args)
        if entry==0x27d7c and results[0]!=results[1]: raise ValueError((key,results))
        if trace[a]!=trace[b]: raise ValueError((key,trace[a],trace[b]))
        start=RAM+0x2418
        x,y=(c.mem_read(start,0x7600-0x2418) for c in pair)
        if x!=y:
            raise ValueError((key,[(hex(start+i),j,k) for i,(j,k) in enumerate(zip(x,y)) if j!=k][:15]))
        counts[tag[0]]+=1

    def packet(cmd,n=3,offset=1,bank=0,payload=b'',mask=0x51,length=64,
               alignment=0,corrupt=False,header=0x55):
        p=bytearray(rng.randbytes(64))
        p[:8]=pack('<BBBBBHB',header,cmd,0x13,0,n,offset,bank)
        p[8:8+len(payload)]=payload
        if cmd!=0xee:
            for i in range(4,length): p[i]^=mask
        p[3]=(sum(p[4:length])+corrupt)&255
        for c in pair:
            c.mem_write(RAM+0x30be,bytes([mask]))
            c.mem_write(report+alignment,bytes(p))
        run(('command',hex(cmd),n,offset,bank,mask,length,alignment,corrupt),
            0x289d2,report+alignment,length)

    # Every command byte, masked and unmasked packets, both bank selections.
    for seed in range(4):
        for cmd in range(256):
            setup(seed)
            packet(cmd,bank=(seed>>1),mask=(0,0x51,0xa5,255)[seed])
    for length in range(65):
        for alignment in range(4):
            setup(length)
            packet(0xa1,length=length,alignment=alignment)
            packet(0xf1,length=length,alignment=alignment,corrupt=True)
    for seed in range(4):
        setup(seed)
        packet(0xa0,header=0x12)
        packet(0xe4,offset=0)
        packet(0xf5,offset=0,n=6)
        packet(0xf5,offset=5,n=3)
        for sub in range(8):
            for length in (9,10,12,13,17,18,63,64):
                for count in (1,2):
                    packet(0xf8,n=count,length=length,payload=bytes((sub,21)))
        for address,args in [(0x27a44,()),(0x27ace,()),(0x27c6e,()),(0x27b36,(report,)),
                             (0x28564,(report,)),(0x286e6,(2,5,1)),(0x286e6,(0,12,0))]:
            setup(seed)
            returns[0x2000014e]=seed&1
            run(('metadata',seed),address,*args)
    for seed in range(8):
        setup(seed)
        for fail_allocation in (0,1,2,3):
            run(('profile_read',seed,fail_allocation),0x27d7c,report,seed&1)
            run(('profile_write',seed,fail_allocation),0x27f94,0,22,report,seed&1)
        for value in (0,1,63,100,101,128,240,255):
            for side in (0,1):run(('level',side,value),0x27ebe,side,value)
        for bank in (0,1):
            for field in range(24):
                for value in (0,1,2,3,4,5,255):
                    setup(seed)
                    packet(0xd6,n=1,offset=field,bank=bank,payload=bytes([value]))
            setup(seed)
            packet(0xd6,n=22,offset=0,bank=bank)
            packet(0xd5,bank=bank)
    for seed in range(64):
        setup(seed)
        for c in pair:
            c.mem_write(RAM+0x2e29,bytes([seed&1,(seed>>1)&1]))
            c.mem_write(RAM+0x30d0,bytes([(seed>>2)&1]))
        returns.update({0x278fc:seed&8,0x273b8:seed&16,0x2768a:seed&32})
        pixels=bytes((0,1,2,3,103,7,8,9))
        for bank in (0,1,2):
            for n in (0,3,8,8):
                packet(0xd8,n=n,bank=bank,payload=pixels)
            packet(0xd8,n=8,bank=bank,payload=pixels[:4]+bytes([104,7,8,9]))
            packet(0xd8,n=8,bank=bank,payload=pixels,length=15)
    if seen!=set(SERVICES): raise ValueError(('unvisited',set(SERVICES)-seen))
    print('PASS configuration',dict(counts),'services',len(seen),flush=True)
    pixel_diff(before,after,init,invoke)
    ep4_diff(before,after,init,invoke)


def pixel_diff(before,after,init,invoke):
    """Exercise the real cache, CRC, page alternation and delayed write routines.

    Each CPU gets a private 2 KiB memory array. The only substitutes here are
    interrupt control, bank selection, clock and the page service. Trace the
    bytes of every page operation, including simulated partial failures.
    """
    from binascii import crc_hqx
    pair=(init(before),init(after))
    rng=Random(0x4e524742)
    counts=Counter()
    pages,trace,operations,clock_reads={},{},{},{}
    def service(c,address,size,user):
        result=0
        if address==0x2000014e:
            command,target,ptr,n=(c.reg_read(X0+10+i) for i in range(4))
            position=target-0x4700
            if not (0<=position<=2048-n) or command not in (9,10,11):
                raise ValueError(('unexpected page operation',command,target,n))
            operations[c]+=1
            result=int(operations[c]==fail_at)
            payload=bytes(c.mem_read(ptr,n)) if command==10 else None
            trace[c].append((command,target,n,payload))
            if not result:
                if command==11: c.mem_write(ptr,bytes(pages[c][position:position+n]))
                elif command==10: pages[c][position:position+n]=payload
                else: pages[c][position:position+n]=b'\xff'*n
        elif address==0x20e16:
            c.mem_write(c.reg_read(X0+10),pack('<I',0x5a33))
            trace[c].append(('lock',))
            if interrupt=='lock': c.mem_write(RAM+0x30d0,b'\x00')
        elif address==0x20e32:
            trace[c].append(('unlock',c.reg_read(X0+10)))
        elif address==0x2967c: result=bank
        elif address==0x200020da:
            result=elapsed[min(1,clock_reads[c])]
            clock_reads[c]+=1
            trace[c].append(('age',c.reg_read(X0+10),result))
            if interrupt=='clock' and clock_reads[c]==2: c.mem_write(RAM+0x30d0,b'\x00')
        elif address==0x20002066: result=0x43210987
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    for c in pair:
        for addr in (0x2000014e,0x20e16,0x20e32,0x2967c,0x200020da,0x20002066):
            c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)

    def record(version,stored_bank,sequence,colors):
        header=b'NRGB'+pack('<BBH',version,104,sequence)
        content=(bytes([stored_bank]) if version==2 else b'')+colors
        checksum=crc_hqx(header+content,0xffff)
        return (header+pack('<H',checksum)+content).ljust(512,b'\xff')

    def initialize(slots,selected=0xff,seq=0,live=0,cached=0,dirty=0):
        colors=rng.randbytes(312)
        for c in pair:
            pages[c]=bytearray(slots)
            c.mem_write(RAM+0x2e29,bytes([live,cached,selected]))
            c.mem_write(RAM+0x30cc,pack('<IBBH',0x55555555,dirty,0,seq))
            c.mem_write(RAM+0x5244,colors)
            c.mem_write(RAM+0x3838,bytes(312))
        return colors

    def run(tag,entry,*args):
        results=[]
        for c in pair:
            trace[c]=[]
            operations[c]=clock_reads[c]=0
            results.append(invoke(c,entry,args,budget=300000))
        a,b=pair
        if entry!=0x279c6 and entry!=0x287ee and results[0]!=results[1]:
            raise ValueError((tag,hex(entry),results))
        if trace[a]!=trace[b] or pages[a]!=pages[b]:
            raise ValueError((tag,'page trace',trace[a],trace[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7600-0x2418) for c in pair)
        if x!=y:
            raise ValueError((tag,[(hex(RAM+0x2418+i),j,k) for i,(j,k) in enumerate(zip(x,y)) if j!=k][:10]))
        counts[tag[0]]+=1
        return results[0]

    empty=b'\xff'*2048
    elapsed=(1000,1000)
    interrupt=None
    fail_at=0
    for bank in (0,1):
        base=0 if bank else 1024
        for versions in ((1,1),(1,2),(2,1),(2,2),(3,1)):
            for seq1,seq2 in ((0,1),(1,0),(5,5),(65535,0),(0,65535),(0,32768),(0,32767)):
                p=bytearray(empty)
                p[base:base+512]=record(versions[0],bank,seq1,rng.randbytes(312))
                p[base+512:base+1024]=record(versions[1],bank,seq2,rng.randbytes(312))
                initialize(p)
                run(('read',bank,versions,seq1,seq2),0x273b8,bank)
        for damage in (0,1,2,3,4,5,6,7,8,9,10,11,322,323,511):
            p=bytearray(empty)
            p[base:base+512]=record(2,bank,3,rng.randbytes(312))
            p[base+damage]^=0x80
            initialize(p)
            run(('crc',bank,damage),0x273b8,bank)
        for fail_at in (0,1,2,3):
            for selected in (0,1,255):
                for seq in (0,255,65535):
                    grb=initialize(empty,selected,seq)
                    status=run(('write',bank,selected,seq,fail_at),0x2768a,bank)
                    if status:
                        position=base+(512 if selected==0 else 0)
                        rgb=bytearray(grb)
                        rgb[0::3],rgb[1::3]=grb[1::3],grb[0::3]
                        expected=record(2,bank,(seq+1)&0xffff,bytes(rgb))
                        if pages[pair[0]][position:position+512]!=expected:
                            raise ValueError(('independent NRGB encoder',bank,seq))
                        run(('reload',bank,selected,seq),0x273b8,bank)
                        if pair[0].mem_read(RAM+0x5244,312)!=grb:
                            raise ValueError(('round trip',bank,seq))
        for elapsed in ((999,999),(1000,999),(1000,1000),(0xffffffff,1001)):
            for interrupt in (None,'lock','clock'):
                for fail_at in (0,1,2,3):
                    initialize(empty,1,65535,bank,bank,1)
                    run(('flush',bank,elapsed,interrupt,fail_at),0x279c6)
    interrupt=None
    for bank in (0,1,2):
        for live in (0,1,255):
            for cached in (0,1,255):
                for dirty in (0,1):
                    for fail_at in range(6):
                        initialize(empty,1,65535,live,cached,dirty)
                        run(('sync',bank,live,cached,dirty,fail_at),0x278fc)
    # Actual D8 pixel application -> delayed write -> reload -> display.
    fail_at=0
    elapsed=(1000,1000)
    for bank in (0,1):
        initialize(empty,live=255,cached=255)
        for c in pair: c.mem_write(RAM+0x7000,bytes((0,2,3,4,103,90,91,92)))
        run(('cache',bank),0x287ee,RAM+0x7000,8,bank)
        run(('cache',bank),0x279c6)
        for c in pair: c.mem_write(RAM+0x2e29,b'\xff\xff\xff')
        run(('cache',bank),0x278fc)
        for c in pair:
            colors=c.mem_read(RAM+0x3838,312)
            if colors[:3]!=bytes([3,2,4]) or colors[-3:]!=bytes([91,90,92]):
                raise ValueError(('display GRB after reload',bank))
    print('PASS NRGB page model',dict(counts),flush=True)


def ep4_diff(before,after,init,invoke):
    """Run real USB OUT, parser, transmit, IN-completion and buffer management."""
    from emulate import BUF,USB
    pair=(init(before),init(after))
    def clock(c,addr,size,user):
        c.reg_write(X0+10,0xabcd)
        c.reg_write(PC,c.reg_read(X0+1))
    def both(address,data):
        for c in pair: c.mem_write(address,data)
    for c in pair:
        c.hook_add(UC_HOOK_CODE,clock,begin=0x20002066,end=0x20002066)
    both(RAM+0x30dc,b'\1')
    both(RAM+0x3103,b'\0')
    both(RAM+0x30be,b'\0')
    def irq(token,length):
        both(USB+6,bytes([2,token,length]))
        for c in pair: invoke(c,0x29cbc,budget=80000)
        for address,n in ((RAM+0x2418,0x7000-0x2418),(USB,64)):
            x,y=(c.mem_read(address,n) for c in pair)
            if x!=y:
                raise ValueError(('EP4',token,[(hex(address+i),j,k) for i,(j,k) in enumerate(zip(x,y)) if j!=k][:10]))
    count=0
    for mask in (0x31,0,255,0x4c):
        for command in (0xee,0xa1,0xc1,0xd1,0xe3,0xe5,0xe6,0xf1,0xf3,0xfd,0x12,0xff):
            request=bytearray(64)
            request[0]=0x55
            request[1]=command
            request[4]=1
            request[8]=1
            if command==0xee: request[28]=mask
            else:
                for i in range(4,64): request[i]^=mask
                request[3]=sum(request[4:])&255
            both(BUF+64,bytes(request))
            irq(0x44,64)
            c=pair[1]
            reply=c.mem_read(BUF+128,64)
            if c.mem_read(RAM+0x3103,1)[0]!=1 or c.mem_read(USB+0x30,1)[0]!=64:
                raise ValueError(('EP4 not armed',command,mask))
            if reply[:2]!=bytes([0xaa,command]) or reply[3]!=sum(reply[4:])&255:
                raise ValueError(('EP4 response',command,reply))
            if command==0xd1 and reply[8]^mask!=104: raise ValueError('pixel count')
            if command==0xa1 and bytes(x^mask for x in reply[8:14])!=bytes([23,0,1,170,6,0]):
                raise ValueError('firmware version')
            irq(0x24,0)
            if c.mem_read(RAM+0x3103,1)[0]!=0: raise ValueError('EP4 still busy')
            count+=1
    print('PASS EP4 configuration transactions',count,flush=True)
