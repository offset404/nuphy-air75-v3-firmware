"""GAP configuration, AD field parsing and controller event lifetime.
No physical devices or real identity records are used.
"""
from collections import Counter
from itertools import product
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

DEFAULTS,TERMINATE,RANDOM,SIGNAL,FIELD=0x33316,0x33402,0x33472,0x334c8,0x33514
ATTACH,START,SET,GET,FREE=0x335a8,0x33656,0x336a6,0x336ee,0x33716
HEAP,TABLE,LINK,DATA,LENGTH,BUF=tuple(RAM+x for x in (0x3a30,0x5000,0x5100,0x5200,0x5300,0x5400))
BEGIN,ALLOC,CAPACITY=0x4961c,RAM+0x13d6,0x495f8
QUERY,SUBMIT=0x3fa8c,0x3b722

def gap_settings_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    counts=Counter()
    calls={c:[] for c in cpus}
    rng=Random(0x33316)
    def put(address,data):
        for c in cpus: c.mem_write(address,data)
    def read(addr,n): return bytes(cpus[0].mem_read(addr,n))
    def word(addr): return unpack('<I',read(addr,4))[0]
    status=0
    def hook(c,pc,size,_):
        args=tuple(c.reg_read(X0+i) for i in range(10,13)) if pc==SUBMIT else ()
        calls[c].append((pc,args,bytes(c.mem_read(RAM+0x6d00,32))))
        c.reg_write(X0+10,status)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in (QUERY,SUBMIT): c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)

    def run(label,pc,*args):
        values=[]
        for c in cpus:
            calls[c]=[]
            values.append(invoke(c,pc,args,budget=200000))
        a,b=cpus
        if pc in (FIELD,START,SET,GET,ALLOC,CAPACITY,0x31dd2,0x31d60):
            check(values[0]==values[1],str((label,hex(pc),args,values)))
        check(calls[a]==calls[b],str((label,args,calls)))
        x,y=[c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus]
        if x!=y:
            raise AssertionError((label,args,[(hex(i+RAM+0x2418),l,r) for i,(l,r)
                                             in enumerate(zip(x,y)) if l!=r][:8]))
        counts[label]+=1
        return values[0]

    def pool():
        put(RAM+0x6be8,pack('<IH',HEAP,4096)+bytes(122))
        put(RAM+0x6c25,b'\x08')
        put(RAM+0x3214,pack('<II',0,TABLE))
        put(TABLE,bytes(16))
        put(HEAP,b'\x55'*4096)
        run('begin',BEGIN)

    for _ in range(32):
        put(RAM+0x323c,rng.randbytes(36))
        put(RAM+0x6c78,rng.randbytes(136))
        params=read(RAM+0x3254,8)
        run('defaults',DEFAULTS)
        check(params==read(RAM+0x3254,8),'parameter buffer preserved')
        check(read(RAM+0x6c7e,4)==pack('<HH',160,160),'default advertising intervals')
    for value,task in product((0,1,0xffff,0x8000),(0,3,0xff)):
        put(RAM+0x6d06,pack('<H',value))
        put(RAM+0x6dd8,bytes([task]))
        run('signal',SIGNAL)
        if value!=0xffff:
            check(calls[cpus[0]][0][1]==(value,RAM+0x3254,task),'signal arguments')
        check(read(RAM+0x6d06,2)==b'\xff\xff','signal sentinel')
    for status,task,roles in product((0,1,0x12,0xff),(0,4,255),(1,2,4,8,12)):
        put(RAM+0x6d00,rng.randbytes(32))
        check(run('start',START,task,roles)==(0x12 if status else 0),'start status')
    status=0
    # Real queue ownership: post a termination, take it and return the block.
    for task,handle,reason in product((0,2,3,7,8,255),(0,0x1234,0xffff),(8,19,0xff)):
        pool()
        free=run('capacity',CAPACITY)
        run('terminate',TERMINATE,1,task,handle,reason,4)
        if 3<=task<8:
            message=word(RAM+0x3214)
            check(read(message,8)==pack('<BBBBHBB',0xd0,1,6,0x55,handle,reason,4),'event layout')
            check(read(TABLE+task*2,2)==b'\0\x80','event posted')
            check(run('receive',0x31dd2,task)==message,'recipient')
            check(run('release',0x31d60,message)==0,'release status')
        check(run('capacity',CAPACITY)==free,'termination storage')
    pool()
    for _ in range(9): check(run('occupy',ALLOC,48,8),'small pool reserve')
    check(run('occupy',ALLOC,3024,8),'large pool reserve')
    run('allocation_failure',TERMINATE,0,5,2,8,4)
    check(word(RAM+0x3214)==0,'failed allocation sends nothing')

    for mask in range(9):
        pool()
        free=run('capacity',CAPACITY)
        extra=run('allocate',ALLOC,44,2) if mask<8 else 0
        put(LINK+56,pack('<I',extra))
        if extra:
            for n in range(3):
                block=run('allocate',ALLOC,16+n*24,2) if mask&(1<<n) else 0
                put(extra+32+4*n,pack('<I',block))
        run('detach',FREE,LINK)
        check(word(LINK+56)==0 and run('capacity',CAPACITY)==free,'detachment lifetime')

    for type_id,top in product(range(6),range(256)):
        address=b'\x01\x23\x45\x67\x89'+bytes([top])
        put(DATA,address)
        which=run('classify',GET,type_id,DATA)
        check(which==(0 if not type_id else (2,3,2,1)[top>>6]),'address class')
        run('set_type',SET,type_id,DATA)
        check(read(DATA,5)==address[:5],'address prefix')
    for pc in (SET,GET):
        for kind in range(5): check(run('null',pc,kind,0)==0,'null address')

    for field in range(256):
        # Exercise every possible type, malformed lengths and fields after
        # prior valid entries. The length output can change even on failure.
        encoded=bytes([2,1,6,3,field,0x18,0x99,0,0])
        put(DATA,encoded)
        for length in (0,2,3,6,7,9):
            put(LENGTH,b'\xff\xff')
            run('advertising_field',FIELD,field,LENGTH,length,DATA)
    run('advertising_field',FIELD,1,LENGTH,4,0)
    # Stock advances by length, so the last value byte
    # becomes the next length. The next type in this example is therefore 3.
    put(DATA,bytes((2,1,6,3,9,0x18,0x99,0,0)))
    check(run('length_stride',FIELD,3,LENGTH,9,DATA)==DATA+4 and
          read(LENGTH,2)==b'\x05\0','observed field stride')
    put(RAM+0x3224,bytes(4))
    put(RAM+0x6c08,bytes(4))
    for n in (0,1,2,3,6,8,16,19,63,127,254,255):
        put(BUF,b'\xef'*256)
        put(RAM+0x2e94,pack('<I',0x12345678))
        run('random_bytes',RANDOM,BUF,n)
        check(read(BUF+n,1)==b'\xef','unchanged suffix')
    variants=(bytes(16),b'\xff'*16,bytes(range(16)))
    for a,b in product(variants,variants):
        put(DATA,a+b)
        run('identity_blocks',ATTACH,DATA,DATA+16,DATA+32)
        check(read(RAM+0x6d0c,12)==pack('<III',DATA,DATA+16,DATA+32),'block pointers')
    return dict(counts)
