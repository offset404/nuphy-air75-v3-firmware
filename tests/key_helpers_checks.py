"""Exercise the profile, modifier, matrix and peripheral glue in two RV32s.
External boundaries are synthetic. Nonvolatile tests include unmodified
EP4 parsing, window checks, page I/O, and an in-memory 8 KiB settings chip.
"""
from pcmap import code, fixture
from collections import Counter
from struct import pack,unpack
from itertools import product
from random import Random
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

DATA,POOL,EVENT,OFF,ON=(RAM+i for i in (0x6000,0x6400,0x6600,0x1f50,0x090e))
# ON/OFF are synthetic function arguments, not firmware xrefs.
OFF,ON=fixture(OFF),fixture(ON)
STORE,ALLOC,FREE,USB_REPLY,ERASE_ALL=RAM+0x14e,0x54dd4,0x54dde,0x29b6e,0x2685c
ROWS,DELAY,TICK,TICK16,PIN,LEDS,POINTER=0x1b0a8,RAM+0x1e24,RAM+0x2066,RAM+0x20b2,0x238e8,0x2026e,0x202c0
HELD,LAYERS,LATCH,OPTIONS=RAM+0x2f0b,RAM+0x2ef3,RAM+0x2f08,RAM+0x2f70
LIGHT,DIRTY,IDLE=RAM+0x2f98,RAM+0x2f91,RAM+0x2e08

def key_helpers_diff(before,after,init,invoke):
    cpus=(init(before),init(after))
    rng=Random(0x155ca)
    stats=Counter()
    covered=set()
    logs={c:[] for c in cpus}
    nv={c:bytearray(8192) for c in cpus}
    passed={PIN:0,LEDS:0,TICK:0,TICK16:0,ALLOC:POOL}
    arity={
        STORE:4,ALLOC:1,FREE:1,USB_REPLY:2,ERASE_ALL:0,
        ROWS:2,DELAY:1,TICK:0,TICK16:0,PIN:0,LEDS:0,POINTER:1,ON:0,OFF:0,
        0x16f44:1,0x1782c:0,0x20858:0,0x202d0:1,0x20308:1,0x28742:0,
        0x26a3a:1,RAM+0x1ebe:1,0x26722:0,0x2673e:0,0x1924c:1,
        0x279c6:0,0x26622:0,0x2a6e8:0,0x26f0c:0,0x15e86:0,
        0x264ce:0,0x27a44:0,0x2c82c:3,
        0x2a71e:0,0x2a6c0:0,0x15b60:0
    }
    def service(c,pc,width,_):
        args=[c.reg_read(X0+10+i) for i in range(arity[pc])]
        def data(a,n):return bytes(c.mem_read(a,n))
        if pc==STORE:
            op,address,buf,n=args
            start=address-0x5000
            check(0<=start and start+n<=8192 and op in (9,10,11),'settings range')
            end=start+n
            if op==9:
                check(not start%256 and n==256,"unaligned page erase")
                nv[c][start:end]=bytes([255])*n
            if op==10:
                check(nv[c][start:end]==bytes([255])*n,"program requires erased range")
                nv[c][start:end]=data(buf,n)
            if op==11:c.mem_write(buf,bytes(nv[c][start:end]))
            args=[op,address,n,bytes(nv[c][start:end])]
        elif pc==ERASE_ALL:
            nv[c][:]=bytes([255])*8192
        elif pc==ROWS:
            dst,row=args
            c.mem_write(dst+row*2,pack('<H',snapshot[row]))
            args=[row,snapshot[row]]
        elif pc==USB_REPLY:
            args=[data(*args)]
        elif pc==POINTER:
            args=[data(args[0],5)]
        elif pc==0x1782c:
            args=[data(HELD,2)]
        elif pc==0x28742:
            args=[data(LAYERS,1)]
        logs[c].append((pc,args))
        c.reg_write(X0+10,passed.get(pc,0))
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in arity: c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def put(a,data):
        for c in cpus:c.mem_write(a,data)
    def write(a,fmt,*args):put(a,pack('<'+fmt,*args))
    def read(a,n):return bytes(cpus[0].mem_read(a,n))
    def store(a,data):
        for c in cpus:nv[c][a:a+len(data)]=data
    def run(group,pc,args=(),returns=False):
        result=[]
        for c in cpus:
            logs[c].clear()
            result.append(invoke(c,pc,args,budget=5000000))
        key=(group,hex(pc),args)
        ref,lab=cpus
        if returns and result[0]!=result[1]:raise ValueError((key,result))
        if logs[ref]!=logs[lab]:raise ValueError((key,logs[ref][:6],logs[lab][:6]))
        if nv[ref]!=nv[lab]:raise ValueError((key,'settings'))
        for a,n in ((RAM+0x2418,0x7000-0x2418),(0x400010a0,64)):
            x=ref.mem_read(a,n)
            y=lab.mem_read(a,n)
            if x!=y:raise ValueError((key,[(hex(a+i),b,d) for i,(b,d) in enumerate(zip(x,y)) if b!=d][:10]))
        covered.add(pc)
        stats[group]+=1
        return result[0]
    def trace():return logs[cpus[0]]

    # Factory extension points: direct tests include the forwarding symbols.
    for pc in (0x1688a,0x1688c,0x16892,0x16a5e,0x17706,0x17722,0x17724,0x178d6,
               0x1a0ce,0x1a0d0,0x1a412,0x1a416,0x1a446,0x1ae90,0x1ae96,0x1aec8,
               0x1b2bc,0x1b2c0,0x1b2c2,0x1b2d4,0x1bb8a,0x1bb8c):
        run('hook',pc,(EVENT,))
        check(not trace(),'inert hook')
    for pc in (0x1688e,0x16890,0x168fe,0x16900):
        for mask in (0,1,129,255):
            check(run('hook',pc,(mask,),True)==mask,'identity filter')
    for val,points in [
        (0,(0x1817e,0x18182,0x1af1a,0x1bcca,0x1d142)),
        (1,(0x17a58,0x17a5c,0x17afc,0x1a256,0x1a41a,0x1a43e,0x1a442,0x1ae92,
            0x1dc5a,0x1dc5e,0x1dc62))
    ]:
        for pc in points:check(run('hook',pc,(3,2,DATA),True)==val,'constant hook')

    # Full modifier selector space, both sides, all settings combinations.
    for bits in range(32):
        options=sum(v for i,v in enumerate((4,8,16,256,512)) if bits>>i&1)
        write(OPTIONS,'H',options)
        for mask in range(32):
            run('modifier_map',0x1aa9a,(mask,),True)
    for mask in (0,1,4,8,16,64,128,0xa5,255):
        put(HELD,b'\x81\x5a')
        for pc in (0x176b0,0x176da,0x176c0,0x176ea,0x16328,0x1633c):
            run('modifiers',pc,(mask,))
        for pc in (0x176aa,0x176d4,0x176fe):
            run('modifiers',pc,(),pc==0x176aa)
    for latch,mask,one_shot in product((0,1,7,24,25,31,0x3f),(0,1,3,7,255),(0,1024)):
        write(LATCH,'BBB',latch,0,latch)
        write(OPTIONS,'H',one_shot)
        for pc in (0x1768e,0x17696,0x1769e):
            run('latches',pc,(),True)
        run('latches',0x1773e,(mask,))
        run('latches',0x17904,(mask,))
    for pin,mask in product((0,1),(0,1,2,7,8,31,32,127,255)):
        passed[PIN]=pin
        for pc in (0x16894,0x16902,0x16920,0x16940,0x169f2,0x16a16,0x16a3a,0x17048):
            run('layer',pc,(mask,),pc==0x17048)
    for kind,down in product(range(4),(0,1)):
        write(EVENT,'BBHIB7x',13,4,0xfe49,kind,down)
        run('tap',0x16198,(EVENT,))
        for code in (4,0x76ff,0x7700,0x7701,0x777f,0x7780,0xffff):
            run('macro',0x1bc90,(code,EVENT),True)
    for state in (0,1,255):
        run('callback',0x1bf94,(state,OFF,ON))
        check(trace()==[(ON if state else OFF,[])],'selected callback')
    for pc in (0x167ee,0x17b00,0x17b22,0x1a448,0x1bcce,0x1d870):
        put(RAM+0x2f84,rng.randbytes(8))
        put(HELD,b'\x41\x82')
        run('services',pc)
    run('callback',0x1af1e,(OFF,))

    # Capture the actual calls to the allocation and timer interfaces.
    # The matrix data and the elapsed time are the only scan inputs mocked.
    for pc in (0x156e8,0x1b2d6,0x1b2e0,0x1b2e6):
        run('gpio_timing',pc,(4,1))
    for rows in (0,1,6):
        put(POOL,bytes([233])*128)
        run('matrix',0x1833e,(rows,))
        check(read(POOL,rows*16)==bytes(rows*16),'row timer allocation')
    put(RAM+0x30c8,b'\x03')
    put(RAM+0x3630,bytes(24))
    for tick,mask in [(0xffffffef,0),(0xfffffff0,1),(0xfffffff5,0),(2,1),
                      (15,0),(16,0),(36,0),(64,0xffff),(65,0x400),(96,0x400)]:
        passed[TICK]=tick
        snapshot=[(mask<<i)&0xffff for i in range(6)]
        run('matrix',0x1b24c,(),True)
        check([a[0] for p,a in trace() if p==ROWS]==list(range(6)),'row order')
        for i in range(6):run('matrix',0x1b2c6,(i,),True)
    for x,y,wheel,pan in product((0,127),(0,-1),(0,-128),(0,1)):
        write(RAM+0x2f84,'BbbbbBBB',5,x,y,wheel,pan,4,3,2)
        write(RAM+0x2f7e,'HH',11,22)
        passed[TICK16]=0xfcdb
        run('pointer',0x1baa8)
        run('pointer',0x1bae4)
    for leds in (0,1,1,3,128,255,0):
        passed[LEDS]=leds
        passed[TICK]+=3
        run('host_led',0x1ae98,(leds,),True)
        run('host_led',0x1aeca,(leds,))
        run('host_led',0x1aee2)
    for mode,pc in product((0,1,2,3,0x40,0x8e,0xff),(0x1fd36,0x1fd5c,0x1fd88)):
        put(LIGHT,bytes([mode])+rng.randbytes(7))
        write(IDLE,'I',0x78654321)
        write(DIRTY,'B',0x42)
        run('lighting',pc)
        for get in (0x1fec2,0x1fec8,0x1fece):run('lighting',get,(),True)
        run('lighting',0x1d128)

    # Exercise stock flash paths down to their storage service boundary.
    store(0,rng.randbytes(8192))
    for pc,n,get in ((0x15638,1,0x15576),(0x15676,2,0x15594),(0x156b4,4,0x155b2)):
        for addr in (0,3,254,255,256,8188,8191,8192):
            old=run('scalar_nv',get,(addr,),True)
            run('scalar_nv',pc,(addr,old))
            check(all(a[0]==11 for p,a in trace() if p==STORE),'unchanged scalar programmed')
            run('scalar_nv',pc,(addr,old^0xcd))
    for pos in (None,0,31,32,63,64,96):
        source=rng.randbytes(97)
        put(DATA,source)
        prev=bytearray(source)
        if pos is not None:prev[pos]^=1
        store(250,prev)
        run('block_nv',0x155ca,(DATA,250,97))
        programs=[a for p,a in trace() if p==STORE and a[0]==10]
        check(len(programs)==(0 if pos is None else 2),'whole update on mismatch')
    run('block_nv',0x155ca,(DATA,250,0))
    for pc in (0x1a10e,0x1a114,0x1a11a):run('options',pc,(),True)
    for pc,arg in ((0x1a120,0x8504),(0x1a128,9)):run('options',pc,(arg,))
    for valid,corrupt in product((0,1),(0,1,2,3,4)):
        store(0,pack('<H',0xfee6 if valid else 0))
        run('signature',0x1bb38,(int(corrupt!=4),))
        if corrupt<3:store(1181+corrupt,b'\x00')
        run('signature',0x1bafe,(),True)
        run('signature',0x1a0ea,(),True)
    for pc in (0x1a18a,0x1a18a,0x1a0d4):run('options',pc)
    for layer in range(9):
        for row,col in product(range(7),range(17)):
            run('factory',0x1ae2c,(layer,row,col),True)
        for knob,direction in product((0,1),(0,1)):
            run('factory',0x1ae68,(layer,knob,direction),True)
    put(DATA,rng.randbytes(256))
    for pc,n in ((0x1922e,4096),(0x1945a,256),(0x1976e,512),(0x19eda,128)):
        for offset,size in ((0,0),(0,1),(n-32,32),(n-31,32),(n,1)):
            run('window',pc,(offset,size,DATA))
            check(bool(trace())==bool(size and offset+size<=n),'window boundary')
    for pc,ptr,allocation in product((0x193dc,0x196f0,0x19e5c),range(4),(0,POOL)):
        passed[ALLOC]=allocation
        put(POOL,rng.randbytes(256))
        run('clear',pc,(DATA+ptr,))
    passed[ALLOC]=POOL
    # In the factory parser the argument to the region-clearing routines
    # is packet+8. Confirm address bits, not the value in packet[8], select
    # the pages. Exercise both aligned and shifted synthetic packet buffers.
    write(RAM+0x30bc,'BBB',0,0,0)
    for cmd,base,n in ((0xb7,0x1ac1,128),(0xba,0x1bc1,256),(0xbd,0x1dc1,64)):
        for shift in range(4):
            payload=bytes([1,0,0,0,3-shift])
            packet=bytes([0x55,cmd,0,sum(payload)])+payload
            put(DATA+shift,packet)
            store(base,bytes([0x6b])*(n*2))
            run('ep4_clear',0x289d2,(DATA+shift,len(packet)))
            check(trace()[-1][0]==USB_REPLY,'EP4 completion')
            for half in range(2):
                offset=base+half*n
                value=0 if shift>>half&1 else 0x6b
                check(nv[cpus[0]][offset:offset+n]==bytes([value])*n,'EP4 clear selection')
    # Start with erased memory. Traverse the real transport reset,
    # profile initialization, contact/row setup, debounce allocation,
    # option and LED reads and writeback, then warm and damaged profiles.
    # The transport boundary, light chip, board setup and clocks are modeled.
    store(0,bytes([255])*8192)
    put(0x400010a0,bytes([255])*64)
    run('startup',0x1af24)
    saved=bytes(nv[cpus[0]])
    check(saved[:2]==pack('<H',0xfee6) and saved[4:6]==pack('<H',0x1480),'initial options')
    check(saved[1181:1184]==bytes([38,16,8]),'initial profile signature')
    check(saved[24:30]==bytes([25,170,255,100,127,255]),'startup LED settings')
    check(read(RAM+0x3630,24)==bytes(24) and read(POOL,96)==bytes(96),'initial scan state')
    for at in (None,0,1181,1182,1183):
        store(0,saved)
        store(0x4a1,b'\x12\x34')
        if at is not None:store(at,b'\x00')
        run('startup',0x1af24)
        current=nv[cpus[0]]
        check(current[:2]==saved[:2] and current[1181:1184]==saved[1181:1184],'repaired settings')
        if at is None:
            check(current[0x4a1:0x4a3]==b'\x12\x34','preserve custom key')
            check(not any(a[0]!=11 for p,a in trace() if p==STORE),'unexpected recovery writes')
        else:
            check(current[0x4a1:0xac1]==saved[0x4a1:0xac1],'restore all matrix/encoder defaults')
    run('startup',0x1a252)
    check(len(covered-{0x289d2})==122,'entry coverage '+str(len(covered)))
    return stats
