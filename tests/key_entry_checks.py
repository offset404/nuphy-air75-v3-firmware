"""Direct entry tests for the input producer, encoder ring, profile map
and default callbacks. All observations are from two emulated RV32 CPUs.
"""
from pcmap import code
from collections import Counter
from itertools import product
from random import Random
from struct import pack, unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

ENCODER,CONTACT,GPIO=RAM+0x2f54,RAM+0x2ee4,0x400010c0
BASE,ACTIVE,OPTIONS=RAM+0x2eef,RAM+0x2ef3,RAM+0x2f70
MODIFIERS,PREVIOUS,PROTOCOL=RAM+0x2f0a,RAM+0x2f00,RAM+0x2e2c
INPUT,PRIMARY,BITMAP=RAM+0x6100,RAM+0x6200,RAM+0x6300
STORE,LOG,PIN,REPORT,TX=RAM+0x14e,0x2c82c,0x238e8,0x28742,0x2029a
VALIDATE,HANDLE,TICKS,DELAY,SETTLE=0x27302,0x1757e,RAM+0x20b2,RAM+0x1ebe,RAM+0x1e24
MATRIX,KNOB,END=0x4a1,0xaa1,0xac1

def key_entry_diff(before,after,init,invoke):
    cpus=tuple(map(init,(before,after)))
    ref,lab=cpus
    rng=Random(0x1a274)
    nv={c:bytearray(8192) for c in cpus}
    traces={c:[] for c in cpus}
    stats=Counter()
    entries=set()
    pin=0
    allowed=True
    def put(addr,data):
        for c in cpus:c.mem_write(addr,data)
    def write(addr,fmt,*values):put(addr,pack('<'+fmt,*values))
    def read(addr,n):return bytes(ref.mem_read(addr,n))
    def store(addr,data):
        for c in cpus:nv[c][addr:addr+len(data)]=data
    arity={STORE:4,LOG:3,PIN:0,REPORT:0,TX:1,VALIDATE:2,HANDLE:1,TICKS:0,DELAY:1,SETTLE:1}
    def service(c,pc,width,_):
        def data(a,n):return bytes(c.mem_read(a,n))
        def event(a):
            # The encoder builds an Input on the stack. Bytes 9..11 are
            # padding and have no defined value in the factory image.
            return unpack('<BBHIB3xI',data(a,16))
        args=[c.reg_read(X0+10+i) for i in range(arity[pc])]
        result=0
        if pc==STORE:
            op,addr,buf,n=args
            start=addr-0x5000
            stop=start+n
            check(0<=start<stop<=len(nv[c]),'settings address')
            if op==11:c.mem_write(buf,bytes(nv[c][start:stop]))
            elif op==9:
                check(start%256==0 and n==256,'page alignment')
                nv[c][start:stop]=b'\xff'*n
            elif op==10:
                check(nv[c][start:stop]==b'\xff'*n,'program without erase')
                nv[c][start:stop]=data(buf,n)
            else:raise ValueError(('storage command',op))
            args=[op,addr,n,bytes(nv[c][start:stop])]
        elif pc==PIN:result=pin
        elif pc==REPORT:args=[data(ACTIVE,1)]
        elif pc==TX:args=[data(args[0],8)]
        elif pc==VALIDATE:
            ptr=args[1]
            args[1]=event(ptr)
            # Test that the subsequent record sees a filter edit, while
            # the caller's Input object remains untouched.
            c.mem_write(ptr+12,pack('<I',0x31415926))
            result=int(allowed)
        elif pc==HANDLE:
            args=[event(args[0]),data(MODIFIERS,3)]
        elif pc==TICKS:
            result=(65534+sum(p==TICKS for p,a in traces[c]))&65535
        traces[c].append((pc,args))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in arity:c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def run(group,pc,args=(),returns=False):
        values=[]
        for c in cpus:
            traces[c].clear()
            values.append(invoke(c,pc,args,budget=5000000))
        key=(group,hex(pc),args)
        if returns and values[0]!=values[1]:raise ValueError((key,values))
        if nv[ref]!=nv[lab]:raise ValueError((key,'settings mismatch'))
        if traces[ref]!=traces[lab]:
            x,y=traces[ref],traces[lab]
            i=next((i for i,(a,b) in enumerate(zip(x,y)) if a!=b),min(len(x),len(y)))
            raise ValueError((key,i,x[i:i+2],y[i:i+2]))
        for address,n in ((RAM+0x2418,0x7000-0x2418),(GPIO,24)):
            a=ref.mem_read(address,n)
            b=lab.mem_read(address,n)
            if a!=b:
                raise ValueError((key,[(hex(address+i),x,y) for i,(x,y) in enumerate(zip(a,b)) if x!=y][:8]))
        entries.add(pc)
        stats[group]+=1
        return values[0]
    def calls(address):return [args for pc,args in traces[ref] if pc==address]

    # The one-instruction defaults are reachable extension points, not
    # holes. Require identical return instructions and unchanged state.
    for pc,args in ((0x15750,()),(0x17704,(0x81,)),(0x178d4,(7,)),(0x1a414,()),
                    (0x1b2ba,()),(0x208f0,(1,)),(0x2ea16,(12,5,200)),
                    (RAM+0x1f50,(65,)),(0x5516e,(INPUT,)),(0x55170,(INPUT,))):
        for c in cpus:
            check(c.mem_read(code(c,pc),2)==b'\x82\x80','expected compressed return')
        initial=read(RAM+0x2418,0x7000-0x2418)
        run('return_hooks',pc,args)
        check(not traces[ref] and initial==read(RAM+0x2418,len(initial)),'inert hook')

    # Test layer state, including the conditional host notification.
    for old,mask in product((0,1,0x55,0x80,255),(0,1,0x55,0xaa,255)):
        for pc,expected in ((0x168a4,old|mask),(0x168c2,old&mask),(0x168e0,old^mask)):
            write(BASE,'B',old)
            run('base_layers',pc,(mask,))
            check(read(BASE,1)[0]==expected,'base layer bit operation')
    for old,layer,pin in product((0,0x80,0xaa,255),(0,1,3,7,8,15,31,32,33),(0,1)):
        bit=(1<<(layer&31))&255
        for pc,expected in ((0x16968,old|bit),(0x16996,old&~bit),(0x169c4,old^bit)):
            write(ACTIVE,'B',old)
            run('active_layers',pc,(layer,))
            check(read(ACTIVE,1)[0]==expected and len(calls(REPORT))==pin,'active layer report')

    # The primary path can still consume a latch using the bitmap occupancy
    # test. Repeating a report without changes must not submit it twice.
    write(RAM+0x2dec,'II',PRIMARY,BITMAP)
    for protocol,nkro,key,bit,latched in product((0,1),(0,1),(0,4),(0,8),(0,0x10)):
        write(PROTOCOL,'B',protocol)
        write(OPTIONS,'H',0x80*nkro)
        write(MODIFIERS,'BBB',latched,0x08,0x02)
        put(PRIMARY,bytes([0,0,key])+bytes(5))
        put(BITMAP,bytes([6,0,bit])+bytes(17))
        put(PREVIOUS,bytes(8))
        run('six_key',0x17792)
        check(calls(TX)==[[read(PRIMARY,8)]],'primary report contents')
        occupied=bit if protocol and nkro else key
        check(read(MODIFIERS,1)[0]==(0 if occupied else latched),'latch lifetime')
        run('six_key',0x17792)
        check(len(calls(TX))==int(bool(occupied and latched)),'latch release')
        run('six_key',0x17792)
        check(not calls(TX),'duplicate primary report')

    # Direct factory restore runs against the page model down to the hardware
    # boundary. Preserve unrelated bytes even across shared page edges.
    for initial in (bytes([255])*8192,rng.randbytes(8192)):
        store(0,initial)
        run('keymap_factory',0x18d1c)
        factory=bytes(nv[ref])
        check(factory[:MATRIX]==initial[:MATRIX] and factory[END:]==initial[END:],'keymap edges')
        for positions in ((),(MATRIX,KNOB-1,KNOB,END-1),(0x4ff,0x500,0x6ff,0x700)):
            for i in positions:store(i,bytes([factory[i]^0x55]))
            run('keymap_restore',0x18e22)
            check(nv[ref]==factory,'restore matrix and knob')
            if not positions:
                check(all(a[0]==11 for a in calls(STORE)),'unchanged map programmed')

    # Use a deliberately nonfactory map. Check all dimensions, byte order,
    # both rotation directions and wrapped timestamps in packed positions.
    store(MATRIX,rng.randbytes(END-MATRIX))
    def key_at(offset):return int.from_bytes(nv[ref][offset:offset+2],'big')
    for layer,row,col in product(range(9),range(7),range(17)):
        valid=layer<8 and row<6 and col<16
        expected=key_at(MATRIX+2*((layer*6+row)*16+col)) if valid else 0
        check(run('matrix_read',0x190b6,(layer,row,col),True)==expected,'matrix coordinate')
    for layer,index,direction in product(range(9),(0,1),(0,1,2)):
        expected=key_at(KNOB+4*layer+(0 if direction else 2)) if layer<8 and not index else 0
        check(run('encoder_read',0x19114,(layer,index,direction),True)==expected,'encoder coordinate')
    for layer,row,col,options in product((0,3,7,8),(0,5,6,0xfc,0xfd,0xff),(0,3,15,16),(0,4,16,0x30c)):
        write(OPTIONS,'H',options)
        run('layer_action',0x1ae16,(layer,0xffff0000|row<<8|col),True)

    # Simulate a matrix press/release and direct idle events through the
    # real layer selector and filter. Capture the record at dispatch.
    write(BASE,'B',1)
    write(ACTIVE,'B',0x80)
    write(OPTIONS,'H',0)
    store(MATRIX+7*192+6,b'\x00\x01')
    store(MATRIX+6,b'\x00\x3c')
    for kind,row,col in ((0,0,0),(1,0,3),(1,5,2),(2,0xfd,0),(3,0xfc,0)):
        for allowed,down,tick in product((False,True),(1,0),(0,1,65535)):
            record=pack('<BBHIB3x',col,row,tick,kind,down)
            put(INPUT,record)
            write(MODIFIERS,'BBB',1,2,0x40)
            run('input',0x16150,(INPUT,))
            check(read(INPUT,12)==record,'original input mutated')
            check(len(calls(VALIDATE))==bool(kind),'idle filtering')
            check(len(calls(HANDLE))==(not kind or allowed),'filter result')
            if calls(HANDLE):
                event,mods=calls(HANDLE)[0]
                check(event[-1]==(0x31415926 if kind else 0),'record copy')
                check(mods[2]==(0 if down else 0x40),'generated modifier release')

    # Drain a ring crossing index 3 to 0. Each entry produces a press and
    # release, each with its own timestamp and one tick of delay.
    allowed=True
    for pair in range(4):
        write(GPIO,'6I',0xffffffff,pair<<20,0,0,0,0xffffffff)
        run('contact_init',0x15752)
        check(read(CONTACT,2)==bytes([pair,1]) and calls(SETTLE)==[[100]],'contact initialization')
        for reset,length,start in product((0,1),range(4),range(4)):
            write(ENCODER,'BBBB4BB',(254+length)&255,254,(start+length)&3,start,0,128,0,128,reset)
            result=run('encoder_ring',0x1a274,(),True)
            count=0 if reset else length
            check(result==bool(count) and calls(DELAY)==[[1]]*(count*2),'turn count and cadence')
            expected=[]
            for i in range(count):
                reverse=(start+i)&1
                for down in (1,0):
                    expected.append((0,0xfc+reverse,(65534+len(expected))&65535,3-reverse,down))
            check([a[0][:5] for a in calls(HANDLE)]==expected,'encoder order and ticks')
            ring=read(ENCODER,9)
            check(ring[0]==ring[1] and ring[2]==ring[3] and not ring[8],'drained counters')
    # Stock quadrature transitions. Compare a physical edge arriving
    # during drain, including a full ring and a simultaneous reset. With
    # reset asserted old turns are dropped before sampling the new edge.
    for crossing,reverse,reset,full in product((0,1),(0,1),(0,1),(0,1)):
        write(CONTACT,'BB',0,1)
        write(RAM+0x2ee0,'b',(-1 if reverse else 1)*crossing)
        write(GPIO+4,'I',(1 if reverse else 2)<<20)
        write(ENCODER,'BBBB4BB',3,0 if full else 3,3,0 if full else 3,0,128,0,128,reset)
        result=run('encoder_edge',0x1a274,(),True)
        accepted=crossing and (reset or not full)
        pending=3 if full and not reset else 0
        check(len(calls(HANDLE))==2*(pending+accepted),'full ring arbitration')
        check(result==bool(pending+accepted),'drain result after a contact edge')
        if accepted:
            check([args[0][1] for args in calls(HANDLE)]==[0xfc+reverse]*2,'quadrature direction')

    # F3 and left Command must both release the usage selected at press
    # time. Releasing the layer switch before the key must not substitute a
    # different action. The explicit bypass mode recomputes on release.
    for row,col,key,other in ((0,3,0x3c,0x04),(5,2,0xe3,0xe0)):
        pos=2*(row*16+col)
        store(MATRIX+pos,pack('>H',other))
        store(MATRIX+7*192+pos,pack('>H',key))
        for bypass in (0,1):
            write(RAM+0x2eee,'B',bypass)
            for down in (1,0):
                write(ACTIVE,'B',0x80 if down else 0)
                write(INPUT,'BBHIB3x',col,row,65535 if down else 0,1,down)
                run('remember_press',0x16150,(INPUT,))
                expected=key if down or not bypass else other
                check(calls(VALIDATE)[0][0]==expected,'release-time lookup')
    check(len(entries)==25,'direct key coverage')
    return stats
