"""Direct HCI posting, GATT writes and stripped mouse reports on two RV32 CPUs.

Use each image's own allocator, task registration, message list, event bits,
CCCD write handler and report ring. Only the final HID submission is observed
and acknowledged by a fixture. All addresses belong to the emulated machine.
"""
from collections import Counter,deque
from itertools import product
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from event_checks import SIGNATURES

HEAP,SETTINGS,SOURCE=RAM+0x3a30,RAM+0x7100,RAM+0x7200
TABLE,SERVICE,LIST,CCCD,GATT=tuple(RAM+i for i in (0x329c,0x5300,0x5310,0x5330,0x2d38))
PENDING,FLAGS,STATE,RING=tuple(RAM+i for i in (0x3214,0x3218,0x3140,0x58dc))
TAKE,RELEASE,WRITE,POINTER,SUBMIT=0x31dd2,0x31d60,0x380c0,0x2725e,0x2db56
# Payload size, two-byte event and fixed subevent (if present).
FORMATS={
    0x3efe4:(12,0x3e91,3), 0x3f044:(14,0x3e92,4), 0x3f0aa:(16,0x3e92,5),
    0x3f10e:(14,0x3e91,6), 0x3f1b0:(14,0x3e91,7), 0x3f338:(8,0x3e91,12),
    0x3f390:(20,0x3e91,14), 0x3f4a6:(10,0x3e91,18), 0x3f4fe:(11,0x3e91,19),
    0x3f5b2:(8,0x0591,None), 0x3f5fa:(8,0x3e92,8), 0x3f64a:(12,0x0c91,None),
    0x3f6a4:(12,0x0e91,None), 0x3f706:(6,0x0f91,None), 0x3f78c:(8,0x3e92,48)
}
SECURITY={0x3f0aa,0x3f5fa,0x3f78c}

def hci_post_diff(before,after,init,invoke):
    cores=tuple(map(init,(before,after)))
    rng=Random(0x3efe4)
    counts=Counter()
    trace=[]
    saved=[(X0+i,0x107871*i) for i in (8,9,*range(18,28))]
    def check(test,detail):
        if not test: raise ValueError(('HCI post',detail))
    def read(addr,size): return bytes(cores[0].mem_read(addr,size))
    def get(addr,fmt):
        return unpack('<'+fmt,read(addr,{'I':4,'H':2,'B':1}[fmt]))[0]
    def put(addr,data):
        for c in cores: c.mem_write(addr,data)
    def write(addr,fmt,*fields): put(addr,pack('<'+fmt,*fields))
    def submit(c,pc,size,_):
        report,kind,length,data=[c.reg_read(X0+10+i) for i in range(4)]
        trace.append((report,kind,bytes(c.mem_read(data,length))))
        c.reg_write(X0+10,0)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cores:
        c.hook_add(UC_HOOK_CODE,submit,begin=SUBMIT,end=SUBMIT)
    def call(pc,*args,returns=True):
        pairs=[]
        for c in cores:
            trace.clear()
            c.reg_write_batch(saved)
            value=invoke(c,pc,args,budget=150000)
            check(all(c.reg_read(k)==v for k,v in saved),('ABI',hex(pc)))
            pairs.append((value if returns else None,tuple(trace),c.mem_read(RAM+0x2418,0x7400-0x2418)))
        a,b=pairs
        if a!=b:
            raise ValueError(('direct',hex(pc),args,a[:2],b[:2],
                [(hex(0x2418+i),x,y) for i,(x,y) in enumerate(zip(a[2],b[2])) if x!=y][:8]))
        counts[pc]+=1
        return a[0]

    # Register distinct GAP, SMP and subscriber tasks. Queue traffic passes
    # through real message_alloc, message_send, take_task_message and free.
    put(RAM+0x2ee0,bytes(0x40f4))
    put(HEAP,rng.randbytes(0x1800))
    put(SETTINGS,pack('<IH',HEAP,0x1800)+bytes(54))
    check(call(0x327e0,SETTINGS)==0,'scheduler setup')
    for task,handler in enumerate((0x3462a,0x3cc5e,0x398cc),3):
        check(call(0x327a8,handler)==task,'register task')
    events=get(FLAGS,'I')
    def flag(task): return get(events+2*task,'H')&0x8000
    for trial,n in enumerate((0,1,2,3,5,8,9,16,31,63,127,128,254,255)):
        # One shared list, two queues. Alternate owners and vary source
        # alignment. Overwrite the source before dequeue to catch aliases.
        le,security=((3,4),(4,3))[trial%2]
        write(RAM+0x6dd8,'BxxB',le,security)
        pending={le:deque(),security:deque()}
        order=list(FORMATS)
        rng.shuffle(order)
        for pc in order:
            source=SOURCE+(trial%4)
            body=rng.randbytes(256)
            put(source,body)
            args=[{'b':rng.getrandbits(8),'h':rng.getrandbits(16),'p':source,'n':n}[key]
                  for key in SIGNATURES[pc]]
            call(pc,*args,returns=False)
            task=security if pc in SECURITY else le
            check(flag(task),('missing MESSAGE',hex(pc)))
            pending[task].append((pc,args,body))
        put(SOURCE,bytes(260))
        while any(pending.values()):
            for task,queue in pending.items():
                if not queue: continue
                pc,args,body=queue.popleft()
                msg=call(TAKE,task)
                length,event,tag=FORMATS[pc]
                check(HEAP<=msg<HEAP+0x1800,('dequeue',hex(pc),msg))
                if pc==0x3f6a4:
                    length+=n
                    check(get(msg+8,'I')==msg+12 and read(msg+12,n)==body[:n],'completion tail')
                if pc in (0x3f044,0x3f0aa): check(read(msg+6,8)==body[:8],'feature or nonce')
                if pc==0x3f390: check(read(msg+3,12)==body[1:13] and read(msg+16,3)==body[13:16],'sync')
                if pc==0x3f4fe: check(read(msg+5,6)==body[:6],'scanner address')
                check(get(msg-4,'H')==length and get(msg,'H')==event,('event',hex(pc),length))
                if tag is not None: check(get(msg+2,'B')==tag,('subevent',hex(pc)))
                check(not get(msg-8,'I') and get(msg-2,'B')==255,'detached')
                check(bool(flag(task))==bool(queue),'MESSAGE bit after dequeue')
                check(call(RELEASE,msg)==0,'release event')
        check(not get(PENDING,'I'),'empty message list')

    # Service Changed CCCD with a real table registration and method call.
    write(TABLE+4,'I',CCCD)
    call(0x3794a,returns=False)
    write(RAM+0x6de1,'B',1)
    write(RAM+0x2ea9,'B',5)
    write(TABLE+12,'I',SERVICE)
    write(SERVICE,'IHBBI',0,4,16,0,GATT)
    write(LIST,'IHxxI',0,1,GATT+64)
    for i in range(4): write(GATT+i*16+10,'H',i+1)
    for method,length,offset,bits in product((0x12,0x52,0x18,0xfe),(1,2,3),(0,1),(0,1,2,3,0x100)):
        write(TABLE+24,'I',LIST)
        write(CCCD,'HBx',7,0)
        write(SOURCE+1,'HB',bits,0)
        result=call(WRITE,7,4,SOURCE+1,length,offset,method)
        expected=11 if offset else 13 if length!=2 else 0x80 if bits&~2 else 0
        check(result==expected,('CCCD',method,length,offset,bits,result))
        check(get(CCCD+2,'B')==(bits if not result else 0),'applied CCCD')
        check(bool(flag(5))==(result==0 and method!=0xfe),'subscriber delivery')
        if flag(5):
            msg=call(TAKE,5)
            check(read(msg,5)==pack('<HHB',0xb1,7,0) and read(msg+6,4)==pack('<HH',4,bits),'CCCD event')
            check(call(RELEASE,msg)==0,'release CCCD')
    for handle,methods,expected in ((0,LIST,1),(5,LIST,1),(3,LIST,1),(4,0,14)):
        write(TABLE+24,'I',methods)
        check(call(WRITE,7,handle,SOURCE,2,0,18)==expected,'unknown handle or missing writer')

    # Exercise wrapping, dropping a full backlog, and the disconnected path.
    for (ready,deferred),head,full in product(((0,0),(0,1),(1,0)),(0,1,99),(False,True)):
        tail=(head+99*full)%100
        write(STATE,'HBBIBBHI24xI',7,ready,0,4,3,3,0,deferred,0x1234)
        put(RING,b'\xa5'*4408)
        write(RING,'II',head,tail)
        mouse=rng.randbytes(5)
        put(SOURCE+1,mouse)
        result=call(POINTER,SOURCE+1)
        check(trace==([(2,1,mouse)] if ready else []),'HID submit payload')
        if not ready and not deferred:
            check(result==2 and read(RING,8)==pack('<II',head,tail),'disconnected')
        else:
            slot=RING+8+44*tail
            check(result==0 and get(slot+4,'H')==6 and get(slot+40,'I')==2,'pointer route')
            check(read(slot+6,6)==b'\x02'+mouse and get(RING+4,'I')==(tail+1)%100,'tagged mouse')
    direct=sum(counts[pc] for pc in (*FORMATS,WRITE,POINTER))
    print('PASS HCI posts, attribute sink, stripped mouse',direct,'direct,',
          sum(counts.values())-direct,'scheduler and service calls',flush=True)
    return direct
