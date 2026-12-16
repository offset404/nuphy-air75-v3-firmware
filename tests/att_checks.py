"""ATT task, GATT traversal, writes and subscriptions on synthetic RV32 peers.
The boundary adapters record packet contents rather than transient stack pointers.
Only defined bytes of each internally built message union are compared."""
from collections import Counter
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

TABLE,DEFAULTS,GATT,GAP,REPLY,TASKS=[RAM+x for x in (0x329c,0x2ea8,0x2d38,0x2c9c,0x6d48,0x6dd8)]
SERVICE,ATTR,UUID,VALUE,LIST,TX,PREP,PEER,INPUT,OUTPUT,ERR,CCCD,PACKET,SCRATCH,POOL,MAIL,HOOK=[
    RAM+x for x in (0x4000,0x4100,0x4300,0x4400,0x4600,0x4700,0x4800,0x4a00,0x4b00,0x4c00,
                    0x4d00,0x4e00,0x5000,0x5200,0x5400,0x5600,0x7200)]
ALLOC,FREE,NEW,SEND=RAM+0x13d6,RAM+0x149c,0x31d8c,0x31e3a
READ,WRITE,AUTH,DISPATCH=HOOK,HOOK+4,HOOK+8,HOOK+12

def att_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    trace={c:[] for c in cpus}
    counts=Counter()
    def put(a,b):
        for c in cpus: c.mem_write(a,b)
    def write(a,f,*values): put(a,pack('<'+f,*values))
    def read(a,n): return bytes(cpus[0].mem_read(a,n))
    failure=result=permission=command=op=0
    mtu=23
    services={ALLOC:2,FREE:1,NEW:1,SEND:2,0x324f0:1,0x31dd2:1,0x31d60:1,0x3a0f2:2,0x49860:2,
              0x4989c:1,0x3a1f4:2,0x496b2:2,0x4970c:0,0x3979e:0,0x3a1a6:2,0x497cc:2,
              0x499ba:2,0x49b10:2,0x49bda:2,0x49d7a:2,0x49e32:1,0x49e80:2,0x49ec4:1,
              0x49ed0:2,0x49f02:2,0x323b6:4,0x3b858:3,READ:7,WRITE:6,AUTH:3,DISPATCH:3}
    def hook(c,pc,width,_):
        args=[c.reg_read(X0+10+i) for i in range(services[pc])]
        def data(a,n): return bytes(c.mem_read(a,n))
        status=result
        if pc==ALLOC: status=0 if failure else POOL
        elif pc==NEW: status=0 if failure else MAIL
        elif pc==SEND:
            n=next(v[0] for p,v in reversed(trace[c]) if p==NEW)
            msg=data(args[1],n)
            if n==32:
                code=msg[4]
                if code in (0x7e,0x7f):
                    c.mem_write(MAIL+10,bytes(22))
                if entry==0x37e8e and code!=30:
                    # Original parser fills only live members of the request union.
                    length={1:5,2:2,10:2,12:4,14:6,18:10,22:12,24:1}.get(code)
                    if length:
                        c.mem_write(MAIL+8+length,bytes(24-length))
                        if code==1: c.mem_write(MAIL+9,b'\0')
                        if code==22: c.mem_write(MAIL+14,b'\0\0')
            args.append(data(args[1],n))
        elif pc==0x31dd2: status=0 if failure else INPUT
        elif pc==0x4989c: status=mtu
        elif pc==0x3a1f4: status=0 if failure else PACKET
        elif pc==0x496b2: status=(args[0]-args[1])&0xffffffff
        elif pc==0x497cc:
            c.mem_write(args[1],pack('<BBBxHxxI',0,command,op,3,VALUE))
            args[1]='pdu'
            status=permission
        elif pc==DISPATCH:
            args[1]=data(args[1],12)
            if failure==2: c.mem_write(args[2],b'\0')
            args[2]='release'
        elif pc==0x499ba:
            args[1]=data(args[1],1)+data(args[1]+2,3)
        elif pc==0x49b10:
            args[1]=data(args[1],3)+data(args[1]+4,4)
        elif pc in (0x49ed0,0x49f02): args[1]=data(args[1],8)
        elif pc==0x49e80: args[1]=data(args[1],12)
        elif pc==0x323b6: c.mem_write(args[3],b'\x09')
        elif pc in (0x3b858,AUTH): status=permission
        elif pc==WRITE: args[2]=data(args[2],args[3]) if args[2] else None
        elif pc==READ:
            c.mem_write(args[2],b'abcde')
            c.mem_write(args[3],pack('<H',5))
        trace[c].append((pc,tuple(args)))
        c.reg_write(X0+10,status)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        # Stock copies inactive union bytes from above the caller's argument area.
        c.mem_map(RAM+0x8000,4096)
        c.mem_write(HOOK,pack('<H',0x8082)*8)
        for pc in services: c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
    entry=0
    def run(label,pc,*args):
        nonlocal entry
        entry=pc
        values=[]
        for c in cpus:
            trace[c].clear()
            try: values.append(invoke(c,pc,args,budget=100000))
            except Exception as err: raise RuntimeError((label,hex(c.reg_read(PC)),args,trace[c])) from err
        a,b=cpus
        if pc not in (0x37450,0x374ae,0x374e0,0x3756c,0x37742,0x3775e,0x378ea,0x3794a,
                      0x37b08,0x37b9c,0x37df6,0x3804e,0x38268,0x36fd8):
            check(values[0]==values[1],str((label,args,values,trace[a])))
        if trace[a]!=trace[b]: raise AssertionError((label,args,trace[a],trace[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7100-0x2418) for c in cpus)
        if x!=y:
            raise AssertionError((label,args,[(hex(i+RAM+0x2418),l,r) for i,(l,r)
                                              in enumerate(zip(x,y)) if l!=r][:8]))
        counts[label]+=1
        return values[0]
    types=(0x2800,0x2803,0x2a05,0x2902,0x2803,0x2900,0x2901,0x2903,0x2904,0x2802,0x2801,0x2905)
    def setup():
        put(SERVICE,bytes(0x1700))
        put(REPLY,bytes(32))
        put(DEFAULTS,b'\xaf'*16)
        put(TABLE-8,bytes(52))
        write(TABLE,'HH6I',0,0x7b00,CCCD,SCRATCH,SERVICE,PREP,TX,LIST)
        write(TABLE+38,'B',3)
        write(TASKS,'10B',0,4,0,0,0,5,6,0,1,2)
        write(RAM+0x32d8,'I',PEER)
        write(PEER+2,'HB',7,1)
        write(TX,'HBBBx',7,255,3,0)
        write(TX+6,'HBBBx',8,255,4,0)
        write(TX+12,'HBBBx',0xffff,255,255,0)
        write(PREP,'H',0xffff)
        write(PREP+184,'H',0xffff)
        write(CCCD,'HBxHBx',7,2,0xffff,0)
        write(SERVICE,'IHBBI',0,len(types),12,0,ATTR)
        write(LIST,'IHxxI3I',0,1,LIST+12,READ,WRITE,AUTH)
        for i,kind in enumerate(types):
            write(ATTR+i*16,'BxxxIBxHI',2,UUID+i*16,3,i+1,CCCD if i==3 else VALUE+16*i)
            write(UUID+i*16,'H',kind)
            put(VALUE+16*i,b'Hello world!\0')
            if kind in (0x2800,0x2801): write(VALUE+16*i,'BxxxI',2,UUID+15*16)
            if kind==0x2802: write(VALUE+16*i,'H',1)
        write(UUID+15*16,'H',0x1801)
        write(INPUT,'BBHBxxxHHIBB',0xb0,0,7,18,4,2,VALUE+16,0,0)
        put(ERR,b'\xff'*8)
    setup()
    run('start',0x3775e,4)
    for op in range(256):
        write(INPUT,'6I',VALUE,VALUE+16,VALUE+32,VALUE+48,0,0)
        run('payload',0x3734e,INPUT,op)
        run('free',0x37742,INPUT,op)
        for length in (11,65535):
            run('allocate',0x375c6,7,op,length,ERR,29)
    for failure,task,role in product((0,1),(4,255),(4,8)):
        setup()
        write(PEER+12,'B',role)
        run('message',0x373cc,task,7,22,5,INPUT)
        run('peer',0x37510,7,0,3,0)
        run('collision',0x37450,7,10,6)
        run('mtu',0x3756c,7,247)
        run('subscription',0x37b08,7,2,3)
    failure=0
    for op,command,result in product(range(64),(0,1),(0,7)):
        setup()
        write(TABLE-8,'II',DISPATCH,DISPATCH)
        write(INPUT,'BBHBxxxI',160,0,7,op,VALUE)
        run('dispatch',0x37788,4,0x8001)
        write(INPUT,'B',176)
        write(INPUT+17,'B',command)
        run('ack',0x374e0,INPUT)
    for timer,event,conn in product((2,254,255),range(4),(7,9,0xfffe)):
        setup()
        write(TX+2,'BBB',timer,3,10)
        run('transaction',0x37dca,conn)
        run('response',0x3804e,conn,11)
        run('link',0x37df6,conn,event)
        run('timeout',0x378ea,TX)
        run('cancel',0x374ae,TX+2)
    setup()
    run('init',0x3794a)
    for handle in range(15):
        run('service',0x37d34,handle)
    setup()
    for i in range(15):
        run('lookup',0x38076,i,ERR)
        run('first',0x384e8,i,12,UUID,2,ERR)
        run('any',0x384e8,i,12,0,0,0)
    for i in range(len(types)):
        a=ATTR+i*16
        run('next',0x3898a,a,0xffff,1,ERR)
        for offset,permission in product((0,1,12,13),(0,5)):
            write(a+8,'B',19 if permission else 3)
            run('read',0x38a4c,7,a,1,OUTPUT,ERR,offset,8,10)
    permission=result=0
    for start,end,kind in product((0,1,4,11,13),(1,10,65535),(0x2800,0x2803,0x2902,0x2001)):
        setup()
        write(INPUT,'HHBH',start,end,2,kind)
        run('group',0x3857c,7,INPUT)
        run('value',0x385dc,7,INPUT)
        run('type',0x38610,7,INPUT)
        run('information',0x38644,7,INPUT)
    for bits,permission in product(range(256),(0,5,15,12)):
        write(INPUT+8,'BB',bits&1,(bits>>1)&1)
        run('prepare access',0x388fe,7,bits,1)
        run('write access',0x3885e,7,bits,1,INPUT)
    for failure,permission,result,command,handle in product((0,1),(0,7),(0,22,5),(0,1),(3,4,13)):
        setup()
        write(ATTR+40,'B',35)
        write(INPUT+8,'HHIBB',handle,2,VALUE+16,0,command)
        run('validate write',0x388c8,7,INPUT+8)
        run('validate prepare',0x38954,7,INPUT+8)
        run('write',0x38394,INPUT,ERR,ERR+2)
        run('set subscription',0x38268,7,handle,2)
        run('write cccd',0x37ad4,7,ATTR+48,ERR,2,0,18)
        write(INPUT+8,'HHHHI',handle,0,2,0,VALUE+16)
        run('enqueue',0x38286,INPUT,ERR)
        write(INPUT+8,'B',1)
        run('commit',0x38168,INPUT,ERR)
    for size,failure,gap,result in product((0,1,2,15),(0,1),(0,1),(0,22,7)):
        setup()
        write(PREP,'H',7)
        write(INPUT+8,'B',1)
        for i in range(size):
            write(PREP+4+i*12,'HHHHI',3,i*(2+gap),2,0,VALUE+i*2)
        run('find queue',0x37bec,7)
        run('join',0x37c4a,INPUT,PREP)
        run('flush',0x38168,INPUT,ERR)
        run('release queue',0x37b9c,PREP)
    for credits,permission,timer,result,secure in product((0,1,2),(0,5,15),(9,254,255),(0,1),(0,1)):
        setup()
        write(TABLE+38,'B',credits)
        write(TX+2,'B',timer)
        run('access',0x37d80,7,1)
        run('notify',0x387ee,7,INPUT+8,secure)
        run('indicate',0x38444,7,INPUT+8,secure,9)
        run('changed',0x376ae,7,255)
        run('subscription change',0x37b66,7,4)
    permission=0
    for mtu,result,failure,last in product((23,247),(0,22),(0,1),(1,4,13)):
        setup()
        write(INPUT+8,'IH',INPUT+32,6)
        write(INPUT+32,'6H',1,2,5,9,6,last)
        run('multiple',0x38d36,INPUT,ERR)
        put(REPLY,bytes(8))
        write(INPUT+8,'HHBHxHxxI',1,12,2,0x2800,2,UUID+15*16)
        run('find by value',0x38ea4,INPUT,ERR)
    mtu=23
    for pending,result,op in product((0,2,130),(0,5),(2,4,10,12,14,18,22,24,30,32)):
        setup()
        write(TX+4,'B',pending)
        length={2:2,4:4,10:2,12:4,14:4,18:5,22:6,24:1}.get(op,0)
        write(INPUT,'BBBxHxxI',0,0,op,length,INPUT+32)
        write(INPUT+32,'HHI',3,6,0)
        run('request',0x37e8e,7,INPUT,ERR)
    # Real GAP and GATT service tables, linked through the stock lookup API.
    failure=result=0
    setup()
    run('init gap',0x36fd8)
    run('init gatt',0x3794a)
    write(TABLE+8,'II',SCRATCH,SERVICE)
    write(TABLE+24,'I',LIST)
    for i,(base,count,first) in enumerate(((GAP,9,1),(GATT,4,10))):
        write(SERVICE+12*i,'IHBBI',0 if i else SERVICE+12,count,16,0,base)
        write(LIST+12*i,'IHxxI',0 if i else LIST+12,first,base+count*16)
        for j in range(count): write(base+j*16+10,'H',first+j)
    for handle in range(1,14):
        a=run('integrated lookup',0x38076,handle,ERR+4)
        if handle!=3:
            run('integrated read',0x38a4c,7,a,1 if handle<=9 else 10,OUTPUT,ERR,0,22,10)
    run('integrated subscription',0x38268,7,13,2)
    run('integrated indication',0x37b66,7,4)
    return dict(counts)
