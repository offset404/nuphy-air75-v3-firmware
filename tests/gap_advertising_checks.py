"""Host GAP advertising, local service and task transitions. Use synthetic
profiles, deterministic controller completions and independent RV32 CPUs."""
from collections import Counter
from itertools import product
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

ROUTE,ADV,VALUES,OPTIONS,GAP,LE=[RAM+x for x in (0x323c,0x3274,0x2e98,0x6c78,0x6d00,0x6dd8)]
HOST,BLOCK,SESSION,INPUT,OUTPUT,DATA,PARAM,COMMAND,ATTR,UUID,SIZE,EVENT,HOOK=[RAM+x for x in
    (0x4000,0x4100,0x4400,0x4600,0x4900,0x4c00,0x4f00,0x5000,0x5100,0x5200,0x5300,0x5400,0x7200)]
ALLOC,FREE,NEW,SEND=RAM+0x13d6,RAM+0x149c,0x31d8c,0x31e3a

def gap_advertising_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    trace={c:[] for c in cpus}
    rng=Random(0x35d04)
    counts=Counter()
    def put(a,b):
        for c in cpus: c.mem_write(a,b)
    def write(a,f,*values): put(a,pack('<'+f,*values))
    def read(a,n): return bytes(cpus[0].mem_read(a,n))
    def word(a): return unpack('<I',read(a,4))[0]
    failure=result=privacy=mode=0
    integrated=False
    services={ALLOC:2,FREE:1,NEW:1,SEND:2,0x3228e:3,0x3244e:3,0x324a6:2,0x47a28:2,0x491ae:2,
              0x3fae8:17,0x3fb36:5,0x3fb2e:5,0x3fb32:5,0x3fb3e:4,0x3fb42:2,0x3fb4e:2,
              0x3fb3a:4,0x3fa98:1,0x3fa94:1,0x3c7cc:2,0x3b6e6:3,0x3b722:3,0x3fa8c:0,
              0x39654:4,0x33472:2,0x46d8c:3,HOOK:2}
    def hook(c,pc,width,_):
        args=[c.reg_read(X0+10+i) for i in range(min(8,services[pc]))]
        def data(a,n): return bytes(c.mem_read(a,n))
        status=result
        if pc==ALLOC: status=0 if failure else BLOCK
        elif pc==NEW: status=0 if failure else EVENT
        elif pc==SEND:
            n=next(v[0] for p,v in reversed(trace[c]) if p==NEW)
            args.append(data(args[1],n))
        elif pc==0x47a28:
            c.mem_write(args[1],bytes([privacy]))
            args[1]='privacy'
        elif pc==0x491ae:
            c.mem_write(args[1],pack('<I',mode) if args[0]==0x30d else b'\x02')
            args[1]='option'
        elif pc==0x3fae8:
            args.extend(unpack('<9I',data(c.reg_read(X0+2),36)))
            args[7]=data(args[7],6)
            trace[c].append((pc,tuple(args)))
            if integrated: return
            c.reg_write(X0+10,status)
            c.reg_write(PC,c.reg_read(X0+1))
            return
        elif pc==0x3fb36:
            args[2:]=[data(p,n) if p else None for p,n in zip(args[2:],(1,2,1))]
        elif pc==0x46d8c: args[2]=data(args[2],args[1])
        elif pc==0x3b6e6: args[2]=data(args[2],2)
        elif pc in (0x3c7cc,0x33472):
            i=int(pc==0x3c7cc)
            c.mem_write(args[i],bytes(range(1,7)))
            args[i]='random'
        trace[c].append((pc,tuple(args)))
        c.reg_write(X0+10,status)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        c.mem_write(HOOK,pack('<H',0x8082))
        for pc in services: c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)

    def run(label,pc,*args):
        values=[]
        for c in cpus:
            trace[c].clear()
            try: values.append(invoke(c,pc,args,budget=100000))
            except Exception as err: raise RuntimeError((label,hex(c.reg_read(PC)),args,trace[c])) from err
        a,b=cpus
        if pc not in (0x35d04,0x35f9e,0x36202,0x367ee,0x3681c,0x36888,0x36cb8,0x36fd8):
            check(values[0]==values[1],str((label,args,values,trace[a])))
        if trace[a]!=trace[b]: raise AssertionError((label,args,trace[a],trace[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7100-0x2418) for c in cpus)
        if x!=y:
            raise AssertionError((label,args,[(hex(i+RAM+0x2418),l,r) for i,(l,r)
                                              in enumerate(zip(x,y)) if l!=r][:8]))
        counts[label]+=1
        return values[0],trace[a]

    def setup(active=1,role=4,state=1):
        put(HOST,rng.randbytes(0x1600))
        put(ROUTE,bytes(36))
        write(ROUTE+4,'I',SESSION if active else 0)
        put(ADV,bytes(24))
        write(ADV,'BB',254,6)
        write(SESSION,'BB',6,state)
        write(LE,'9B',5,0,0,0,role,7,8,9,0)
        put(OPTIONS,rng.randbytes(136))
        write(OPTIONS+6,'HH',80,160)
        write(OPTIONS+34,'H',60)
        write(GAP,'4BBxHI',3,8,1,6,0,0xffff,0)
        write(GAP+12,'I',DATA)
        write(PARAM,'IH',PARAM+8,3)
        put(PARAM+8,bytes((2,1,1)))
        write(COMMAND+8,'I',INPUT)

    for selected in range(256):
        setup(0)
        write(INPUT,'BB6sBB',selected,2,b'123456',7,0)
        run('mode',0x36028,5,INPUT)
    for active,roles,result,failure,privacy,kind in product((0,1),(0,1,4,8),(0,7),(0,1),(0,1),(0,3)):
        setup(active,roles)
        write(GAP+2,'B',kind)
        write(INPUT,'B',3)
        run('start',0x36028,5,INPUT)
        run('refresh',0x35da8)
        run('stop',0x3619c,5)
        run('discard',0x35d04)
    for active,state,changing,seconds,failure in product((0,1),range(4),(0,1),(0,1,59,60,61,120),(0,1)):
        for action in (0,1,2):
            setup(active,4,state)
            write(GAP+4,'B',changing)
            write(ADV+4,'H',seconds)
            run('action',0x36202,action,INPUT)
        setup(active,4,state)
        write(GAP+4,'B',changing)
        write(ADV+12,'I',PARAM)
        write(OPTIONS,'HH',23,seconds)
        run('enabled',0x368d8,0)
        run('started',0x36888,1)
    for opcode,override,status,mode in product(range(0x2004,0x2054),(254,255,5),(0,7),(0,16)):
        setup()
        write(ADV,'B',override)
        write(ADV+2,'B',int(mode!=0))
        write(ADV+6,'B',int(mode!=0))
        write(COMMAND+4,'H',opcode)
        write(INPUT,'B',status)
        failure=opcode&1
        run('completion',0x36a5c,COMMAND)
        run('status',0x35f9e,1,status)
    for pc,active,roles,failure,prior,size in product((0x36372,0x36474,0x36576),(0,1),(0,4),(0,1),(0,PARAM),(0,1,31,32,459,460,461)):
        setup(active,roles)
        write(ADV+12,'III',prior,prior,prior)
        mode=0 if pc==0x36576 and not prior and not size else 16
        run('payload',pc,size,INPUT)
        for target in (0x3663c,0x36662,0x36696,0x3631a): run('readback',target,OUTPUT)
    for kind,ready,privacy,result,data in product(range(5),(0,3),(0,1),(0,3),(None,bytes(6),b'\xff'*6,bytes(range(6)))):
        setup()
        write(GAP,'B',ready)
        if data is not None: put(INPUT,data)
        run('identity',0x366ca,kind,INPUT if data is not None else 0)
    for opcode,status,match in product((3,12,0x2013,0xffff,99),(0,12,17,26),(0,1)):
        setup()
        write(GAP+6,'H',0x124 if match else 0x333)
        write(INPUT,'BBBBHHHH',0,0,status,status,0x124,34,2,440)
        if opcode==0xffff: write(INPUT+5,'B',18)
        run('link',0x35ece,opcode,INPUT)
    for role,result in product(range(16),(0,2)):
        setup(role=role)
        run('init',0x3681c)
        run('attach',0x367ee)
        run('attach',0x36c8a)
        run('gap_init',0x37276,5,role,2,INPUT,DATA,OUTPUT)
    for bits in range(256):
        put(INPUT,rng.randbytes(2))
        run('permissions',0x36cb8,bits,INPUT,INPUT+1)
    for field,size,failure in product(range(12),(0,1,2,8,248,249),(0,1)):
        setup()
        put(RAM+0x2c9c,rng.randbytes(156))
        run('attributes',0x36fd8)
        run('configure',0x37134,field,size,INPUT)
        run('register',0x3724a,field)
        run('register',0x3724a,1)
    for typ,offset,size in product((0x2a00,0x2a01,0x2a02,0x2a03,0x2a04,0x2aa6,0x2b88,0,0xffff),
                                    (0,1,4,5,12),(0,1,2,6,8,20)):
        setup()
        write(ADV+26,'BBI',12,1,PARAM)
        write(PARAM,'I',HOOK)
        write(ATTR,'IIII',2,UUID,0,DATA)
        write(UUID,'H',typ)
        put(DATA,b'Air7\0')
        write(INPUT,'B',int(offset!=0))
        run('read',0x36d20,16,ATTR,OUTPUT,SIZE,offset,size)
        run('write',0x36e76,16,ATTR,INPUT,size,offset)

    # Follow mode 3 into the real HCI command and the resulting advertiser
    # record. Vary the seven bytes left unspecified in the caller's fallback.
    failure=result=privacy=0
    integrated=True
    for typ,peer in product((0,1,2,3,255),(bytes(6),bytes(range(6)),b'\xff'*6)):
        setup(0)
        put(HOST,bytes(200))
        write(HOST+8,'B',1)
        write(RAM+0x6efc,'II',HOST,HOST)
        write(OPTIONS+50,'HHHH',127,1,1,0)
        write(INPUT,'BB6sBB',3,typ,peer,7,0)
        code,calls=run('controller_mode3',0x36028,6,INPUT)
        check(code==0 and calls[-1][0]==0x46d8c,'extended command')
        check(read(HOST+14,1)==b'\x02','mode 3 controller type')
        check(read(HOST+60,1)==bytes([int(any(peer) or typ in (1,3))]),'peer state')
    return dict(counts)
