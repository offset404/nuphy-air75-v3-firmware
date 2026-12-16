"""Observer callbacks and central events on independent emulated RV32 CPUs.

Use synthetic legacy, directed, extended and periodic advertisements. Only the
allocator, scheduler, controller commands and radio I/O are service fixtures.
"""
from collections import Counter
from itertools import product
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

CONTROL,OBS,OPTIONS,LE=tuple(RAM+n for n in (0x323c,0x3260,0x6c78,0x6dd8))
SESSION,CACHE,SAVED,DATA,BATCH,ITEM,ARENA,REPORT=tuple(
    RAM+n for n in (0x5000,0x5100,0x5200,0x5400,0x5500,0x5600,0x5800,0x5c00))
ALLOC,FREE,NEW,SEND=RAM+0x13d6,RAM+0x149c,0x31d8c,0x31e3a
SOURCE=bytes([0x56,2,3,4,5,0xc0])

def gap_observer_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    actions={c:[] for c in cpus}
    counts=Counter()
    rng=Random(0x34cce)
    failure=0
    command_status=0
    def put(addr,data):
        for c in cpus: c.mem_write(addr,data)
    def write(addr,fmt,*args): put(addr,pack('<'+fmt,*args))
    def read(addr,n): return bytes(cpus[0].mem_read(addr,n))
    def word(addr): return unpack('<I',read(addr,4))[0]
    take,drop=0x31dd2,0x31d60
    services={take:1,drop:1,NEW:1,ALLOC:2,FREE:1,SEND:2,0x3faa8:7,0x3fba2:1,0x3b738:3,
              0x491ae:2,0x3fa9c:0,0x3fb46:4,0x3228e:3,0x324a6:2}
    def hook(c,pc,n,_):
        args=[c.reg_read(X0+i) for i in range(10,10+services[pc])]
        log=actions[c]
        result=0
        if pc==take: result=0 if any(event==take for event,_ in log) else BATCH
        elif pc in (ALLOC,NEW):
            index=sum(event==pc for event,_ in log)
            if pc==ALLOC:
                result=0 if failure==1 else ARENA+index*128
            elif failure!=3 and not (failure==2 and index==0):
                result=REPORT+index*128
        elif pc==SEND:
            size=next(a[0] for event,a in reversed(log) if event==NEW)
            args.append(bytes(c.mem_read(args[1],size)))
        elif pc==0x491ae:
            c.mem_write(args[1],pack('<H',{0x311:12,0x312:80}[args[0]]))
            args[1]='bound'
        elif pc==0x3b738: args[2]=bytes(c.mem_read(args[2],2))
        elif pc in (0x3fa9c,0x3fb46): result=command_status
        log.append((pc,tuple(args)))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in services: c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)

    def run(label,pc,*args):
        results=[]
        for c in cpus:
            actions[c].clear()
            try: results.append(invoke(c,pc,args,budget=30000))
            except Exception as err:
                raise RuntimeError((label,hex(c.reg_read(PC)),actions[c],args)) from err
        if pc in (0x34cce,0x34ed6,0x34f0e,0x35150,0x35680,0x356d8,0x35c68,0x3462a,0x344e8):
            check(results[0]==results[1],str((label,args,results,read(ITEM,28))))
        a,b=cpus
        if actions[a]!=actions[b]: raise AssertionError((label,args,actions[a],actions[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus)
        if x!=y:
            raise AssertionError((label,args,[(hex(RAM+0x2418+i),l,r)
                                 for i,(l,r) in enumerate(zip(x,y)) if l!=r][:12]))
        counts[label]+=1
        return results[0],actions[a]

    def setup(active=1,capacity=3,mode=0,duplicates=0,roles=10):
        put(SESSION,rng.randbytes(0x1000))
        put(CONTROL,bytes(36))
        write(LE,'9B',5,0,0xff,0,roles,6,0,7,0)
        write(SESSION,'BB',4,mode)
        write(OBS+8,'B3xII',capacity,SESSION if active else 0,CACHE if capacity else 0)
        write(OPTIONS+42,'HHH',duplicates,0xffba,0)
        write(OPTIONS+4,'H',100)
        write(RAM+0x6d03,'B',7)
        put(CACHE,pack('<B15x',255)*4)
        write(BATCH,'BBBBI',0x91,62,2,1,ITEM)
    def cached(index,kind,body):
        payload=SAVED+index*64
        write(CACHE+index*16,'BB6sII',kind,1,SOURCE,payload,payload+32)
        for addr in (payload,payload+32): put(addr,bytes([len(body)])+body)
    def legacy(addr,kind,body,rssi=-70):
        write(addr,'BB6sB31sb',kind,1,SOURCE,len(body),body,rssi)
    def extended(addr,kind,body,rssi=-70):
        write(addr,'BB6s',kind,1,SOURCE)
        write(addr+12,'b',rssi)
        write(addr+23,'BI',len(body),DATA)
        put(DATA,body)
    for roles,capacity,failure in product(range(16),(0,1,3),(0,1)):
        setup(roles=roles)
        run('reset',0x35bfe)
        check(read(RAM+0x6d20,20)==pack('<5I',0x356d8,0x35716,0x35826,0x35924,0x34e36),'table')
        run('central_register',0x35be8)
        run('observer_register',0x35c68,capacity)
        check(word(CONTROL+8)==(RAM+0x6d20 if roles&10 else 0),'observer callbacks')
        check(word(CONTROL+12)==(OBS if roles&8 else 0),'central callbacks')

    for present,task,handle,command_status in product((0,1),(4,5),(0xfffe,0xffff,0x151),(0,7)):
        setup()
        write(CONTROL,'I',SESSION if present else 0)
        run('cancel',0x34ed6,task,handle,19)
    for opcode,result,pending in product((3,12,0x200d,0x200e,0x2013,0x2019,0xfffe),(0,5),(0,1)):
        setup()
        write(CONTROL,'I',SESSION if pending else 0)
        write(ITEM,'BBBBHHHH',0x91,15,result,6,0x154,14,1,450)
        run('initiator',0x34cce,opcode,ITEM)
    for low,high,latency,timeout,policy in product((4,8,12,84),(9,80,100),(1,500),(10,500),(0,1)):
        setup()
        write(OPTIONS+46,'H',policy)
        write(ITEM,'HHBBHHHHH',0xa2,0x176,7,0x12,8,low,high,latency,timeout)
        run('signal',0x34cce,0xffff,ITEM)

    for enabled,failure,length in product((255,7),(0,3),(0,3,31,90)):
        setup()
        write(LE+7,'B',enabled)
        write(ITEM+10,'BxI',length,DATA)
        for address in (0,ITEM):
            run('periodic',0x34e36,address)
            run('sync',0x353b0,address)
            run('lost',0x3545e,address)

    fields=(b'',b'\x02\x01\x00',b'\x02\x01\x01',b'\x02\x01\x02',b'\x02\x01\x04',b'\x02\x09X')
    for is_ext,mode,kind,body,existing,duplicates in product((0,1),range(5),(0,1,3,4,11),fields,range(5),(0,1)):
        setup(capacity=3 if existing else 0,mode=mode,duplicates=duplicates)
        if existing in (2,3): cached(1,kind,body if existing==2 else b'other')
        if existing==4:
            for i in range(3):
                cached(i,3,b'other')
                write(CACHE+i*16+1,'B',2)
        (extended if is_ext else legacy)(ITEM,kind,body)
        failure=1 if existing==3 and duplicates else 0
        run('extended_filter' if is_ext else 'legacy_filter',0x35150 if is_ext else 0x34f0e,ITEM)
    for flags,rssi,failure in product(range(256),(-71,-70),(0,2)):
        setup(capacity=0)
        extended(ITEM,flags,fields[2],rssi)
        run('extended_flags',0x35924,BATCH)
    for handler,active,count,failure in product((0x35716,0x35826,0x35924),(0,1),(0,1,3),(0,3)):
        setup(active=active,capacity=0)
        for i in range(3):
            rssi=(-55,-71,-70)[i]
            if handler==0x35716: legacy(ITEM+i*41,i,fields[i],rssi)
            if handler==0x35826: write(ITEM+i*16+15,'b',rssi)
            if handler==0x35924: extended(ITEM+i*28,i,fields[2],rssi)
        write(BATCH+3,'B',count)
        run('batch',handler,BATCH)
        run('scan_stop',handler,0)
    for active,capacity,status,failure in product((0,1),(0,3),(0,7),(0,2,3)):
        setup(active,capacity)
        if capacity:
            cached(0,1,fields[3])
            cached(2,3,fields[1])
        run('summary',0x3555a,status)
        run('destroy',0x354b4,capacity,1)
    failure=0
    for active,status,command_status,ticks in product((0,1),(0,5),(0,7),(0,100)):
        for opcode in (0,0x200b,0x200c,0x2041,0x2042,0x2043):
            setup(active)
            write(OPTIONS+4,'H',ticks)
            write(DATA,'B',status)
            write(ITEM+8,'I',DATA)
            run('command',0x356d8,opcode,ITEM)
        setup(active)
        run('enable',0x35680,status)
    # Install the stock callback tables. This path includes the actual GAP
    # task loop, registered command and report handlers, cache and teardown.
    command_status=0
    def dispatch(expected_opcode=None,mask=0x8000):
        result,events=run('registered_dispatch',0x3462a,5,mask)
        check(result==0,'GAP task completion')
        if mask==0x8000: check((drop,(BATCH,)) in events,'incoming message release')
        if expected_opcode is not None:
            messages=[args[2] for event,args in events if event==SEND]
            check(len(messages)==1 and messages[0][2]==expected_opcode,
                  'unexpected observer message '+str(messages))
    for capacity in (0,3):
        setup(capacity=0)
        run('initialize',0x35bfe)
        run('attach',0x35be8)
        run('attach',0x35c68,capacity)
        write(OBS+12,'I',SESSION)
        write(LE+7,'B',7)
        write(DATA,'B',0)
        write(BATCH,'BBBBHHI',0x91,14,0,0,0x200b,0,DATA)
        dispatch()
        for subevent,opcode in ((2,13),(11,16),(13,18)):
            write(BATCH,'BBBBI',0x91,62,subevent,1,ITEM)
            if subevent==2: legacy(ITEM,0,fields[2])
            if subevent==11: write(ITEM+15,'b',-50)
            if subevent==13: extended(ITEM,2,fields[3])
            dispatch(opcode)
        write(BATCH,'BBBBHbbBBBxI',0x91,62,15,0,0x153,1,-30,0,0,3,DATA)
        dispatch(22)
        write(BATCH,'BBBBHHHH',0x91,62,3,0,0x173,24,2,500)
        dispatch(7)
        write(BATCH,'BBBBHH',0x91,62,12,0,0x173,0x0201)
        dispatch(17)
        write(BATCH,'BBBBH',0x91,15,4,0,0x2013)
        write(RAM+0x6d06,'H',0xffff)
        dispatch(7)
        dispatch(1,1)
        check(word(OBS+12)==0,'scan closed')
        for handle in (0xfffe,0xffff):
            write(CONTROL,'I',SESSION)
            result,_=run('registered_cancel',0x344e8,4,handle,19)
            check(result==0,'pending initiation cancelled')
    return dict(counts)
