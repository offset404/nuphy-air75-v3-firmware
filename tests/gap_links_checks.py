"""Differential GAP link and lifecycle checks using synthetic peers only.

The peer table, auth assembly/release and role selection run on both CPUs.
Mock the controller, scheduler, allocation and application callbacks to
exercise failure paths. Inspect complete message bodies, even padding.
"""
from collections import Counter
from itertools import product
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

ROUTE,OPTIONS,GAP,LE=tuple(RAM+x for x in (0x323c,0x6c78,0x6d00,0x6dd8))
PEER,AUTH,KEY,SIGN,ID,REMOTE,INPUT,REPORT,HOOKS,ARENA=tuple(
    RAM+x for x in (0x5000,0x5100,0x5200,0x5240,0x5280,0x52c0,0x5300,0x5400,0x5500,0x5600))
CANCEL,INITIATOR,PERIPHERAL,ROTATE,CHANGE=tuple(RAM+x for x in range(0x7010,0x7060,0x10))
ALLOC,FREE,NEW,SEND=RAM+0x13d6,RAM+0x149c,0x31d8c,0x31e3a
PAIR,RESPOND,ENCRYPT,KEY_INPUT,PACKET=0x3ca4c,0x3c104,0x3c17c,0x3c906,0x3c070
ISSUE=0x3fa6c
HANDLE=0x173

def gap_links_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    counts=Counter()
    traces={c:[] for c in cpus}
    reserve={c:0 for c in cpus}
    rng=Random(0x337b4)
    take,drop,create=0x31dd2,0x31d60,0x3bb9a
    pending={c:[] for c in cpus}
    observer=RAM+0x7100
    ad_done,ad_state=RAM+0x7180,RAM+0x7190
    callbacks_extra={observer:2,ad_done:1,ad_state:2,
                     **{observer+4*i:1 for i in range(1,5)}}
    services={
        **callbacks_extra,take:1,drop:1,create:8,0x3fa90:0,0x3a1d6:2,0x491ae:2,
        0x3facc:2,0x3fac8:7,0x353b0:1,0x3545e:1,0x3555a:1,0x3c7cc:2,0x3228e:3,
        ALLOC:2,FREE:1,NEW:1,SEND:2,0x3211a:2,0x3fa94:1,
        CANCEL:3,INITIATOR:2,PERIPHERAL:2,ROTATE:0,CHANGE:4,
        0x3be16:1,0x3b9ea:1,ISSUE:2,PAIR:4,RESPOND:2,ENCRYPT:5,KEY_INPUT:2,PACKET:4,
        0x3fadc:1,0x3fa74:1,0x3fa78:1,0x3681c:0,0x35bfe:0,0x49154:0,
    }
    def read(addr,size): return bytes(cpus[0].mem_read(addr,size))
    def put(addr,data):
        for c in cpus: c.mem_write(addr,data)
    def write(addr,fmt,*values): put(addr,pack('<'+fmt,*values))
    def word(addr): return unpack('<I',read(addr,4))[0]
    failure=0
    result=0
    cancel=0
    retire=False
    def hook(c,pc,size,_):
        args=[c.reg_read(X0+10+i) for i in range(services[pc])]
        status=result
        if pc==take: status=pending[c].pop(0) if pending[c] else 0
        elif pc==create:
            args.extend(unpack('<II',c.mem_read(c.reg_read(X0+2),8)))
        elif pc==0x491ae:
            c.mem_write(args[1],pack('<H',{0x311:12,0x312:80}[args[0]]))
            args[1]='interval'
        elif pc==0x3c7cc:
            c.mem_write(args[1],bytes(range(6)))
            args[1]='address'
        elif pc==NEW: status=0 if failure==-1 else REPORT
        elif pc==ALLOC:
            reserve[c]+=1
            status=0 if failure==reserve[c] else ARENA+reserve[c]*64
        elif pc==KEY_INPUT:
            args[0]=bytes(c.mem_read(args[0],16))
        elif pc==PACKET:
            args[2]=bytes(c.mem_read(args[2],1))
        elif pc==SEND:
            args.append(bytes(c.mem_read(args[1],128)))
        elif pc==CANCEL: status=cancel
        elif pc==0x3b9ea and retire: c.mem_write(PEER+2,b'\xff\xff')
        traces[c].append((pc,tuple(args)))
        c.reg_write(X0+10,status)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        # invoke() initializes SP immediately above SRAM. The extra page
        # provides argument slots 8 and 9 for the 10-argument GAP message.
        c.mem_map(RAM+0x8000,4096)
        for pc in (CANCEL,INITIATOR,PERIPHERAL,ROTATE,CHANGE,*callbacks_extra): c.mem_write(pc,pack("<H",0x8082))
        for pc in services: c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)

    def run(label,pc,*args):
        if len(args)>8: write(RAM+0x8000,'II',*args[8:])
        values=[]
        for c in cpus:
            reserve[c]=0
            traces[c].clear()
            try: values.append(invoke(c,pc,args[:8],budget=30000))
            except Exception as err: raise RuntimeError((label,hex(c.reg_read(PC)),traces[c],args)) from err
        if pc in (0x3462a,0x337dc,0x33dae,0x33ea2,0x33f80,0x3404a,0x34406,0x34450,0x344e8,0x34576):
            check(values[0]==values[1],str((label,args,values)))
        a,b=cpus
        if traces[a]!=traces[b]:
            raise AssertionError((label,args,traces[a],traces[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus)
        if x!=y:
            raise AssertionError((label,args,[(hex(RAM+0x2418+i),l,r)
                                 for i,(l,r) in enumerate(zip(x,y)) if l!=r][:12]))
        counts[label]+=1
        return values[0],traces[a]

    def setup(role=4,task=5,override=0,callbacks=2,extra=0,old_key=False,roles=12):
        put(PEER,rng.randbytes(0x800))
        write(RAM+0x32d8,'I',PEER)
        write(LE,'9B',6,0,0,0,roles,7,0,0,int(role!=0))
        write(PEER,'BBHBB6sB',task,0,HANDLE,rng.randrange(256),2,bytes(range(6)),role)
        write(PEER+44,'IIII',REMOTE if old_key else 0,0,0,AUTH if extra else 0)
        write(AUTH+32,'III',KEY if extra&1 else 0,ID if extra&2 else 0,SIGN if extra&4 else 0)
        write(INPUT,'H',HANDLE)
        write(GAP+20,'I',INPUT+48)
        write(GAP+3,'B',task)
        write(OPTIONS+48,'H',override)
        put(ROUTE,bytes(36))
        write(ROUTE+12,'III',*((HOOKS+i if callbacks else 0) for i in (0,16,32)))
        write(RAM+0x3358,'I',HOOKS+48)
        for offset,callback in ((0,CANCEL),(4,INITIATOR),(24,ROTATE),(32,PERIPHERAL),(56,CHANGE)):
            write(HOOKS+offset,'I',callback if callbacks==2 else 0)

    for task,initial in product((5,255),(0,1,0x12345678,0xffffffff)):
        setup(task=task)
        write(INPUT+48,'I',initial)
        _,trace=run('sign_count',0x337b4)
        check(word(INPUT+48)==(initial+1)&0xffffffff and bool(trace)==(task!=255),'counter wrap')
    for role,callbacks,code in product((0,4,8),range(3),(0,0xffff,0x123)):
        setup(role,callbacks=callbacks)
        result=0x43
        status,trace=run('dispatch',0x337dc,HANDLE,code,INPUT)
        check(status==(result if callbacks==2 else 1),'dispatch status')
        if trace: check(trace[0][0]==(PERIPHERAL if role==4 else INITIATOR),'callback choice')
    for role,request,retire,result,match in product((0,4,8),(0,5,7,255),(0,1),(0,3),(0,1)):
        setup(role,extra=7)
        write(INPUT,'BBBBHB',0,0,0x83,0,HANDLE,0x13)
        write(ROUTE+32,'BB',request,0x16)
        write(GAP+6,'H',HANDLE if match else 5)
        run('disconnected',0x33824,INPUT)
    retire=False
    for role,callbacks,handle,task,cancel,result in product(
            (0,4,8),range(3),(HANDLE,0xfffe,0xffff),(5,6),(0,1),(0,2)):
        setup(role,callbacks=callbacks)
        run('disconnect',0x344e8,task,handle,0x13)
    for role,override,failure,status,callbacks in product(
            (0,4,8),(0,6,0x100),(-1,0),(0,2),(1,2)):
        setup(role,override=override,callbacks=callbacks)
        run('pairing_request',0x33a62,status,HANDLE,3,1,5,16,0x12345678)
        run('security_request',0x33af8,4,HANDLE,INPUT,6)
        run('parameters',0x33be8,status,HANDLE,0x123,0x333,0x456)
        run('passkey_prompt',0x34238,HANDLE,role+status+callbacks)
        run('pairing_inputs',0x342c6,HANDLE,KEY,SIGN)
        run('sign_notify',0x3438c,HANDLE,0x1234abcd)
        for address in (0,INPUT):
            run('connection',0x33cf2,status,6,2,address,HANDLE,role,0x20,0x333,0x444,0x55)
            if not failure:
                check(read(REPORT+14,7)==pack('<HHHB',0x20,0x333,0x444,0x55),'stack args')
    for task,kind,callbacks,result,failure in product((5,255),range(5),range(3),(0,1),(-1,0)):
        setup(task=task,callbacks=callbacks)
        write(GAP+2,'B',kind)
        run('gap_ready',0x33b60,result)
        run('address',0x33dae,INPUT)
        _,trace=run('address_notice',0x33dec,result)
        check(any(pc==ROTATE for pc,_ in trace)==(kind==3 and callbacks==2),'rotation callback')
    for role,roles,extra,failure,response,result,request in product(
            (0,4,8),(1,2,4,12),(0,7),(0,1),(0,REMOTE),(0,4),(0,INPUT)):
        setup(role,roles=roles,extra=extra)
        run('authentication',0x33ea2,request,response)
    for role,roles,old_key,failure,authenticated,activate,result,key in product(
            (0,4,8),(1,2,4,12),(0,1),(0,1),(0,1),(0,1),(0,4),(0,KEY)):
        setup(role,roles=roles,old_key=old_key)
        run('bond',0x33f80,HANDLE,authenticated,key,activate)
        run('sign_info',0x34450,HANDLE,authenticated,key)
    for role,extra,result in product((0,4,8),(0,7),(0,7)):
        setup(role,extra=extra)
        run('security_packet',0x34406,HANDLE,5)
        for value in (0,1,255,256,65535,65536,999999,1000000,0xffffffff):
            _,trace=run('passkey',0x3404a,value,HANDLE)
            if role and value<1000000:
                check(trace[0][1][0]==value.to_bytes(16,'little'),'passkey packing')
    for role,extra,remote,failure in product((0,4,8),range(9),(0,REMOTE),(-1,0)):
        setup(role,extra=extra)
        run('auth_notice',0x338ce,0,HANDLE,4,remote)
    for mask,use_remote,extra,status,failure in product(range(16),(0,1),(0,7,8),(0,6),(-1,0,1,2,3,4)):
        setup(extra=extra,old_key=True)
        data=[p if mask&(1<<i) else 0 for i,p in enumerate((KEY,REMOTE,ID,SIGN))]
        run('auth_complete',0x340ac,status,use_remote,HANDLE,mask,*data)
        check(word(PEER+56)==(AUTH if extra and failure==-1 else 0),'auth ownership')
    for pending_ptr in (0,INPUT):
        write(ROUTE,'I',pending_ptr)
        run('pending',0x3436c)
    for index,value in product(range(256),(0,1,0xff,0x1234,0xfffe,0xffff)):
        code,_=run('configure',0x34576,index,value)
        check(code==(0 if index<=66 and value<0xffff else 2),'parameter bounds')
    for task in (0,3,7,0xfe,0xff):
        put(ROUTE,rng.randbytes(36))
        put(GAP,rng.randbytes(32))
        run('reset',0x345e2,task)
        check(read(LE,1)==bytes([task]) and read(GAP+2,3)==b'\0\xff\0','reset flags')
    # Controller -> GAP task. Emulate message arrival and trace whether
    # ownership is transferred to the app, forwarded, or released locally.
    def prepare(callbacks,owner=5):
        setup(4,callbacks=callbacks)
        put(GAP,bytes(32))
        write(GAP+2,'BB',3,5)
        write(GAP+6,'H',0xffff)
        write(GAP+12,'I',KEY)
        write(LE+2,'B',owner)
        write(ROUTE+8,'I',HOOKS+64 if callbacks else 0)
        write(HOOKS+16,'II',ad_done if callbacks==2 else 0,ad_state if callbacks==2 else 0)
        for i in range(5): write(HOOKS+64+4*i,'I',observer+4*i if callbacks==2 else 0)
    def pump(label,*messages,mask=0x8007):
        for c in cpus: pending[c]=list(messages)
        remaining,trace=run(label,0x3462a,6,mask)
        priority=next((bit for bit in (0x8000,1,2,4) if bit&mask),0)
        check(remaining==(mask^priority if priority else 0),'GAP task priority')
        for msg in messages:
            done=sum((pc==drop and args[0]==msg) or (pc==SEND and args[1]==msg) for pc,args in trace)
            check(done==1,'message has exactly one owner')
        return trace
    failure=0
    for callbacks,active,period,mask in product(range(3),(0,1),(0,900),range(16)):
        prepare(callbacks)
        write(OPTIONS+34,'H',period)
        write(ROUTE+4,'I',active)
        pump('task_bits',mask=mask)
    for callbacks,result,owner in product(range(3),(0,1),(5,255)):
        prepare(callbacks,owner)
        for event in (5,6,14,15,62):
            write(INPUT,'BBBBHHI',0x91,event,3,0,HANDLE,0,KEY)
            pump('hci_event',INPUT)
        for kind in (0xa2,0x92):
            write(INPUT,'BBH',kind,0,HANDLE)
            pump('link_event',INPUT)
        for opcode in (0x1009,*range(0x2000,0x2054)):
            write(INPUT,'BBBBHHI',0x91,14,0,0,opcode,0,KEY)
            write(KEY,'B',result)
            pump('hci_completion',INPUT)
        for opcode,handle in product((0x200d,0x2019,0x2013,0x3333),(0xffff,HANDLE)):
            write(INPUT,'BBBBHHI',0x91,15,0,0,opcode,0,KEY)
            write(GAP+6,'H',handle)
            pump('hci_status',INPUT)
        for event in range(28):
            if event in (1,10): continue
            write(INPUT,'BBBBHHHHH',0x91,62,event,0,HANDLE,4,96,1,400)
            pump('le_report',INPUT)
    for minimum,maximum in product((8,12,48,80,81),(10,12,48,80,92)):
        prepare(2)
        write(INPUT,'BBBBHHHHH',0x91,62,6,0,HANDLE,minimum,maximum,3,400)
        pump('le_intervals',INPUT)
    for event,role,kind,status,waiting,result,callbacks in product(
            (1,10),(0,1),range(4),(0,8,0x31),(0,5),(0,1),(0,2)):
        prepare(callbacks)
        write(ROUTE,'I',KEY if waiting else 0)
        write(KEY,'B',7)
        write(ROUTE+32,'BB',waiting,0x13)
        write(INPUT,'BBBBHBB',0x91,62,event,status,HANDLE,role,kind)
        write(INPUT+(14 if event==1 else 26),'HHHB',40,1,300,10)
        pump('le_connect',INPUT)
    for address_status,buffer_status in product((0,1),(0,1)):
        prepare(2)
        write(GAP,'B',1)
        write(INPUT,'BBBBHHI',0x91,14,0,0,0x1009,0,KEY)
        write(INPUT+48,'BBBBHHI',0x91,14,0,0,0x2002,0,SIGN)
        write(KEY,'B6s',address_status,bytes(range(6)))
        write(SIGN,'BHB',buffer_status,0x123,7)
        pump('boot_sequence',INPUT,INPUT+48)
        check(read(GAP,1)==bytes([0 if address_status or buffer_status else 3]),'GAP state')
    return dict(counts)
