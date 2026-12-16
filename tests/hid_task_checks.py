"""Compare actual HID task, ring operations and callbacks on two simulated CPUs."""
from pcmap import fixture as stub_pc
from pcmap import fixture
from collections import Counter
from struct import pack, unpack
from itertools import product
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

STATE, QUEUE = RAM+0x3140, RAM+0x58dc
MESSAGE, CLIENT, OPTIONS, EVENT = (RAM+x for x in (0x5000,0x5100,0x5200,0x5300))
REPORTS, ATTRIBUTE, DATA = (RAM+x for x in (0x5400,0x5500,0x5600))
READY, NOTICE, PASSCODE, ROLE = map(stub_pc,(0x2d510,0x2d61e,0x2d512,0x2d9a6))
ROUTE, STEP, TASK, CHANGE, INIT = 0x2e90a,0x2d620,0x2d732,0x2d840,0x2d9d4
SUBMIT, PRINT, GET, LOOKUP = 0x2db56,0x2951c,0x47a28,0x38076

def hid_task_diff(before, after, init, invoke):
    cores = [init(b) for b in (before,after)]
    traces = {cpu:[] for cpu in cores}
    counts = Counter()
    # Use real queue_front, queue_pop, queue_size, queue reset and byte copy.
    # Only task, link and GAP/GATT services outside the module are fixtures.
    arity = {SUBMIT:4, PRINT:3, GET:2, LOOKUP:2, READY:1, NOTICE:4, PASSCODE:4, ROLE:2,
             0x2efde:1,0x2ab06:1,0x2e99e:0,0x47e4e:3,0x3228e:3,0x3211a:2,
             0x31dd2:1,0x31d60:1,0x4900a:3,0x492aa:3,0x2d2b0:2,0x2f040:2,
             0x39702:2,0x34576:2,0x2ef34:1,0x2e994:1,0x327a8:1,0x480b8:3,
             0x3724a:1,0x396d0:1,0x2d4e8:0,0x2d1a0:0,0x2efa8:0,0x2d1d0:1,
             0x2efd8:1,0x2e986:2}
    CONFIG,ALLOCATE,NOTIFY,FREE = 0x37a20,0x375c6,0x387ee,0x37742
    ENQUEUE,STOP,TX = 0x2da88,0x2dca0,RAM+0x5700
    arity.update({CONFIG:2,ALLOCATE:5,NOTIFY:3,FREE:2,0x49560:1,0x491ae:2})
    fixture = {}
    def hook(cpu,addr,n,_):
        args = [cpu.reg_read(X0+10+i) for i in range(arity[addr])]
        result=0
        if addr == SUBMIT:
            args[3]=bytes(cpu.mem_read(args[3],args[2]))
            if fixture['real']:
                traces[cpu].append((addr,*args))
                return
            result=fixture['status']
        elif addr==CONFIG: result=fixture['config']
        elif addr==ALLOCATE: result=TX if fixture['allocate'] else 0
        elif addr in (NOTIFY,FREE):
            index=1 if addr==NOTIFY else 0
            handle,size,data=unpack('<HHI',cpu.mem_read(args[index],8))
            args[index]=(handle,size,data,bytes(cpu.mem_read(data,size)))
            result=fixture['status']
        elif addr==0x491ae:
            cpu.mem_write(args[1],bytes([fixture['advertising']]))
            args[1]='enabled'
        elif addr == PRINT:
            args=args[:{0x58144:2,0x58128:3,0x5810c:1,0x58120:2,0x572b4:1}[args[0]]]
        elif addr == GET:
            value = {0x407:pack('<I',987654),0x415:bytes([fixture['bonded']])}[args[0]]
            cpu.mem_write(args[1],value)
            args[1]=value
        elif addr == LOOKUP:
            cpu.mem_write(args[1],pack('<H',0x1234))
            args[1]='group_end'
            result=ATTRIBUTE if args[0]==22 else 0
        elif addr in (0x480b8,0x492aa):
            args[2]=bytes(cpu.mem_read(args[2],args[1]))
        elif addr==0x3228e: result=0x16
        elif addr==0x31dd2: result=fixture['message']
        elif addr==0x327a8: result=fixture['task']
        # Snapshot task state at callback entry as well as at final return.
        traces[cpu].append((addr,*args,bytes(cpu.mem_read(STATE,44))))
        cpu.reg_write(X0+10,result & 0xffffffff)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    for c in cores:
        for a in arity: c.hook_add(UC_HOOK_CODE,hook,begin=a,end=a)

    def compare(name,entry,args=(),*,status=0,deferred=0,ready=1,depth=0,retries=0,
                route=0,payload=b'\x04\x88\xf0',message=None,bonded=0,flags=0,
                handle=0x221,role=4,client=0,pair=0,task=3,count=3,real=False,config=1,
                allocate=True,advertising=0,protocol=0,lookup=22):
        fixture.update(real=real,config=config,allocate=allocate,advertising=advertising)
        fixture.update(status=status,message=MESSAGE if message else 0,bonded=bonded,task=task)
        outputs=[]
        for c in cores:
            traces[c].clear()
            def store(addr,fmt,*values): c.mem_write(addr,pack('<'+fmt,*values))
            store(STATE,'HBBIBBHIIIIIIB3xI',handle,ready,0,role,count,task,0,deferred,
                  READY if client==2 else 0,NOTICE if client==2 else 0,CLIENT if client else 0,
                  OPTIONS,REPORTS,pair,0x12345)
            store(CLIENT+8,'II',PASSCODE if client==2 else 0,ROLE if client==2 else 0)
            store(OPTIONS+4,'B',flags)
            store(EVENT+10,'H',0xd987)
            store(ATTRIBUTE+12,'I',0x20005234)
            for i,k in enumerate((0,22,33)): store(REPORTS+i*8+2,'H',k)
            store(RAM+0x2e53,'B',protocol)
            if real:
                for i,value in enumerate((1,6,2)):
                    store(REPORTS+i*8,'HHBBBB',0x40+i,lookup,value,1,0,0)
            c.mem_write(TX,b'\xaa'*64)
            c.mem_write(MESSAGE,(message or b'').ljust(20,b'\0'))
            c.mem_write(DATA,payload.ljust(32,b'\0'))
            c.mem_write(QUEUE,b'\xa5'*4408)
            # Near the end of the ring, a second item wraps to position zero.
            store(QUEUE,'II',99,(99+depth)%100)
            for index in (99,0,1):
                store(QUEUE+8+index*44,'IH28sBBII',123,len(payload),payload,0,retries,0,route)
            result=invoke(c,entry,args,budget=300000)
            outputs.append((result if entry in (TASK,ROUTE,SUBMIT,STEP,ENQUEUE,0x2ced2) else None,tuple(traces[c]),
                            bytes(c.mem_read(RAM+0x2418,0x4be8))))
        x,y=outputs
        if x!=y:
            raise ValueError((name,hex(entry),args,fixture,x[0],y[0],len(x[1]),len(y[1]),
              [(a,b) for a,b in zip(x[1],y[1]) if a!=b][:2],
              [(hex(RAM+0x2418+i),a,b) for i,(a,b) in enumerate(zip(x[2],y[2])) if a!=b][:10]))
        counts[name]+=1

    for task in (0,5,255): compare('init',INIT,task=task)
    for client in (0,1,2):
        compare('callbacks',0x2d9b2,(READY,NOTICE,7,8),client=client)
        compare('callbacks',0x2d500,(9,10,11,12),client=client)
        compare('callbacks',0x2d5e4,(DATA,0x445,2,3),client=client)
        for deferred in (0,0x123): compare('callbacks',0x2d51e,(5,),client=client,deferred=deferred,ready=0)
    for event,status in product(range(5),(0,1,4,0x101)):
        compare('pairing',0x2d5a4,(0x300,event,status),ready=0)
    for route,payload in product((0,1,2,3),(b'\x02\x10\x99',b'\x07\x88\xff',b'\x08',b'')):
        if route==2 and not payload: continue
        compare('route',ROUTE,(route,DATA,len(payload)),route=route,payload=payload,status=22)
    for ready,deferred in ((0,0),(0,3),(1,0)):
        for depth,retries,status in product((0,1,2,99),(0,9,10,255),(0,0x16,2,-1)):
            compare('queue',STEP,ready=ready,deferred=deferred,depth=depth,retries=retries,status=status)
    for mask,msg in product((0,1,2,4,5,0x8000,0x8005,0x18005),
            (None,b'\x01',b'\xd0\0\x08',b'\xd0\0\x11\0\0\0\x81\xff',
             b'\xd0\0\x19\0\0\x01\x02\x83\x94\xfe\x77')):
        compare('scheduler',TASK,(8,mask),message=msg,depth=2)
    for client,old,new in product((0,1,2),(0,4),(0,4,5)):
        compare('role',CHANGE,(new,EVENT),role=old,client=client)
    for bonded,flags,pair,handle,count in product((0,1),(0,2),(0,4),(1,0xfffe),(0,3)):
        compare('disconnect',CHANGE,(1,EVENT),role=4,client=2,bonded=bonded,
                flags=flags,pair=pair,handle=handle,count=count)
    # Exercise the full service path, with only the lower GATT calls modeled.
    for role,bonded,ready in product((0,2,4),(0,1),(0,1)):
        compare('link',SUBMIT,(1,1,3,DATA),role=role,bonded=bonded,ready=ready,real=True)
    for config,allocate,status in product((0,1,2,3),(False,True),(0,0x16,0x20)):
        compare('notify',SUBMIT,(1,1,3,DATA),real=True,config=config,allocate=allocate,status=status)
    for rid,rtype,protocol,lookup in product((1,2,6,9),(1,2),(0,1),(22,33)):
        compare('report_map',SUBMIT,(rid,rtype,3,DATA),real=True,protocol=protocol,lookup=lookup)
    for depth,route,status in product((0,1,2,99),(0,1,2),(0,0x16,1)):
        compare('enqueue',ENQUEUE,(route,DATA,3),real=True,depth=depth,status=status,
                payload=b'\x02\x81\xf4',route=route)
    for size,ready,deferred in product((0,3,28,29),(0,1),(0,1)):
        compare('enqueue',ENQUEUE,(0,DATA,size),ready=ready,deferred=deferred,real=True)
    for enabled,ready,role in product((0,1,2),(0,1),(0,4)):
        compare('stop',STOP,real=True,advertising=enabled,depth=2,ready=ready,role=role,status=22)
    for route,ready,deferred,status,depth in product((0,1,2),(0,1),(0,1),(0,0x16,1),(0,1,99)):
        compare('stripped',0x2ced2,(route,DATA,3),real=True,ready=ready,deferred=deferred,
                depth=depth,route=route,status=status,payload=b'\x02\x81\xf4')
    return dict(counts)
