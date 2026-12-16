"""BLE peripheral / HID profile differential tests in two isolated RV32 instances.

Run callback chains through their real table addresses. The host supplies only
GAP, GATT registration, scheduler, link state, TX and storage service fixtures.
"""
from collections import Counter
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

WRITE, INTERVALS, RESPONSE, PROFILE = 0x2de9c,0x2e066,0x2e0fe,0x2e1aa
ROLE, MODE, BEGIN, RESET = 0x2e21e,0x2e6a8,0x2e758,0x2e99e
UPDATE, EVENTS, STOP, REGISTER = 0x2ea18,0x2eb26,0x2ebf8,0x2ec5e
STORE, LOAD, SCAN, REFRESH = 0x2ee3a,0x2eeba,0x2ef3e,0x2efde
REPORT, CONTROL, LED, SCAN_CHANGED, READY, DROP, IDLE = range(RAM+0x7600,RAM+0x761c,4)
ATTR, UUID, PAYLOAD, LENGTH, OUT, TX, LIST, HOOKS, EVENT, START, NAME, MESSAGE = (
    RAM+x for x in range(0x4000,0x4c00,0x100))
GPIO = 0x400010a0
LOG, GAP, ROLE_SET, BOND_SET, GATT, TICKS = 0x2951c,0x37134,0x492aa,0x480b8,0x39654,0x320ec
ALLOC, NOTIFY, RELEASE = 0x375c6,0x387ee,0x37742

def ble_peripheral_diff(before,after,init,invoke):
    cpus = [init(before),init(after)]
    calls = {c:[] for c in cpus}
    counts = Counter()
    fixture = {}
    def put(address,data):
        for c in cpus: c.mem_write(address,data)
    def state(offset,fmt,*args):
        put(RAM+offset,pack('<'+fmt,*args))
    def read(c,address,n):
        return bytes(c.mem_read(address,n))

    nargs = {LOG:2, GAP:3, ROLE_SET:3, BOND_SET:3, GATT:4, TICKS:0,
             0x3211a:2, 0x32144:2, 0x324a6:2, 0x3228e:3, 0x327a8:1,
             0x34576:2, 0x47a28:2, 0x31dd2:1, 0x31d60:1, 0x3ba4e:2,
             0x49584:5, 0x48fa0:6, 0x45366:1, 0x366ca:2, 0x32d36:3,
             0x2ab06:1, RAM+0x2204:1, RAM+0x2178:1, RAM+0x2128:1,
             ALLOC:5, NOTIFY:3, RELEASE:2,
             0x49588:0, 0x3724a:1, 0x396d0:1, 0x38076:2, 0x491ae:2, 0x49560:1,
             0x2100c:0, 0x23a50:0, 0x26758:1, 0x27ace:0,
             0x15ed0:1, 0x2688e:3, 0x155ca:3, 0x23028:0, 0x231fe:0,
             REPORT:6, CONTROL:1, LED:1, SCAN_CHANGED:1, READY:1, DROP:1, IDLE:1}
    def hook(c,pc,n,_):
        args = [c.reg_read(X0+10+i) for i in range(nargs[pc])]
        result = 0
        if pc in (ROLE_SET,GAP,BOND_SET):
            args[2] = read(c,args[2],args[1])
        elif pc==GATT:
            for i in range(args[1]):
                c.mem_write(args[0]+i*16+10,pack('<H',0x800+i))
            result = fixture.get('status',0)
        elif pc==0x38076:
            c.mem_write(args[1],pack('<H',0x829))
            args[1]='end'
            index=args[0]-0x800
            result=RAM+0x2974+16*index if 0<=index<42 else 0
        elif pc==0x491ae:
            c.mem_write(args[1],b'\x01')
            args[1]='enabled'
        elif pc==TICKS: result = fixture.get('time',0x12345678)
        elif pc==0x327a8: result = 9 if args[0]==0x2d732 else fixture.get('task',7)
        elif pc==0x47a28:
            c.mem_write(args[1],bytes([fixture.get('bonded',0)]))
            args[1]='bonded'
        elif pc==0x31dd2: result = fixture.get('message',0)
        elif pc==0x3ba4e: result = fixture.get('peer',1)
        elif pc in (0x49584,0x48fa0): result = fixture.get('status',0)
        elif pc==0x366ca: args[1]=read(c,args[1],6)
        elif pc==0x32d36:
            c.mem_write(args[2],bytes(range(255,255-args[1],-1)))
            args[2]='item'
        elif pc==RAM+0x2204: result = fixture.get('linked',1)
        elif pc==RAM+0x2178:
            data = bytearray(range(48))
            data[27]=fixture.get('flags',0xff)
            c.mem_write(args[0],bytes(data))
            args[0]='load'
        elif pc==RAM+0x2128: args[0]=read(c,args[0],48)
        elif pc==LOG:
            if args[0]==0x572fc:
                args[1]=read(c,args[1],13)
            elif args[0] not in (0x581d8,0x5822c,0x58310,0x58344,0x58354): args=args[:1]
        elif pc==ALLOC: result = TX if fixture.get('allocate',1) else 0
        elif pc in (NOTIFY,RELEASE):
            k = 1 if pc==NOTIFY else 0
            handle,length,payload = unpack('<HHI',read(c,args[k],8))
            args[k] = (handle,length,payload,read(c,payload,length))
            result = fixture.get('status',0)
        elif pc==0x2688e: c.mem_write(args[0],b'\x55'*args[2])
        elif pc==REPORT:
            args[4] = unpack('<H',read(c,args[4],2))[0]
            result = 0x76  # returned for writes, ignored after a successful subscription
        elif pc==READY: args[0]=read(c,args[0],13)
        calls[c].append((pc,tuple(args),read(c,RAM+0x2e4c,3),read(c,RAM+0x316c,56)))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    # RISC-V return instructions let Unicorn decode the callback fixture area.
    put(REPORT,pack('<I',0x8067)*7)
    for c in cpus:
        for address in nargs: c.hook_add(UC_HOOK_CODE,hook,begin=address,end=address)
    def run(label,pc,*args,**params):
        fixture.clear()
        fixture.update(params)
        result=[]
        for c in cpus:
            calls[c].clear()
            try:
                value=invoke(c,pc,args,budget=100000)
            except Exception as error:
                raise RuntimeError((label,hex(pc),args,params,hex(c.reg_read(PC)))) from error
            if pc in (WRITE,PROFILE,EVENTS,REGISTER,STORE,LOAD,SCAN):
                result.append(value)
            else:
                result.append(None)
        a,b=cpus
        if calls[a]!=calls[b]:
            mismatches=[(x,y) for x,y in zip(calls[a],calls[b]) if x!=y]
            raise AssertionError((label,hex(pc),args,params,mismatches[:1] or (calls[a][-1:],calls[b][-1:])))
        check(result[0]==result[1],str((label,hex(pc),args,params,result)))
        for start,length in ((RAM+0x2418,0x6fd4-0x2418),(GPIO,24)):
            left,right=read(a,start,length),read(b,start,length)
            if left!=right:
                raise AssertionError((label,hex(pc),args,params,
                    [(hex(start+i),x,y) for i,(x,y) in enumerate(zip(left,right)) if x!=y][:10]))
        counts[label]+=1
        return result[0],[(addr,vals) for addr,vals,*_ in calls[a]]

    state(0x2e4c,'HB',0x2233,3)
    state(0x6de1,'B',4)
    state(0x31a0,'I',LED)
    state(0x31ac,'I',SCAN_CHANGED)
    state(0x318c,'6B',0xaa,0,2,0x19,0x81,0xf4)
    state(0x5774,'III',READY,DROP,IDLE)
    state(0x4000,'IIHHI',2,UUID,0xc0,0x100,OUT)
    state(0x4700,'II',REPORT,CONTROL)
    state(0x3158,'I',HOOKS)
    state(0x3160,'I',LIST)
    for i,(handle,cccd,protocol) in enumerate(((0x100,0x210,0),(0x100,0x211,1),(0x102,0x212,1))):
        put(LIST+i*8,pack('<HHBBBB',handle,cccd,1+i,2+i,protocol,0x42))

    # Data reports, protocol/control requests, valid and invalid CCCDs.
    # All subscription reads and writes use the actual firmware code.
    for entry,uuids in ((WRITE,(0x2a32,0x2a4d,0x2902,0x2a4c,0x2a4e,0x7fff)),
                        (SCAN,(0x2a4f,0x2902,0x2a4d))):
        for uuid,offset,size,word in product(uuids,(0,1),(0,1,2,4),(0,1,2,255,256)):
            handles = (0x210,0x212,0x299) if uuid==0x2902 else (0x100,0x102,0x299)
            for handle in handles:
                put(UUID,pack('<H',uuid))
                put(ATTR+10,pack('<H',handle))
                put(PAYLOAD,pack('<HH',word,0x4abc))
                put(OUT,pack('<HBB',0xffff,0,0x5a)*4)
                state(0x3148,'B',3)
                state(0x2e53,'B',word&1)
                status,trace=run('attribute',entry,0x123,ATTR,PAYLOAD,size,offset)
                if offset: check(status==11,'offset rejection')
                if uuid==0x2902 and not offset and size==2 and word<2:
                    check(status==0,'subscription status')
                if entry==WRITE and uuid==0x2a4d and not offset and handle==0x100:
                    check(status==0x76 and trace[0][1][0]==1+(word&1),'protocol select')
    state(0x3148,'B',0)
    put(UUID,pack('<H',0x2a4d))
    run('attribute',WRITE,0x123,ATTR,PAYLOAD,1,0)

    for uuid,kind,size,cb in product((0x2a32,0x2a4d,0x2902,0),(1,2,3,4),(0,1,2,257),(0,LED)):
        state(0x31a0,'I',cb)
        put(PAYLOAD,b'\x91\x42')
        put(LENGTH,pack('<H',size))
        run('store',STORE,1,kind,uuid,size,PAYLOAD)
        run('load',LOAD,1,kind,uuid,LENGTH,OUT)
        for op in range(4):
            put(LENGTH,pack('<H',size))
            run('access',PROFILE,1,kind,uuid,op,LENGTH,PAYLOAD)

    for enable,allocate,status in product(range(4),(0,1),(0,0x16)):
        state(0x5880,'HBB',0x2233,enable,0x5a)
        state(0x2c7a,'H',0x4321)
        put(TX,b'\xcc'*4)
        _,trace=run('refresh',REFRESH,0x2233,allocate=allocate,status=status)
        if enable&1 and allocate:
            check(trace[1][1][1]==(0x4321,1,TX,b'\0'),'scan refresh payload')
            check((trace[-1][0]==RELEASE)==bool(status),'scan refresh ownership')

    for capacity,status in product((0,1,4),(0,0x12)):
        state(0x6de1,'B',capacity)
        put(RAM+0x5780,b'\xa5'*0x100)
        actual,_=run('registration',REGISTER,status=status)
        check(actual==status,'profile registration status')
    for mode in (0,1,2,255): run('intervals',INTERVALS,mode)
    original_response=read(cpus[0],RAM+0x2964,15)
    for omit,hide in product((0,1),(0,1)):
        state(0x3186,'BB',omit,hide)
        for first in range(1,14):
            second=15-first
            response=bytearray(original_response)
            response[0]=first-1
            response[first]=second-1
            put(RAM+0x2964,bytes(response))
            _,trace=run('scan_data',RESPONSE)
            if not hide:
                check(trace[-1][1][2]==response[:first if omit else 15],'scan data filtering')
    put(RAM+0x2964,original_response)

    def connected_state(flags,task,handle):
        state(0x3180,'IB',0x80,flags)
        state(0x2e4c,'HB',handle,task)
    for flags,task,handle in product((0,1,0x80,0x81,0xff),(0xff,2),(0xfffe,0x2211)):
        for mode,fast in product((0,1,2),(0,1)):
            connected_state(flags,task,handle)
            state(0x3185,'BBB',fast,0,0)
            run('mode',MODE,mode,time=0xffffff00)
        for now,peer,status in product((0,0x7f,0x80,0x81,0xfffffff0,0x80000080),(0,1),(0,2)):
            connected_state(flags,task,handle)
            run('deadline',UPDATE,time=now,peer=peer,status=status)
        connected_state(flags,task,handle)
        run('stop',STOP)

    for message,callbacks in product((0,MESSAGE),(False,True)):
        state(0x31a0,'I',LED if callbacks else 0)
        state(0x577c,'I',IDLE if callbacks else 0)
        for mask in range(256):
            pending=(mask&127) | (0x8000 if mask&128 else 0)
            connected_state(0x81,3,42)
            result,_=run('events',EVENTS,3,pending,message=message)
            event=next((bit for bit in (0x8000,1,64,4,8,16,32) if pending&bit),None)
            check(result==(pending^event if event else 0),'event priority')
    for slot,linked,hook in product(range(4),(0,1),(0,READY)):
        state(0x3110,'B',slot)
        state(0x5774,'I',hook)
        run('reset',RESET,linked=linked)
    for mode,paired,renew,task,length in product((0,1),(0,1),(0,1),(0xff,5),(0,1,9,31,60)):
        put(GPIO,pack('<6I',0xffff,(mode^1)<<6,0,0,0x1212,0xabab))
        put(START,pack('<IIB',NAME,length,renew))
        put(NAME,b'Air75 test'*8)
        state(0x3174,'II',0x11223344,0x55667788)
        state(0x6de1,'B',4)
        _,trace=run('advertise',BEGIN,START,bonded=paired,task=task)
        check(trace[0]==(0x327a8,(EVENTS,)),'peripheral task binding')
        check(read(cpus[0],RAM+0x3185,1)==bytes([mode]),'switch mode')
        check(read(cpus[0],RAM+0x3174,8)==pack('<II',0x11223344,0x55667788),'zero count fill')
        check((ROLE_SET,(0x306,9+length,b'\x02\x01\x05\x03\x19\xc1\x03'+
                         bytes([1+length,9])+read(cpus[0],NAME,length))) in trace,'AD packet')
    for role,opcode,reason,advertise,hook in product((0,2,3,5,6,7,0x13),(3,4,5,6,7),
                                                    (0,8,0x13,0x15,0x16,0x28,0x3d),(0,1),(0,DROP)):
        connected_state(0x81,2,42)
        state(0x3188,'B',advertise)
        state(0x5778,'I',hook)
        put(EVENT,pack('<BBBBHB',0,0,opcode,0,42,reason))
        run('role',ROLE,role,EVENT)
    for flags,task,linked,renew in product((0,0x80),(0xff,2),(0,1),(0,1)):
        state(0x317c,'B',renew)
        state(0x3110,'B',1)
        state(0x5658,'6B',1,2,3,4,5,255)
        connected_state(flags,task,42)
        put(EVENT,pack('<BBBBHB',0,0,6,0,43,0x13))
        run('foreign_handle',ROLE,3,EVENT)
        run('start_role',ROLE,1,EVENT,linked=linked)
    for opcode,status,active,task,peer,flags,linked in product((5,6),(0,1),(0,0x80),(2,0xff),
                (bytes(6),b'\x01\x02\x04\x08\x10\x20'),(0,1,2,255),(0,1)):
        connected_state(active,task,42)
        state(0x5774,'I',READY)
        put(EVENT,pack('<BBBB6sH',0,status,opcode,0,peer,43))
        run('connect',ROLE,4,EVENT,flags=flags,linked=linked)
    # Trace the stock register jumps only on the real initialization path,
    # after replacing the synthetic test pointers with firmware bindings.
    expected={
        0x2d0bc:(15,{0x2d510}), 0x2d50c:(6,{0x23600}), 0x2d548:(6,{0x23624}),
        0x2d872:(15,{ROLE}), 0x2dde8:(28,{PROFILE}), 0x2df5c:(17,{PROFILE}),
        0x2dfe2:(15,{0x2e196}), 0x2e00a:(15,{0x2e196}), 0x2e044:(16,{PROFILE}),
        0x2e246:(15,{0x2e310,0x2e248,0x2e340,0x2e358,0x2e394,0x2e4f6,0x2e320}),
        0x2e4e2:(15,{0x2d51e}), 0x2e5be:(15,{0x2d500}), 0x2ea04:(15,{0x2d51e}),
        0x2eb98:(15,{0x23660}), 0x2ebf0:(15,{0x23620}), 0x2eea2:(15,{0x23620}),
        0x2ef0a:(15,{0x23620}), 0x2ef90:(15,{0x2d61e})}
    observed={pc:set() for pc in expected}
    def record_target(c,pc,size,_):
        observed[pc].add(c.reg_read(X0+expected[pc][0]) & ~1)
    for pc in expected: cpus[0].hook_add(UC_HOOK_CODE,record_target,begin=pc,end=pc)

    # Leave the application's real callbacks in place from opening a slot to
    # disconnection. The mock GATT server assigns handles 0x800+index above.
    # Check the report actually sent by the HID queue, including release.
    for slot,renew,modifier in product(range(3),(0,1),(8,128)):
        state(0x3110,'B',slot)
        state(0x3120,'B',renew)
        put(RAM+0x3140,bytes(44))
        put(RAM+0x57d0,bytes(160))
        state(0x5680,'II',1,1)
        state(0x2e53,'B',1)
        state(0x6de1,'B',4)
        state(0x2e20,'B',0)
        state(0x2f9b,'B',100)
        run('install_hooks',0x264ce)
        check(read(cpus[0],RAM+0x3150,8)==pack('<II',0x23624,0x23600),'board hooks')
        _,trace=run('open_slot',0x2cbfa,bonded=1)
        name=b'Air75 V3-'+str(slot+1).encode()
        check((GAP,(0,len(name),name)) in trace,'formatted GAP name')
        check(read(cpus[0],RAM+0x3158,4)==pack('<I',RAM+0x2954),'callback table')
        check(read(cpus[0],RAM+0x3160,4)==pack('<I',RAM+0x57d0),'map table')
        for role in (0,1,2,5,6):
            put(EVENT,pack('<BBBB6sH',0,0,3,0,bytes(6),43))
            run('role_switch',ROLE,role,EVENT)
        put(EVENT,pack('<BBBB6sH',0,0,5,0,b'\x01\x02\x04\x08\x10\x20',43))
        _,trace=run('role_dispatch',0x2d840,4,EVENT,linked=1)
        check((LOG,(0x572fc,b'010204081020\0')) in trace,'ready callback')
        run('linked_slot',RESET)
        put(PAYLOAD,pack('<H',1))
        run('battery_subscribe',0x2d060,43,RAM+0x27a4+3*16,PAYLOAD,2,0)
        run('control',WRITE,43,RAM+0x2974+5*16,PAYLOAD,1,0)
        run('protocol',WRITE,43,RAM+0x2974+7*16,PAYLOAD,1,0)
        put(PAYLOAD,pack('<HH',16,8))
        run('interval_window',SCAN,43,RAM+0x2c20+2*16,PAYLOAD,4,0)
        for index in (28,32):
            put(PAYLOAD,pack('<H',1))
            result,_=run('subscribe',WRITE,43,RAM+0x2974+index*16,PAYLOAD,2,0)
            check(result==0,'CCCD write')
        for route,packet,handle in ((0,bytes([modifier])+bytes(7),0x81b),
                                   (2,b'\x04\x9f\x02',0x81f),(2,b'\x04\0\0',0x81f),
                                   (0,bytes(8),0x81b)):
            put(PAYLOAD,packet)
            _,trace=run('command_f3',0x2da88,route,PAYLOAD,len(packet))
            expected_payload=packet if route==0 else packet[1:]
            check((NOTIFY,(43,(handle,len(expected_payload),TX,expected_payload),0)) in trace,
                  'Command/F3 notification payload '+repr(trace))
        output=RAM+0x2974+16*16
        put(PAYLOAD,b'\x05')
        result,trace=run('led_write',WRITE,43,output,PAYLOAD,1,0)
        check(result==0 and trace==[(0x324a6,(7,16))] and
              read(cpus[0],RAM+0x3104,1)==b'\x05','LED write callback')
        state(0x3104,'B',0)
        _,trace=run('led_read',0x2dd5a,43,output,OUT,LENGTH,0,1)
        check(read(cpus[0],RAM+0x3104,1)==read(cpus[0],OUT,1)==b'\x05','LED read callback')
        run('led_timeout',EVENTS,7,16)
        check(read(cpus[0],RAM+0x3104,1)==b'\0','LED expiration')
        put(EVENT,pack('<BBBBHB',0,0,6,0,43,0x13))
        _,trace=run('disconnect',0x2d840,3,EVENT)
        check((LOG,(0x5731c,)) in trace and read(cpus[0],RAM+0x2e1f,1)==b'\x04',
              'disconnect callback')
        check(read(cpus[0],RAM+0x5870,3)==b'\xff\xff\0','subscription cleanup')
        run('idle_timeout',EVENTS,7,32)
        run('close_slot',0x2ceda)
    for pc,(_,targets) in expected.items():
        check(observed[pc]==targets,'original dispatch '+hex(pc)+' '+str(observed[pc]))
    return dict(counts)
