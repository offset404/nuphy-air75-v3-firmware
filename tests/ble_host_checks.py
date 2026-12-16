"""Two-machine tests for HCI commands, advertising sets and bond slots.

The original lookup functions run on linked lists in RAM. The shims supply
deterministic event, allocator, clock and NVM results. All command writes
including changes made before validation errors are compared.
"""
from pcmap import code as entry_pc
from pcmap import code, fixture
from collections import Counter
from itertools import product
from random import Random
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

ADV,LINK,SCAN,INIT,IDENT,DATA,OUT=0x4000,0x4200,0x4400,0x4500,0x4600,0x4800,0x4c00
ALLOC,TX,OLD_TX,RECORDS,PENDING=0x5000,0x5400,0x5420,0x5500,0x5700
MODEM,BANK=0x4000c100,0x4000d000
NEW_SCAN,SCAN_START,ERROR=fixture(0x2f58c),fixture(0x2f58e),fixture(0x2f590)
CREATE,START=0x4a2d2,0x4bd2e
POWER,DISCONNECT,COMMAND,ADDRESS,BUFFERS,RANDOM_ADDR=0x45366,0x45404,0x45460,0x45488,0x454ac,0x454d2
ADV_ENABLE,CANCEL,REPLY,REJECT,ADD,UPDATE,CLEAR,RANDOM=0x45582,0x4567c,0x456a4,0x457f4,0x45834,0x458c0,0x45a32,0x45a86
ENCRYPT,KEY,NO_KEY,RESOLVE,RESET,RESOLUTION,TIMEOUT,DEFAULT_PHY,PHY=0x45abc,0x45c0e,0x45d3a,0x45d8a,0x45e3e,0x45e8a,0x45eea,0x45f38,0x45f80
HCI,EXT,PAYLOAD,RESPONSE,ENABLE,PERIOD,PERIOD_DATA,PERIOD_ENABLE=0x45132,0x45ff8,0x4632e,0x4649c,0x4663c,0x467e4,0x468d8,0x46a3c
SCAN_ENABLE,CTE,CTE_ENABLE,ACL=0x46b50,0x46bfc,0x46c90,0x46cc4
INVERT,FLAGS,COUNT,DESELECT,REMOVE=0x46dfe,0x46e22,0x46e4c,0x46e9c,0x46ed0

def ble_host_diff(before,after,init,invoke):
    rng=Random(0x45366)
    cpus=[init(before),init(after)]
    trace={cpu:[] for cpu in cpus}
    memory=bytearray(0x8000)
    counts=Counter()
    fixture={}
    # Real controller and task helper entries. The HCI response at 46d8c
    # is consumed by value, independently of the stack pointer used.
    arity={0x4c992:1,0x4d4e6:2,0x4bf56:1,CREATE:1,START:1,0x4f034:1,0x49f34:2,
           0x4cf22:1,0x32a82:2,0x32a5e:2,0x32aa6:2,0x200013d6:2,0x2000149c:1,
           0x50294:1,0x503f0:0,0x32172:2,0x50236:1,0x4968a:0,0x324f0:1,
           0x4284e:0,0x20000e2e:2,0x4f8f8:0,NEW_SCAN:0,SCAN_START:0,0x41dc8:0,
           ERROR:2,0x3211a:2,0x31d60:1,0x32144:2,0x32d36:3,0x33022:3,
           0x32fc8:1,0x46d8c:3}
    def service(cpu,address,size,user):
        args=[cpu.reg_read(X0+10+i) for i in range(arity[address])]
        result=fixture.get(address,0)
        if address==0x50294:
            # The vendor initializes the type, address and both IRKs.
            # Padding in its temporary identity structure is unspecified.
            p=args[0]
            args=[bytes(cpu.mem_read(p+3,7)),bytes(cpu.mem_read(p+26,32))]
        elif address==0x32d36:
            cpu.mem_write(args.pop(),fixture['record'])
        elif address==0x33022:
            args[2]=bytes(cpu.mem_read(args[2],args[1]))
            result=1<<(args[0]%7)
        elif address in (0x32a82,0x32a5e,0x32aa6):
            result=(args[0]+args[1])//2
        elif address==0x49f34:
            args.append(bytes(cpu.mem_read(args[1],2)))
            cpu.mem_write(args[1],pack('<H',args[0]))
        elif address==0x4cf22:
            args.append(bytes(cpu.mem_read(args[0]+0x54,40)))
            cpu.mem_write(args[0]+0x40,pack('<H',0xfffb))
        elif address==0x20000e2e:
            args.append(bytes(cpu.mem_read(args[1],5)))
            cpu.mem_write(args[1],b'\x31\xff\0\x10\x1f')
        elif address==0x46d8c:
            raw=bytes(cpu.mem_read(args[2],args[1]))
            # Chosen power is only defined for a successful command.
            args[2]=raw if raw[0]==0 else raw[:1]
        trace[cpu].append((address,*args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def bus(cpu,op,address,size,value,user):
        if op==UC_MEM_READ:
            value=int.from_bytes(cpu.mem_read(address,size),'little')
        trace[cpu].append((op,address,size,value&((1<<(8*size))-1)))
    for cpu in cpus:
        cpu.mem_map(RAM+0x8000,4096)
        cpu.mem_map(0x4000c000,8192)
        for start,length in ((0x40001000,128),(0x4000c000,8192)):
            cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,bus,begin=start,end=start+length-1)
        for a in arity:cpu.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def store(offset,*words):
        pack_into('<'+'I'*len(words),memory,offset,*words)
    def half(offset,*words):
        pack_into('<'+'H'*len(words),memory,offset,*words)
    def seed():
        memory[ADV:0x5800]=rng.randbytes(0x5800-ADV)
        memory[0x6bf4:0x6c20]=rng.randbytes(44)
        memory[0x6ea8:0x6fc8]=rng.randbytes(288)
        store(0x32f0,MODEM)
        store(0x3304,BANK)
        store(0x6c18,ERROR)
        store(0x6efc,RAM+ADV,RAM+ADV)
        store(0x6f0c,CREATE,START)
        half(0x6f22,1024)
        store(0x6f24,RAM+SCAN,NEW_SCAN)
        store(0x6f38,RAM+INIT)
        store(0x6f40,RAM+LINK)
        store(0x6f68,0)
        store(0x6f70,RAM+IDENT)
        store(IDENT+60,0)
        store(ADV,0)
        store(ADV+0x30,RAM+IDENT)
        store(ADV+0x54,0)
        store(ADV+0xa8,RAM+ALLOC+64)
        store(SCAN+0x68,SCAN_START)
        store(SCAN+0x1c,0)
        store(LINK,0)
        store(LINK+0x118,0,0)
        memory[ADV+8]=9
        half(LINK+8,5)
        memory[LINK+11]=0
        memory[ADV+12]=memory[SCAN+11]=memory[INIT+7]=0
        memory[0x330e]=0
        fixture.clear()
        fixture.update({0x4c992:RAM+INIT,0x4d4e6:37,CREATE:RAM+ADV,START:5,NEW_SCAN:RAM+SCAN,
            SCAN_START:18,0x200013d6:RAM+ALLOC,0x4284e:0x57788775,
            0x50294:6,0x4968a:64})
    def compare(entry,*args):
        results=[]
        registers=rng.randbytes(8192)
        pins=rng.randbytes(128)
        for cpu in cpus:
            trace[cpu].clear()
            cpu.mem_write(RAM+0x2418,bytes(memory[0x2418:0x7400]))
            for off,v in [(0x6f0c,CREATE),(0x6f10,START)]:
                if memory[off:off+4]==pack('<I',v):cpu.mem_write(RAM+off,pack('<I',entry_pc(cpu,v)))
            if entry==POWER:
                cpu.mem_write(0x4000c000,registers)
                cpu.mem_write(0x40001000,pins)
            cpu.mem_write(RAM+0x7400,bytes(0xc00))
            if len(args)>8: cpu.mem_write(RAM+0x8000,pack('<'+'I'*(len(args)-8),*args[8:]))
            result=invoke(cpu,entry,args[:8],budget=100000)
            if entry not in (INVERT,DESELECT):results.append(result)
        a,b=cpus
        if trace[a]!=trace[b] or len(set(results))>1:
            raise ValueError(('HCI trace',hex(entry),counts[hex(entry)],args,results,
                              trace[a],trace[b]))
        for region,size in [(RAM+0x2418,0x7400-0x2418)]+([(0x4000c000,8192),(0x40001000,128)] if entry==POWER else []):
            left,right=a.mem_read(region,size),b.mem_read(region,size)
            if left!=right:
                raise ValueError(('HCI state',hex(entry),counts[hex(entry)],args,
                     [(hex(region+i),x,y)for i,(x,y)in enumerate(zip(left,right)) if x!=y][:15]))
        memory[0x2418:0x7400]=a.mem_read(RAM+0x2418,0x7400-0x2418)
        counts[hex(entry)]+=1
        return results[0] if results else None

    seed()
    for level in range(80):compare(POWER,level)
    for handle,role,state in product((5,6,0x807),(0,1),(0,1,4,5,0x24)):
        seed()
        memory[INIT]=state
        memory[LINK+11]=role
        memory[LINK+16]=state
        fixture[0x4c992]=RAM+INIT if role else 0
        compare(COMMAND,handle,13)
        compare(ENCRYPT,handle,RAM+DATA,0x9485,RAM+DATA+8)
        compare(KEY,handle,RAM+DATA+16)
        memory[LINK+16]=state
        compare(NO_KEY,handle)
        compare(DISCONNECT,handle,23)
        compare(ADDRESS,RAM+OUT)
        compare(BUFFERS,RAM+OUT)
        compare(RANDOM,RAM+OUT)
        compare(CANCEL)
    for role,flags,bounds in product((0,1),(0,1,4,5,255),
            ((5,20,0,100),(6,6,0,20),(6,7,499,3200),(10,30,0,160),(20,10,0,160),
             (13,35,500,100),(8,40,9,100),(10,10,0,3201),(6,3200,0,3200),(10,3201,0,50))):
        for code in range(4):
            seed()
            memory[LINK+11]=role
            memory[LINK+17]=flags
            memory[LINK+29]=1 if code==3 else 0
            half(LINK+0x64,9 if code==1 else 0)
            half(LINK+0x68,65535 if code==0 else code)
            store(LINK+0xa4,1 if code==2 else 0)
            store(LINK+0x100,2 if code&1 else 0)
            store(LINK+0x108,2 if code&2 else 0)
            half(0x6f58,code)
            compare(UPDATE,5,*bounds,17,21)
            compare(REPLY,5,*bounds,29,31)
            memory[LINK+17]=flags
            compare(REJECT,5,88)
    for flags,kind,ok in product(range(8),range(4),(False,True)):
        seed()
        memory[0x6ea9]=ok
        memory[ADV+12]=flags&1
        memory[INIT+7]=(flags>>1)&1
        memory[SCAN+11]=(flags>>2)&1
        memory[DATA+5]=kind<<6
        memory[0x6f64:0x6f66]=bytes([0,4])
        memory[0x6f6c:0x6f6e]=bytes([0,4])
        store(0x6f80,64 if kind else 0)
        if not ok:fixture[0x200013d6]=0
        compare(RANDOM_ADDR,RAM+DATA)
        compare(ADD,kind,RAM+DATA)
        compare(CLEAR)
        compare(RESOLVE,kind,RAM+DATA,RAM+DATA+8,RAM+DATA+24)
        compare(RESET)
        compare(RESOLUTION,kind&1)
        memory[IDENT]=255 if kind==0 else 1
        store(IDENT+60,RAM+IDENT+64)
        store(IDENT+124,0)
        compare(TIMEOUT,kind*140)
        compare(CANCEL)
    for all_phy,tx,rx in product(range(4),range(10),range(10)):
        seed()
        compare(DEFAULT_PHY,all_phy,tx,rx)
        compare(PHY,5,all_phy,tx,rx,rx%4)
    for role,queued,alloc,bit in product((0,1),(0,1),(0,1),(0,7,15,16,31,32,255)):
        seed()
        if queued: store(LINK+0x118,RAM+OLD_TX,RAM+OLD_TX)
        store(0x6f50,RAM+TX)
        memory[0x6bf7]=0
        half(TX+10,0xff54 if alloc else 0)
        memory[LINK+41]=bit
        if role:compare(ACL,5,1,0,RAM+DATA)
        compare(ACL,5,1,30,RAM+DATA)
    # Submit actual ACL buffers and drain each through the RAM descriptor
    # lookup and fragmentation path. Compare each fragment with the caller's
    # original bytes, in addition to the differential machine-state check.
    for size,capacity,kind in product((1,15,16,17,31,32,33,67,128,250),(8,16,27,64),(1,2)):
        seed()
        store(0x6f50,RAM+TX)
        memory[0x6bf7]=1
        half(TX+10,0)
        half(TX+26,0xff54)
        memory[LINK+0x4e]=capacity
        store(LINK+0x110,RAM+OUT)
        if compare(ACL,5,kind,size,RAM+DATA):raise ValueError('queued ACL')
        offset=0
        while offset<size:
            if compare(0x20001574,RAM+LINK):raise ValueError('transmit fragment')
            n=min(capacity,size-offset)
            if memory[LINK+21]!=n:raise ValueError('fragment length')
            if size>capacity and memory[OUT+2:OUT+2+n]!=memory[DATA+offset:DATA+offset+n]:
                raise ValueError(('fragment content',offset,size,capacity))
            offset+=n
    for active,enable,kind,interval in product((0,1,2),(0,1,2),(0,1,2,6),(0,32,55,65535)):
        seed()
        memory[ADV+8]=240
        memory[ADV+12]=active
        memory[ADV+14]=kind
        half(ADV+32,interval)
        memory[0x6bff]=interval&3
        if active==2:
            store(0x6efc,0,0)
            memory[ADV+12]=0
            if interval==32:fixture[CREATE]=0
        if interval==55:store(ADV+84,1<<27)
        compare(ADV_ENABLE,enable)
    for props,primary,secondary in product((0,1,2,3,4,5,6,8,16,18,21,29,32,64),(1,3),(0,1,2,3)):
        for option in range(5):
            seed()
            memory[0x6ee4]=(0,4,6,15,15)[option]
            half(ADV+28,0,0)
            if option==1:store(0x6efc,0,0)
            if option==2:memory[DATA:DATA+6]=bytes(6)
            if option==3:half(ADV+28,250,750)
            power=(-11,6,127,-7,42)[option]
            args=(9,props,32,32 if option==3 else 100,option,option%4,1,RAM+DATA,3,
                  power&0xffffffff,primary,0,secondary,4,1,option,option)
            compare(EXT,*args,RAM+OUT)
            if option==4: compare(HCI,*args)
    for lo,hi,kind in product((0,32,100),(31,32,99,0x4001),range(4)):
        seed()
        if kind==1:store(ADV+84,1<<26)
        if kind==2:store(0x6efc,0,0);fixture[CREATE]=0
        compare(EXT,9,0,lo,hi,7,4 if kind==3 else 0,1,RAM+DATA,1,0,1,0,1,0,0,0,0,RAM+OUT)
    for command,operation,size,active,scenario in product((PAYLOAD,RESPONSE),range(6),(0,20,32,128),(0,1),range(7)):
        seed()
        memory[ADV+12]=active
        memory[ADV+14]=7 if scenario!=4 else 1
        memory[ADV+96]=16 if scenario==1 else 0
        memory[ADV+99]=3
        memory[ADV+102]=2
        memory[IDENT+10]=1
        half(ADV+28,250 if scenario==2 else 10,12,32)
        if scenario==3:store(ADV+84,3<<24)
        if scenario==5:store(0x6f00,0)
        half(0x6f22,16 if scenario==6 else 1000)
        compare(command,9,operation,0,size,RAM+DATA)
    for enabled,count,scenario in product((0,1),(0,1,2),range(10)):
        seed()
        memory[ADV+14]=7
        memory[ADV+53]=1
        memory[ADV+95]=3
        memory[DATA:DATA+2]=bytes([9,9])
        half(DATA+16,0,130)
        if scenario==1:store(ADV+84,1<<24)
        if scenario==2:store(0x6efc,0,0)
        if scenario==3:store(0x6f10,0)
        if scenario==4:memory[ADV+14]=1
        if scenario==5:memory[ADV+95]=2;half(ADV+30,0)
        if scenario==6:memory[ADV+88:ADV+94]=bytes(6)
        if scenario==7:memory[ADV+88:ADV+94]=memory[0x6f96:0x6f9c]=bytes(6)
        compare(ENABLE,enabled,count,RAM+DATA,RAM+DATA+16,RAM+DATA+32)
    for secondary,size,interval in product(range(3),(0,249,250,499,500,749,750),(5,6,7,16,17,30,31,44,45)):
        seed()
        memory[ADV+99]=secondary
        memory[ADV+96]=memory[ADV+94]=0
        half(ADV+132,size,interval)
        store(ADV+84,2)
        if interval==5:fixture[0x4968a]=20
        compare(PERIOD,9,6,interval,4)
        compare(PERIOD_DATA,9,3,16,RAM+DATA)
    for operation,size,flags,allocate in product(range(6),(0,40),(0,4,1024),(0,1)):
        seed()
        store(ADV+84,flags)
        if not allocate:fixture[0x200013d6]=0
        compare(PERIOD_DATA,9,operation,size,RAM+DATA)
    for enable,active,flags,prop in product(range(4),(0,1),(0,1,2,4,1024),(0,1,16)):
        seed()
        store(ADV+84,flags)
        memory[ADV+12]=active
        memory[ADV+96]=prop
        memory[ADV+125]=255 if active else 5
        store(0x6f84,active*16)
        compare(PERIOD_ENABLE,enable,9)
    for enabled,current,period,duration in product(range(3),range(6),(0,1,20),(0,127,128,250)):
        seed()
        if current<2:store(0x6f24,0)
        if current==0:fixture[NEW_SCAN]=0
        if current==2:memory[SCAN+11]=1
        if current==3:store(SCAN+28,0x4000)
        if current==4:store(0x6f28,0)
        compare(SCAN_ENABLE,enabled,2,duration,period)
    for typ,flags,size,length in product(range(5),(0,2,512),(0,1,2,5),(2,22)):
        seed()
        store(ADV+84,flags)
        store(0x6f80,1<<19)
        memory[0x6ef0:0x6ef2]=bytes([2,20])
        memory[ADV+172]=7
        compare(CTE,9,length,typ,3,size)
        compare(CTE_ENABLE,9,size)
    for slot,selected,read,blank,pending in product((0,1,15,37,255),(False,True),(0,1),(0,1),(0,1)):
        seed()
        memory[0x3311]=slot if selected else 3
        memory[0x3319]=slot%12
        memory[0x331a]=3
        store(0x3314,RAM+RECORDS)
        store(0x3344,RAM+PENDING if pending else 0)
        memory[0x2eb8]=pending
        memory[RECORDS:RECORDS+16]=bytes([255])*16
        fixture['record']=bytes([255])*16 if blank else rng.randbytes(16)
        fixture[0x32d36]=read
        compare(INVERT,RAM+DATA)
        compare(FLAGS,slot)
        compare(COUNT)
        compare(REMOVE,slot)
        compare(DESELECT)
    if len(counts)!=41:raise ValueError('missing BLE host entry')
    print('PASS BLE host and bond slots',sum(counts.values()),dict(counts))
