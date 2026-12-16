"""RV32 behavioral comparison of the keyboard's radio report services.

Radio callbacks receive synthetic buffers. The FIFO, channel decisions,
status packing, counters, retry paths and ACK matching execute as linked.
Only the host clock, task backend, log sink, IRQ and storage are supplied.
"""
from pcmap import fixture
from collections import Counter
from itertools import product
from random import Random
from struct import pack, unpack, pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

SCAN,FORWARD,RESET,ACK,PROBE,NEXT,HOP = (0x2f040,0x2f08a,0x2f17c,0x2f202,
                                         0x2f248,0x2f2e4,0x2f40a)
TX_LOG,EVENT,LINK_LOG,POWER,STATUS = 0x2f59c,0x2f63e,0x2fb36,0x2fc38,0x2fc84
REQUEST,RANDOM,BURST,AUTO,ENQUEUE = 0x2fe78,0x2ff68,0x300ca,0x3016c,0x30274
CONTROL,TASK,CALLBACKS,QUEUE = 0x2e84,0x2e90,0x31bc,0x58dc
FRAME,PEERS,OUTPUT = RAM+0x4700, RAM+0x4800, RAM+0x4c01
TICKS,RAW,LOG,LOCK,UNLOCK = RAM+0x2066,0x20a30,0x2951c,0x20e16,0x20e32
CLEAR,POST,DELAY,TIMER,STORE = 0x324a6,0x3211a,0x3228e,0x32548,0x2c8cc
ON_LINK,ON_LEDS,ON_HELD = fixture(0x2f58c),fixture(0x2f58e),fixture(0x2f590)
CHANNELS=bytes([2,4,6,8,10,16,18,20,22,26,28,30,34,36,39])
COUNTERS=0x5890

def rf_link_diff(before,after,init,invoke):
    pair=(init(before),init(after))
    traces={c:[] for c in pair}
    rng=Random(0x2f63e)
    counts=Counter()
    fixture=dict(now=0,raw=0,left=0)
    expected_arity={TICKS:0,RAW:0,LOG:1,LOCK:1,UNLOCK:1,CLEAR:2,
                    POST:2,DELAY:3,TIMER:2,STORE:2,ON_LINK:1,ON_LEDS:1,ON_HELD:1}
    def service(cpu,address,size,user):
        result=0
        args=[cpu.reg_read(X0+10+i) for i in range(expected_arity[address])]
        if address==TICKS: result=fixture['now']
        if address==RAW: result=fixture['raw']
        if address==TIMER: result=fixture['left']
        if address==LOCK:
            cpu.mem_write(args[0],pack('<I',0x1c43003))
            args=['IRQ state']
        if address==LOG:
            # RF link statistics print nine arguments, two passed on the stack.
            text=bytes(cpu.mem_read(args[0],128)).split(b'\0')[0]
            count=text.count(b'%')
            args += [cpu.reg_read(X0+11+i) for i in range(min(7,count))]
            if count>7:
                args += list(unpack('<'+str(count-7)+'I',
                                   cpu.mem_read(cpu.reg_read(X0+2),4*(count-7))))
        traces[cpu].append((address,*args))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    for cpu in pair:
        for address in expected_arity:
            cpu.hook_add(UC_HOOK_CODE,service,begin=address,end=address)

    void={SCAN,FORWARD,RESET,ACK,TX_LOG,EVENT,LINK_LOG}
    start,end=0x2418,0x7400
    def compare(entry,*args,case=None):
        states=[]
        for cpu in pair:
            traces[cpu].clear()
            cpu.mem_write(RAM+start,bytes(memory[start:end]))
            result=invoke(cpu,entry,args,budget=60000)
            states.append((None if entry in void else result,tuple(traces[cpu]),
                           bytes(cpu.mem_read(RAM+start,end-start))))
        if states[0]!=states[1]:
            diffs=[(hex(RAM+start+i),a,b)
                   for i,(a,b) in enumerate(zip(states[0][2],states[1][2])) if a!=b]
            raise ValueError(('RF link',hex(entry),case,args,counts[hex(entry)],
                              states[0][:2],states[1][:2],diffs[:20]))
        counts[hex(entry)]+=1
        memory[start:end]=states[0][2]
        return states[0][0]

    memory=bytearray(0x8000)
    def store(offset,*words):
        pack_into('<'+'I'*len(words),memory,offset,*words)
    def queue(depth,head=0):
        store(QUEUE,head,(head+depth)%100)
        return QUEUE+8+44*head
    def seed():
        memory[0x2e7c:0x2e94]=bytes(24)
        memory[0x31bc:0x3214]=bytes(88)
        memory[0x6a14:0x6be8]=bytes(468)
        memory[0x5890:0x58c0]=bytes(48)
        memory[0x58dc:0x6a14]=bytes(4408)
        memory[0x2c8c:0x2c9b]=CHANNELS
        store(0x31b0,0,0,0)
        store(TASK,4)
        memory[0x6ac9]=8
        memory[0x6ae4]=67
        fixture.update(now=rng.getrandbits(32),raw=rng.getrandbits(32),left=0)

    seed()
    # Scan CCCD removal invokes peer lookup, scan table search and clear.
    store(0x32d8,PEERS)
    for count,handle,event,active in product((0,1,3),(5,8,19,0xfffe,0xffff),
                                            (0,1,2,3,255),(0,1)):
        memory[0x6de0:0x6de2]=bytes([count,count])
        for slot,key in enumerate((5,6,8)):
            pack_into('<HBB',memory,0x5880+4*slot,key,1,0xee)
            pack_into('<HB',memory,PEERS-RAM+60*slot+2,key,active)
        compare(SCAN,handle,event)

    for transport,mode,depth,blocked in product((0,1,2,3,0x102),(0,0x80),
                                                 (0,98,99),(0,1)):
        seed()
        store(0x5680,transport)
        store(0x2f70,mode)
        memory[0x3142]=0
        store(0x314c,1-blocked)
        store(CONTROL,blocked)
        queue(depth,99)
        compare(FORWARD,FRAME)

    # Compare both writable channel rotations. Include a duplicate endpoint.
    for table in (CHANNELS,CHANNELS[::-1],bytes([8])*15):
        seed()
        memory[0x2c8c:0x2c9b]=table
        for ch in range(256):
            compare(NEXT,ch)
            compare(PROBE,ch)
    for ch in range(256):
        compare(POWER,ch)
    for current,task,state in product(CHANNELS+b'\x00\xff',(4,6),(0,1)):
        seed()
        memory[0x6ac9]=current
        store(TASK,task)
        store(CONTROL,state)
        for ch in (*CHANNELS,0,1,42,255):
            compare(REQUEST,ch)
        for turn in range(15):
            fixture.update(raw=rng.getrandbits(32),now=rng.getrandbits(32))
            store(0x31d0,rng.getrandbits(32))
            compare(RANDOM)

    # Every accumulated window must have six packets. Force the exact 32%
    # boundary and every combination of the five historical votes.
    for mask,packets,acks in product(range(32),(0,5,6,100),(0,1,7)):
        seed()
        for slot in range(5):
            errors=33 if mask&(1<<slot) else 32
            signal=rng.getrandbits(16)
            store(COUNTERS,errors,packets,rng.getrandbits(32),acks,signal,acks)
            compare(HOP,CHANNELS[slot],case=(mask,packets,acks,slot))
        compare(RESET,mask&1)
    for i in range(50):
        fixture['now']=rng.getrandbits(32)
        compare(ACK,rng.getrandbits(32))

    for wait,force,elapsed,identical in product((0,1),(0,1),
                  (0,1,999,1000,1001,9999,10000,10001,0xffffffff),(0,1)):
        seed()
        store(0x6b4c,*range(2,10))
        store(0x6b6c,*range(0x31,0x38))
        store(0x31f8,100)
        memory[0x3209]=wait
        now=fixture['now']
        last=(now-elapsed)&0xffffffff
        store(0x3200,last,(0x31 if wait else 100) if identical else 1)
        store(0x6b68,last)
        queue(17,95)
        compare(TX_LOG,force)
        compare(LINK_LOG,force)

    for ready,valid,capacity,dest in product((0,1,255),(0,1,255),
                        (0,1,55,56,57,100,0xffffffff),(0,OUTPUT,OUTPUT+3)):
        seed()
        store(0x6b18,*(rng.getrandbits(32) for _ in range(10)))
        memory[0x6b42:0x6b46]=bytes([2,ready,valid,0xb1])
        memory[0x4c00:0x4c40]=bytes([0x8a])*64
        store(CONTROL,2)
        compare(STATUS,dest,capacity)

    for state,task,depth,auto,left in product((0,1),(4,6),(0,79,80,99),(0,1),(0,1)):
        for duration in (0,999,1000,30000,30001,0xffffffff):
            seed()
            store(CONTROL,state)
            store(TASK,task)
            memory[0x31e4]=auto
            memory[0x31f0]=left
            queue(depth,91)
            if duration==0:
                compare(BURST)
                memory[0x31f0]=left
            compare(AUTO,duration)

    # Report submission runs the real queue with nonzero head, wrap, full
    # flush, maximum-length payload and retry, and sequence-number overflow.
    memory[0x4700:0x4720]=bytes(range(32))
    for state,kind,hold,depth,left in product((0,1,2,3),range(9),(0,1,2),(0,99),(0,1)):
        for ptr,length in ((FRAME,28),(0,0),(0,1),(FRAME,29)):
            seed()
            queue(depth,93)
            store(CONTROL,state)
            store(0x31d0,0xffffffff)
            memory[0x320c]=hold
            fixture['left']=left
            compare(ENQUEUE,kind,ptr,length)

    for kind,pending,wait in product((0,1,2,4,17,255),(0,1),(0,1)):
        seed()
        memory[0x3208:0x320a]=bytes([pending,wait])
        compare(EVENT,kind,0,0)

    # Transmission -> queued record -> synthetic RF reply -> response matching
    # -> delay counter. No mock at the enqueue, queue front, or ACK boundary.
    def prepare_frame(kind=1,destination=0,length=4,available=67,version=2,
                      *,tag=17,remote=17,rssi=0xef,depth=1,error=0,
                      session=1,ignore=0,data=FRAME,callback=True,state=1,
                      known=0,duplicate=False,held=0,watched=0,elapsed=0):
        seed()
        store(CONTROL,state)
        if callback:
            store(CALLBACKS,ON_LINK)
            store(0x31cc,ON_LEDS)
            store(0x3210,ON_HELD)
        memory[0x31c8]=held
        memory[0x320b]=watched
        store(0x31dc,(fixture['now']-elapsed)&0xffffffff)
        store(0x6ad0,0xcafe0123)
        memory[0x6ae4]=available
        memory[0x6b48]=session
        memory[0x31e5]=ignore
        store(0x6a14,known)
        addr=b'\x11\x87\x01\x31\x29\xb9'
        for i in range(known):
            start=0x6a34+40*i
            memory[start:start+6]=addr if duplicate and not i else bytes([i])*6
        offset=queue(depth,98)
        store(offset,tag)
        memory[offset+34:offset+36]=b'\x01\x91'
        store(offset+36,0x11111111,destination)
        pack_into('<BBI6sBBB',memory,FRAME-RAM,rssi,0xee,remote,addr,kind,length,version)
        memory[FRAME-RAM+15:FRAME-RAM+69]=bytes(range(54))
        compare(EVENT,3,error,data,case=(kind,destination,length,available,
                                        version,depth,session,ignore,error))

    # Exercise all supported destination/reply mappings and mismatched tags.
    for kind,dest,tag,session,callback in product(range(9),(*range(10),0xff,0x100),
                                              (17,18),(0,1),(False,True)):
        prepare_frame(kind,dest,length=28 if kind==5 else 2,remote=tag,
                      session=session,callback=callback)

    for kind,avail,length,version in product((0,1,7,8,9),(0,12,13,14,66,67,255),
                    (0,1,2,27,28,53,54,55,255),(1,2,3)):
        prepare_frame(kind,length=length,available=avail,version=version)

    for depth,error,session,ignore,ptr in product((0,1),(0,1,255),(0,1),
                                                 (0,1),(0,FRAME)):
        prepare_frame(depth=depth,error=error,session=session,ignore=ignore,data=ptr)

    for signal,count,duplicate,length in product((0,39,40,41,127,128,215,216,217,255),
                                                 range(4),(False,True),(27,28,29)):
        prepare_frame(5,5,length=length,known=count,duplicate=duplicate,rssi=signal)
    for state in range(6):
        prepare_frame(3,3,state=state)
    for held,watched,elapsed,length,callback in product((0,1,2),(0,1),
                  (4999,5000,5001,0xffffffff),(1,2,3),(False,True)):
        prepare_frame(4,4,held=held,watched=watched,elapsed=elapsed,
                      length=length,callback=callback)

    # Feed real 2.4 GHz tagged reports through the shared queue. Verify the
    # ACK updates its low status byte alone, and that elapsed time wraps.
    chains=0
    for head,mode,tag,elapsed in product((0,98,99),(0,1),(0,0xffffffff),(0,1,17,0xffffffe0)):
        seed()
        item=queue(0,head)
        store(0x31d0,tag)
        store(0x5680,2)
        store(0x2f70,mode*128)
        compare(FORWARD,FRAME)
        if unpack('<II',memory[QUEUE:QUEUE+8])!=(head,(head+2)%100):
            raise ValueError('missing paired report')
        for index in range(2):
            offset=QUEUE+8+44*((head+index)%100)
            expected=bytearray(24)
            expected[0]=mode
            if not index:
                if mode: expected[11]=1
                else: expected[6]=0x28
            if memory[offset+6:offset+30]!=expected:
                raise ValueError(('forwarding',head,index,mode))
        store(item+36,(fixture['now']-elapsed)&0xffffffff)
        memory[item+35]=0x55
        pack_into('<BBI6sBBBB',memory,FRAME-RAM,0xe8,0,tag,b'ABCDEF',1,1,2,1)
        compare(EVENT,3,0,FRAME)
        if memory[item+34:item+36]!=b'\x01\x55' or \
           unpack('<II',memory[0x5898:0x58a0])!=(elapsed,1):
            raise ValueError(('ACK chain',head,mode,tag,elapsed))
        chains+=1
    expected={SCAN,FORWARD,RESET,ACK,PROBE,NEXT,HOP,TX_LOG,EVENT,LINK_LOG,
              POWER,STATUS,REQUEST,RANDOM,BURST,AUTO,ENQUEUE}
    if set(counts)!={hex(a) for a in expected}:
        raise ValueError('missing radio service')
    print('PASS RF link',sum(counts.values()),dict(counts),'including',chains,'tagged report chains')
