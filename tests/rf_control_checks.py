"""Offline RV32 tests of keyboard-side 2.4 GHz control, queue and RAM transfer.

Execute the queue, report builder, event dispatcher, packet callbacks, matching,
retry and record logic in both images. The radio, timer, clock, storage and log
sinks are deterministic fixtures. All frames and IDs here are synthetic.
"""
from pcmap import fixture as fake
from collections import Counter
from itertools import product
from random import Random
from struct import pack
import re
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

LINK, TASK, OPEN, CLOSE = 0x30420,0x31370,0x3194e,0x31c1e
RX, TX, REPORT, EVENT = RAM+0x2226,RAM+0x226a,0x30274,0x2f63e
QUEUE, ENTRY = 0x58dc,0x58e4
PAYLOAD, REPLY = RAM+0x5000,RAM+0x5100
PRINT, STORE, READ, WRITE, REFRESH = 0x2951c,RAM+0x14e,RAM+0x2178,RAM+0x2128,RAM+0x21da
CLOCK, SAVE, RESTORE = RAM+0x2066,0x20e16,0x20e32
ARM, CLEAR, CANCEL, TIME_LEFT, POST = 0x3228e,0x324a6,0x32144,0x32548,0x3211a
SETUP, CONF, POWER, SEND, RECEIVE = 0x43c9a,0x42d3e,0x45366,0x42ede,0x43196
ON_LOSS, ON_LINK, ON_LEDS = map(fake,(0x2d510,0x2d512,0x2d61e))
MASK = 0xffffffff

def rf_control_diff(before, after, init, invoke):
    pair = [init(image) for image in (before,after)]
    rng = Random(0x075247)
    results = Counter()
    traces = {c:[] for c in pair}
    records = {}
    base = bytes(pair[0].mem_read(RAM+0x2418,0x7000-0x2418))
    args_at = {
        PRINT:1, READ:1, WRITE:1, REFRESH:0, STORE:4, CLOCK:0, SAVE:1, RESTORE:1,
        ARM:3, CLEAR:2, CANCEL:2, TIME_LEFT:2, POST:2, SETUP:0, CONF:1, POWER:1,
        SEND:4, RECEIVE:4, ON_LOSS:1, ON_LINK:1, ON_LEDS:1, 0x327a8:1,
        0x43910:0, RAM+0x1e24:1, 0x20a30:0
    }
    def cstring(cpu,address):
        return bytes(cpu.mem_read(address,min(96,RAM+0x8000-address))).split(b'\0',1)[0]

    def service(cpu,addr,_,unused):
        def arg(i):
            if i < 8: return cpu.reg_read(X0+10+i)
            return int.from_bytes(cpu.mem_read(cpu.reg_read(X0+2)+4*(i-8),4),'little')
        args = [arg(i) for i in range(args_at[addr])]
        value = replies.get(addr,0)
        if addr == PRINT:
            fmt = cstring(cpu,args[0]).replace(b'%%',b'')
            # Include stack varargs on long RFL diagnostic records. Compare
            # string values rather than private stack buffer addresses.
            for i,spec in enumerate(re.findall(rb'%[.0-9l]*([udxsX])',fmt),1):
                a = arg(i)
                args.append(cstring(cpu,a) if spec == b's' else a)
        elif addr == READ:
            cpu.mem_write(args[0],records[cpu])
            args = []
        elif addr == WRITE:
            records[cpu] = bytes(cpu.mem_read(args[0],48))
            args = [records[cpu]]
        elif addr == STORE:
            if args != [6,0x7f018,RAM+0x6b8c,0]: raise ValueError(('storage command',args))
            cpu.mem_write(args[2],b'\x20\x7f\x32\x45\xaa\x74')
        elif addr == CONF:
            args.append(bytes(cpu.mem_read(args[0],32)))
        elif addr == SAVE:
            cpu.mem_write(args[0],pack('<I',0x19283746))
            args = []
        elif addr == SEND:
            args.append(bytes(cpu.mem_read(args[0],args[1])))
        elif addr == CLOCK:
            value = now
        traces[cpu].append((addr,*args))
        cpu.reg_write(X0+10,value & MASK)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    for c in pair:
        for endpoint in args_at: c.hook_add(UC_HOOK_CODE,service,begin=endpoint,end=endpoint)
    saved = [(X0+i,i*0x1234567) for i in (8,9,*range(18,28))]

    def poke(offset,data):
        for c in pair: c.mem_write(RAM+offset,data)
    def byte(off,v): poke(off,bytes([v]))
    def word(off,v): poke(off,pack('<I',v & MASK))
    def read(off,n=1):
        return int.from_bytes(pair[0].mem_read(RAM+off,n),'little')

    def reset(*,state=0,depth=0,head=0,channel=18,auto=1,logging=0,wait=0,
              callback=1,stamp=0,retries=0,kind=0,packet_size=8,flags=0,
              record=None,time=12000,pending=0):
        nonlocal now,replies
        now = time & MASK
        replies = {0x327a8:3,0x20a30:rng.getrandbits(32)}
        poke(0x2418,base)
        for start,n in [(0x2e7c,24),(0x31bc,88),(0x58c0,28),(0x6a14,0x1d4)]:
            poke(start,rng.randbytes(n))
        byte(0x2e7c,auto)
        word(0x2e80,8000)
        word(0x2e84,state)
        byte(0x2e88,255)
        word(0x2e90,3)
        word(0x31bc,ON_LINK if callback else 0)
        word(0x31c0,ON_LOSS if callback else 0)
        word(0x31c4,now-6001)
        word(0x31cc,ON_LEDS if callback else 0)
        word(0x31d4,now-700)
        byte(0x31d8,1)
        word(0x31e0,0)
        poke(0x31e4,bytes(2))
        poke(0x31f0,bytes(2))
        byte(0x31fc,0)
        poke(0x3208,bytes([pending,wait,wait,0]))
        word(0x320c,0)
        word(0x3210,0)
        word(0x6a14,0)
        byte(0x6ac9,channel)
        poke(0x6b40,bytes([int(state==0),int(state==1),0,logging]))
        byte(0x6b48,1)
        word(0x6ad8,EVENT)
        poke(QUEUE,pack('<II',head,(head+depth)%100))
        offset = ENTRY+44*head
        poke(offset,pack('<IH28sBBII',37,packet_size,rng.randbytes(28),flags,retries,
                         stamp & MASK,kind))
        if record is None: record=rng.randbytes(48)
        for c in pair:
            records[c]=record
            c.reg_write_batch(saved)

    def compare(label,entry,args,*,returns=True):
        out=[]
        for c in pair:
            traces[c].clear()
            try: value=invoke(c,entry,args,budget=120000)
            except Exception as e:
                raise ValueError((label,results[label],hex(entry),args,pair.index(c),
                                  hex(c.reg_read(PC)),traces[c][-4:])) from e
            if any(c.reg_read(reg)!=expected for reg,expected in saved):
                raise AssertionError((label,'saved registers',hex(entry)))
            out.append((value if returns else None,traces[c][:],records[c],
                        bytes(c.mem_read(RAM+0x2418,0x7000-0x2418))))
        ref,lab=out
        if ref!=lab:
            first=next((i for i,(x,y) in enumerate(zip(ref[1],lab[1])) if x!=y),
                       min(len(ref[1]),len(lab[1])))
            changed=[(hex(0x2418+i),a,b) for i,(a,b) in enumerate(zip(ref[3],lab[3])) if a!=b]
            raise ValueError((label,results[label],hex(entry),args,ref[0],lab[0],
                              ref[1][first:first+3],lab[1][first:first+3],
                              'record equal',ref[2]==lab[2],changed[:12]))
        results[label]+=1
        return ref[0],ref[1]

    now,replies=0,{}
    for channel,known,default,buffer,config in product((255,8,18),(0,1,255),(0,1),(0,1),(0,3)):
        record=bytearray(rng.randbytes(48))
        record[20:25]=pack('<IB',0x71764129 if default else 0x332211aa,channel)
        record[26]=known
        reset(state=1,depth=2,head=99,record=bytes(record))
        word(0x320c,buffer)
        replies[CONF]=config
        result, trace=compare('open',OPEN,(0x98765432,1))
        pairing=channel==255 or (channel==8 and default) or not known
        assert result==config and trace[-1]==(ARM,3,256 if pairing else 8,8 if pairing else 1)
        assert read(0x6ad8,4)==EVENT and read(0x320d)==buffer
    for depth,auto,mode in product((0,1,2,98,99),(0,1),(0,1)):
        reset(depth=depth,head=98,wait=mode)
        byte(0x31e4,auto)
        compare('close',CLOSE,(),returns=False)
        assert read(QUEUE,4)==read(QUEUE+4,4)
    for status in (0,1,2,127):
        reset()
        replies[RECEIVE]=status
        compare('receive',RX,(),returns=False)
    for size,first,mode,power,status,send in product((0,1,8,20,28),(0,1),(0,1),(0,1),(0,18),(0,3)):
        reset(wait=mode,packet_size=size,kind=4)
        replies.update({POWER:status,SEND:send,RECEIVE:send})
        byte(0x2e8a,12 if power else 11)
        byte(0x2e8b,12)
        _,trace=compare('transmit',TX,(RAM+ENTRY,first),returns=False)
        assert sum(a[0]==POWER for a in trace)==1-power
        assert any(a[0]==SEND and a[2]==size+14 for a in trace)
    reset()
    compare('transmit',TX,(0,1),returns=False)
    for event in (2,8,16,32,64,128,256,512,2048,8192,16384,32768,0,0x1400):
        for i in range(96):
            state=i%4
            depth=(0,1,3,99)[i//4%4]
            reset(state=state,depth=depth,head=98,kind=(0,7,8,3)[i//16%4],
                  auto=i//3%2,wait=i//2%2,logging=i%2,callback=i//5%2,
                  time=(100,12000,0xffffffff)[i%3])
            replies[CONF]=i%3
            replies[TIME_LEFT]=i//4%2
            byte(0x31e4,i//7%2)
            byte(0x31f0,(0,1,2,0,20)[i//3%5])
            byte(0x31d8,i//4%2)
            word(0x31d4,now-(699,700,701,0)[i//2%4])
            word(0x31e0,(0,2,3,4,0x7fffffff)[i%5])
            word(0x31b0,i%5)
            byte(0x6b48,i//6%2)
            word(0x320c,(0,1,0x100,0x101)[i//3%4])
            byte(0x2e88,(255,0,23)[i//7%3])
            byte(0x6b41,i//3%2)
            byte(0x6b42,i//17%2)
            if event==32768:
                word(0x6a14,i%4)
                for j in range(3):
                    peer=0x6a18+j*40
                    if i//4%2: poke(peer+28,bytes(6))
                    word(peer+36,((11,9,15),(5,5,6),(25,15,4),(65535,65536,65537),
                                    (2,0xffffffff,1))[i//8%5][j])
            compare('link',LINK,(event,))

    # Snapshot statistics, including wrapping 32-bit counters. Logging alone
    # must never affect the packet queue or the returned event mask.
    for state,elapsed,changed,sent,retries in product((0,1,2,3,4,5,257),(4999,5000),
                                                  (0,1,2,3,4),(0,17,0xffffffff),(0,9,0xffffffff)):
        reset(state=state,logging=1,time=2300)
        word(0x31ec,now-elapsed)
        byte(0x2e89,(state+int(changed==4))&255)
        poke(0x6ae8,bytes(pair[0].mem_read(RAM+0x6b18,48)))
        if 1 <= changed <= 3: word(0x6ae4+4*changed,0)
        word(0x6af8,read(0x6b28,4)-sent)
        word(0x6afc,read(0x6b2c,4)-retries)
        byte(0x6b42,changed%2)
        returned,trace=compare('statistics',TASK,(3,0))
        expected=(elapsed>=5000 or changed or state>255)
        assert returned==0 and any(t[0]==SAVE for t in trace)==bool(expected)

    for state,age,retries,hop_age,depth in product((0,1,2,3),(0,4,5,6,0xfffffff0),
                                            (0,8,9,12,13,14,49,50,51,255),(6000,6001),(1,2)):
        reset(state=state,time=2,wait=depth%2,head=99,depth=depth,stamp=2-age,
              retries=retries,kind=(0,7,8)[retries%3])
        word(0x31c4,now-hop_age)
        replies[TIME_LEFT]=int(retries==8)
        compare('retry',TASK,(3,1))
    for mode,pending,age,next_mode,flags in product((0,1),(0,1),(0,1,4,5,6,7),(0,1),(0,1)):
        reset(depth=2,wait=mode,time=2,pending=pending,flags=flags)
        byte(0x320a,next_mode)
        byte(0x31fc,1)
        word(0x31f4,now-age)
        compare('mode',TASK,(3,1))
    for mode,pending,status in product((0,1),(0,1),(0,1,2)):
        reset(wait=mode,pending=pending)
        byte(0x31f1,status)
        ret,_=compare('resume',TASK,(3,5))
        assert ret==1 and not read(0x3208)

    # Exercise paired and unpaired task startup through each RF frame
    # boundary. Keep queue indices, task state and the 48-byte record alive
    # across the full sequence. Only the simulated user payload is injected.
    def task(event):
        ret,trace=compare('integrated task',TASK,(3,event))
        assert ret==0
        return trace
    def callback(event):
        compare('integrated callback',EVENT,(event,0,REPLY),returns=False)
    def deliver(kind,body):
        sequence=read(0x6b88,4)
        packet=pack('<bBI6sBBB',-42,0,sequence,b'peer42',kind,len(body),2)+body
        poke(REPLY-RAM,packet)
        byte(0x6ae4,len(packet)-2)
        callback(3)
        assert read(ENTRY+44*read(QUEUE,4)+34)==1
    def send(kind):
        nonlocal now
        now+=10
        trace=task(1)
        sends=[s for s in trace if s[0]==SEND]
        assert len(sends)==1 and sends[0][5][10]==kind
        if read(0x3209):
            assert read(0x3208)==1
            callback(1)
            task(4)
        assert read(0x3208)==0
        return sends[0][5]
    def pop():
        task(1)
        assert read(QUEUE,4)==read(QUEUE+4,4)

    for mode,pairing,kind in product((0,1),(0,1),(0,1,2)):
        record=bytearray(48)
        record[20:25]=pack('<IB',0x12345678,255 if pairing else 18)
        record[26]=1
        reset(state=1,record=bytes(record))
        compare('integrated open',OPEN,(0,0))
        byte(0x3209,mode)
        if pairing:
            task(256)
            task(512)
            frame=send(5)
            assert frame[21:30]==b'Air75 V3\0'
            offer=pack('<B3xI20s',22,0x1020304,b'dongle')
            deliver(5,offer)
            pop()
            task(32768)
            assert read(0x6ac9)==22
        task(8)
        send(3)
        deliver(3,b'')
        pop()
        task(16)
        assert read(0x2e84,4)==0
        # A keyboard frame with a synthetic modifier, or consumer action
        # and release. The report body must survive queueing and transmission.
        for payload in ((b'\x08'+bytes(7),b'\x04\x9f\x02',bytes(8))[kind],bytes(8)):
            poke(PAYLOAD-RAM,payload)
            result,trace=compare('integrated enqueue',REPORT,(0,PAYLOAD,len(payload)))
            assert result==1
            frame=send(0)
            assert frame[13:13+len(payload)]==payload
            deliver(1,b'\x02')
            pop()
        byte(0x2e88,32)
        task(2048)
        request=send(7)
        assert request[13]==32
        deliver(7,request[13:41])
        pop()
        task(8192)
        assert read(0x6ac9)==32
        send(8)
        deliver(8,b'')
        pop()
        task(64)
        task(128)
        assert read(0x2e84,4)==1
        compare('integrated close',CLOSE,(),returns=False)

    # With a fixed online state, verify all event masks and the exact
    # priority order. No RF or task callback advances pending work here.
    reset(depth=0,logging=0)
    priority=(4,1,2,8,16,32,64,128,512,2048,16384,256,8192,32768)
    image=bytes(pair[0].mem_read(RAM+0x2418,0x7000-0x2418))
    for events in range(65536):
        poke(0x2418,image)
        ret,_=compare('task masks',TASK,(3,events))
        first=next((bit for bit in priority if events & bit),0)
        if ret!=(events^first if first else 0):
            raise ValueError(('event priority',events,first,ret))

    # Exhaust the circular queue index combinations, including both sides
    # of wrap, and compare the storage of the queue head after pop.
    for head,tail in product(range(100),repeat=2):
        poke(QUEUE,pack('<II',head,tail))
        expected=((tail-head)%100, RAM+ENTRY+44*head if head!=tail else 0,
                  (head+1)%100 if head!=tail else head)
        for c in pair:
            size=invoke(c,0x2cf88,(RAM+QUEUE,))
            front=invoke(c,0x2cf6e,(RAM+QUEUE,))
            invoke(c,0x2d04a,(RAM+QUEUE,))
            advanced=int.from_bytes(c.mem_read(RAM+QUEUE,4),'little')
            if (size,front,advanced)!=expected:
                raise ValueError(('ring',head,tail,size,front,advanced))
        results['ring states']+=1

    for i in range(256):
        word(0x5890,0xffffffff-i)
        word(0x5894,i)
        word(0x58a0,(65535-i)<<16 | rng.getrandbits(16))
        word(0x58a4,0xffffffff)
        compare('samples',0x2f1e8,(i,),returns=False)
        compare('samples',0x2f1d8,(),returns=False)
        compare('samples',0x2f230,(),returns=False)
        poke(0x6ac8,rng.randbytes(32))
        compare('radio defaults',0x2c8a2,(RAM+0x6ac8,),returns=False)
        compare('network word',0x2c90a,(RAM+0x6ac8+i%28,))
        word(0x31b4,rng.getrandbits(32))
        compare('sample rate',0x2f240,())

    print('PASS RF control',sum(results.values()),dict(results),flush=True)
