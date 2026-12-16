"""Differential link event and radio tests with synthetic data and clocks.
No firmware is executed outside the two RV32 virtual CPUs. Model the RF
peripherals as memory arrays and record ordered accesses and service calls.
"""
from pcmap import code, fixture
from collections import Counter
from random import Random
from struct import pack,unpack_from
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

ADVANCE,COMPLETE,START,CHOOSE=0x4d558,0x4d94e,0x4e132,0x4e508
CONTROL,CLASSIFY,PROCESS=0x50700,0x50cf2,0x50dfe
HOST,C,OUTPUT=RAM+0x6ea8,RAM+0x4000,RAM+0x4280
ISO,ISO_RECORDS=RAM+0x4300,RAM+0x4380
TIMER,MODEM,BANK=RAM+0x6100,RAM+0x6200,RAM+0x6300
CLOCK,ERROR=fixture(0x27100),fixture(0x27140)
POST,ABORT,SCAN,RADIO=0x50104,0x4d4e6,RAM+0xe2e,0x4264c

EMPTY=0x41c66
TX,RX,DATA,TXP,RXP=RAM+0x4800,RAM+0x4a00,RAM+0x4c00,RAM+0x4e00,RAM+0x4e20
LINK=RAM+0x6de4
FINISH,DECODE,EXTEND=RAM+0xc5e,RAM+0xc98,RAM+0x177c
UNAVAILABLE=tuple(range(0x41c46,EMPTY,4))

def ll_controller_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    rng=Random(0x4d558)
    counts=Counter()
    edges=Counter()
    def read(cpu,a,n): return bytes(cpu.mem_read(a,n))
    def put(a,data):
        for cpu in cpus: cpu.mem_write(a,data)
    def byte(a,v): put(a,bytes([v&255]))
    def short(a,v): put(a,pack('<H',v&65535))
    def word(a,v): put(a,pack('<I',v&0xffffffff))
    def tick_writes(cpu,access,addr,width,data,user):
        trace.append(('timer',addr-TIMER,width,data))
    # Keep timing calculations, deadline selection, channel math, and the
    # nested event advance intact. Only emulate shared external services.
    calls={CLOCK:0,ERROR:2,POST:3,ABORT:2,SCAN:2,RADIO:1,0x32172:2,0x324f0:1,
           0x4cfe4:1,0x4d092:1,0x4d18c:1,0x4ca08:2,0x4c9b2:2,0x329d8:2,
           0x4221e:1,0x3211a:2,0x32684:2,RAM+0x184e:1,RAM+0x18f4:1}
    # The control table and dispatch PC are real. Simulate individual
    # command handlers (tested separately); run all eight constant-return
    # handlers, transmit builders, queue staging and sequence logic here.
    targets=unpack_from('<41I',before,0x58fec-0x13000)
    assert tuple(code(cpus[1],pc) for pc in targets)==unpack_from('<41I',after,0x58fec-0x13000)
    callbacks=set(targets)-set(UNAVAILABLE)
    calls.update({a:1 for a in callbacks})
    calls.update({0x424de:4,0x41ffa:2,0x42078:2,0x42284:2,0x423d2:3,0x425d6:0,
                  0x46da2:4,0x32ac6:0,RAM+0x1842:0,RAM+0x149c:1,
                  RAM+0x16a0:1,FINISH:0,DECODE:4,EXTEND:1})
    trace=[]
    def service(cpu,pc,size,user):
        nonlocal clocks
        args=[cpu.reg_read(X0+10+i) for i in range(calls[pc])]
        value=0
        if pc==FINISH:
            # One receive/transmit exchange, optionally followed by a
            # second timed-out receive. Every timeout is a simulated IRQ.
            state=read(cpu,C+14,1)[0]
            cpu.mem_write(TIMER+0x64,bytes(4))
            if state==0xd1:
                done=0x81 if phase%4 and not any(t[0]==FINISH for t in trace) else 0x80
                cpu.mem_write(LINK,bytes([done]))
            elif state==0xd2:
                cpu.mem_write(LINK+1,bytes([phase%3!=0]))
            args.append(state)
        elif pc==DECODE:
            cpu.mem_write(args[2],bytes([phase&255]))
            cpu.mem_write(args[3],pack('<H',0xab00|phase))
            value=decode
        elif pc==EXTEND: value=int(phase%5==0)
        elif pc in callbacks:
            value=phase&1
            args.append(read(cpu,RX,12))
        elif pc==0x41ffa: value=int(phase%17==0)
        elif pc in (0x46da2,RAM+0x16a0): value=int(phase%4==3)
        elif pc==CLOCK:
            value=(now+clocks)&0xffffffff
            clocks+=1
        elif pc==POST: value=int(phase%7==0)
        elif pc==ABORT: value=phase&7
        elif pc==SCAN:
            out=args.pop()
            args.append(read(cpu,out,8))
            cpu.mem_write(out,scan)
        elif pc==0x329d8: value=divisor
        elif pc==0x4221e: value=phase%31
        elif pc in (RAM+0x184e,RAM+0x18f4): cpu.mem_write(C+0x136,bytes([phase%37]))
        trace.append((pc,*args,value))
        cpu.reg_write(X0+10,value)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    for cpu in cpus:
        for pc in calls: cpu.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
        cpu.hook_add(UC_HOOK_MEM_WRITE,tick_writes,begin=TIMER,end=TIMER+0x2ff)
        cpu.hook_add(UC_HOOK_MEM_WRITE,tick_writes,begin=0x40001000,end=0x400010ff)
    def run(entry,*args):
        nonlocal clocks,trace
        results=[]
        for cpu in cpus:
            clocks=0
            trace=[]
            saved=[(X0+i,0x21111*i) for i in (8,9,*range(18,28))]
            cpu.reg_write_batch(saved)
            try:
                value=invoke(cpu,entry,args,budget=200000)
            except Exception as err:
                raise ValueError((hex(entry),phase,hex(cpu.reg_read(PC)),trace[-6:])) from err
            assert all(cpu.reg_read(reg)==v for reg,v in saved)
            results.append((value if entry in (ADVANCE,CHOOSE,EMPTY,*UNAVAILABLE) else None,trace,
                            read(cpu,RAM+0x2418,0x7000-0x2418),read(cpu,0x40001000,0x100)))
        for part,(a,b) in enumerate(zip(*results)):
            if a==b: continue
            if part==0: raise ValueError((hex(entry),phase,'return',a,b))
            pos=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
            name='trace #'+str(pos) if part==1 else hex((RAM+0x2418 if part==2 else 0x40001000)+pos)
            raise ValueError((hex(entry),phase,name,a[pos:pos+5],b[pos:pos+5]))
        counts[entry]+=1
        edges.update(row[0] for row in trace)
        return results[0][0]
    clocks=0
    word(RAM+0x3224,CLOCK)
    word(RAM+0x32fc,TIMER)
    word(RAM+0x32f0,MODEM)
    word(RAM+0x3304,BANK)
    word(RAM+0x32e8,0x27700)
    word(RAM+0x33a8,PROCESS)
    for phase in range(768):
        scan=rng.randbytes(5)
        divisor=(0,500,1500,4000,10000)[phase%5]
        now=0xfffffff7 if phase%11==0 else 100000
        put(C,rng.randbytes(0x1d0))
        put(HOST,rng.randbytes(0x128))
        put(ISO,rng.randbytes(0x240))
        put(TIMER,rng.randbytes(0x300))
        word(HOST+0x50,ISO)
        word(ISO+40,ISO_RECORDS)
        byte(ISO+4,phase%3)
        word(HOST+0xa0,C)
        word(RAM+0x339c,2)
        word(RAM+0x6c18,0 if phase%7==0 else ERROR)
        byte(RAM+0x6c74,phase%7==0)
        hz=(32768,32000,64000,1600,10000)[phase%5]
        short(RAM+0x6c70,hz)
        word(RAM+0x6c6c,0xffffffff)
        byte(RAM+0x6c00,phase&15)
        byte(RAM+0x6c01,25)
        word(C+0x94,divisor)
        event=(65535,0,1,5,6,100,32767,33000)[phase%8]
        short(C+0x40,event)
        byte(C+10,0 if phase%19==0 else 0x11)
        byte(C+11,(phase//3)&1)
        byte(C+15,0 if phase%8==2 else 2|((phase&1)<<5))
        byte(C+16,0x4a if phase%9==0 else 1)
        flags=(1,2,16,32,51,0,3,17)[(phase//7)%8]
        byte(C+17,flags)
        for i,off in enumerate((0x5e,0x12e,0x14c)):
            short(C+off,event+(0,1,-1,0,0x8000)[(phase+i)%5])
        short(ISO_RECORDS+88*(phase%3)+28,event)
        byte(C+0x146,phase%3)
        byte(C+0x147,(phase//2)%3)
        short(C+0x46,event)
        if phase%11==0: short(C+0x58,0)
        run(ADVANCE,C)
        # Mixed deferred events verify delivery order and state transitions.
        word(C+0xa0,(0xffffffff,0,1<<(phase%16),rng.getrandbits(16))[phase%4])
        byte(C+0x1a,phase%2)
        byte(C+0x31,phase%5)
        byte(C+0x16a,rng.getrandbits(8)|2)
        byte(C+0x174,25 if phase%2 else 0)
        short(C+0x176,event-1)
        byte(C+0x135,255 if phase%5 else 1)
        if phase%2:
            byte(C+0x11,0)
            word(C+0xa4,0)
        run(COMPLETE,C)
        # Simulate on-time, expired, rescheduled, and latency-skipped events.
        byte(C+10,0 if phase%13==0 else 17)
        byte(C+15,7)
        byte(C+16,1)
        byte(C+17,0)
        byte(C+0x140,(phase//5)%2)
        byte(C+0x29,phase%19)
        short(C+0x3a,8*(1+phase%5))
        short(C+0x3c,phase%8)
        short(C+0x3e,200)
        short(C+0x80,0)
        short(C+0x86,phase%50)
        short(C+0x20,phase%16)
        short(C+0x22,phase)
        short(C+0x24,event-4)
        word(C+0x118,0 if phase%3 else OUTPUT)
        word(C+0xa4,0)
        word(C+0x8c,16)
        word(C+0x88,now-(1000000 if phase%4 or phase%8==0 else 1))
        delta=(-999999,-13,-5,0,5,25,60,1000)[phase%8]
        word(C+0x90,now+delta)
        run(CHOOSE,C,OUTPUT)
        word(HOST+0xa0,C)
        run(START)
    def frames():
        put(C,rng.randbytes(0x1d0))
        put(TX,rng.randbytes(0x700))
        put(TIMER,rng.randbytes(0x300))
        put(LINK,rng.randbytes(0x30))
        put(0x40001000,rng.randbytes(0x100))
        word(HOST+0xa0,C)
        short(HOST+0xb0,2)
        word(RAM+0x33a0,0)
        word(C+0x110,TX)
        word(C+0x114,RX)
        word(C+0x118,TXP)
        word(C+0x120,RXP if phase%3 else 0)
        for slot in (TXP,RXP):
            word(slot,0)
            word(slot+4,DATA)
            byte(slot+9,(0,1,128,129)[phase%4])
            short(slot+12,phase%80)
        byte(C+0x4e,32)
        byte(C+0x13,0)
        byte(C+0x146,phase%3)
        byte(C+0x147,(phase//3)%3)
        byte(C+0x136,phase%37)
        byte(C+0x2b,phase%3)
        word(C+0x100,4 if phase%2 else 0)
        word(C+0x108,1 if phase%3 else 0)
        word(C+0xa0,0)
        word(C+0xa4,0)
        word(C+0xa8,0)
        word(C+0x94,divisor)
        short(C+0x40,100 if phase%3 else 7)
        byte(C+0x135,phase%4)
        byte(C+0x174,1)
    # All procedure states, single pending bits, priority collisions,
    # direct frame delivery, retries, split ACL frames and empty queues.
    for phase in range(768):
        frames()
        byte(C+0x10,phase&255)
        byte(C+0x11,0 if phase<256 else phase&127)
        if phase%5==0: word(C+0x118,0)
        if phase>=256:
            byte(C+0x10,1)
            masks=(1<<(phase%32),rng.getrandbits(24),0x200,0x1000)
            word(C+0xa4,masks[phase//64%4])
            if phase>=512: word(C+0xa8,1<<(phase%16) if phase%32<16 else rng.getrandbits(14))
        if phase%31==0: byte(C+0x11,128)
        run(CONTROL,C)
        byte(C+0x13,64)
        run(CONTROL,C)
        if phase%2: word(C+0x110,0)
        assert run(EMPTY,C)==phase%2
        byte(C+0x174,phase%3!=0)
        put(C+0x130,bytes([255 if phase%2 else 0])*5)
        scan=(bytes(5),bytes([255]*5),rng.randbytes(5))[phase//4%3]
        run(CLASSIFY,C)
        if phase<8: assert run(UNAVAILABLE[phase],C)==1

    # Exercise every control opcode and verify that unsupported opcodes
    # advance the unknown-response path, with no controller hardware.
    for phase in range(512):
        frames()
        divisor=(0,2500,30000)[phase%3]
        word(C+0x94,divisor)
        word(TIMER+0x64,0)
        decode=(0,0,1,2,6,0,0,0)[phase%8]
        if phase<90:
            decode=0
            byte(C+14,0xd1)
            byte(LINK,0x81)
            byte(C+12,8)
            byte(C+15,3)
            byte(C+16,1)
            byte(C+17,0)
            byte(C+0x4c,0)
            put(RX,bytes([3,5,phase%45]))
        else:
            state=(0xd0,0xd1,0xd1,0xd2,0xd2,0xc0,0xd1,0xd0)[phase%8]
            byte(C+14,state)
            byte(C+15,(0,1,2,3,0x23,0x27)[phase%6])
            byte(C+16,(0x22,0x60,0x67,0x1c,0x27,1)[phase//5%6])
            byte(C+17,8 if phase%7==0 else 0)
            byte(C+0x19,phase%24)
            byte(C+0x4c,phase//2%4)
            byte(C+0x13,64 if phase%5 else 0)
            byte(C+0x1b,phase%4)
            byte(C+12,8 if phase%3 else 0)
            byte(LINK,(0x80,1,0x81,0,0x81,0x80,1)[phase%7])
            byte(LINK+1,phase%3!=0)
            put(RX,bytes([(2,3,6,7,11)[phase%5],phase%13,phase%48]))
            if phase%6==4: word(C+0xa0,0x2000)
        run(PROCESS)
    assert len(counts)==16 and not set(calls)-edges.keys(),set(calls)-edges.keys()
    print('PASS controller',sum(counts.values()),'cases,',len(counts),'functions,',
          sum(edges.values()),'boundary events',flush=True)
