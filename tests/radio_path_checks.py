"""Compare the controller, its callback handoffs and every peripheral
transaction in two RV32 emulators. The external clock and radio are fixtures."""
from pcmap import fixture, original
from collections import Counter
from itertools import product
from random import Random
from struct import pack,pack_into,unpack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

MODEM,TIMER,FRONT,BANK,IRQ = 0x4000c100,0x4000c200,0x4000c400,0x4000d000,0xe000e000
RESTORE,POWER,TRANSMIT,RECEIVE,PREAMBLE = 0x42102,0x4221e,0x42284,0x423d2,0x424de
RESUME,IDLE,OPERATION,TEST_CHANNEL,NEW_ADDRESS = 0x42530,0x425d6,0x4264c,0x4272e,0x4284e
REFRESH,INIT,PREPARE,SELECT,CLEAR = 0x42926,0x42a00,0x42a6e,0x42ac2,0x42b80
COMPLETE,CONFIGURE,PROBE = 0x42ba0,0x42d3e,0x42ede
LINK,EXCHANGE=0x6de4,0x6e20
CLOCK,NOTIFY=fixture(0x2f58c),fixture(0x2f58e)
TX,RX,FRAME,DATA,CONFIG=RAM+0x5400,RAM+0x5200,RAM+0x5600,RAM+0x5800,RAM+0x6ac8

def radio_path_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    traces={cpu:[] for cpu in cpus}
    polls=Counter()
    slots=Counter()
    random_words=Counter()
    rng=Random(0x42ede)
    counts=Counter()
    fixture={}
    # Run the actual idle, receive, transmit and select implementations.
    # The timer reads back zero after four polls. Completion can arrive
    # between polls by setting the flag just as the peripheral would.
    def io(cpu,op,address,size,value,user):
        if op==UC_MEM_READ:
            if address==TIMER+100:
                polls[cpu]+=1
                if fixture['signal'] and polls[cpu]==2:
                    cpu.mem_write(RAM+LINK+fixture['signal'],b'\1')
                if polls[cpu]>=4: cpu.mem_write(address,bytes(4))
            value=int.from_bytes(cpu.mem_read(address,size),'little')
        if address in (IRQ+0x68,IRQ+0x6c) and size==4:
            value=original(cpu,value&~1)|(value&1)
        traces[cpu].append((op,address,size,value&((1<<(8*size))-1)))

    arity={0x41c82:0,0x4eeb2:0,0x43196:4,0x32a5e:2,0x32a82:2,0x43d18:0,
           0x43f4c:0,0x43e8a:0,0x43f16:0,0x200013d6:2,0x2000149c:1,
           0x20000c98:4,0x20000d36:3,0x20001300:0,0x32ac6:0,0x3211a:2,
           NOTIFY:3,CLOCK:0}
    def service(cpu,address,size,user):
        args=[cpu.reg_read(X0+10+i) for i in range(arity[address])]
        value=0
        if address==0x43196:
            value=fixture['reject']
        elif address==0x32a5e:
            value=0x42
        elif address==0x32a82:
            random_words[cpu]+=1
            n=random_words[cpu]
            value=fixture['middle'] if n==1 else (0 if fixture['fallback'] else 0x3456)
        elif address==0x200013d6:
            value=FRAME if fixture['allocate'] else 0
        elif address==0x20001300:
            value=(0,15,0xffff,16)[min(3,slots[cpu])]
            slots[cpu]+=1
        elif address==0x20000c98:
            if cpu.mem_read(args[2],1)!=bytes(1): raise ValueError('level not reset')
            cpu.mem_write(args[2],bytes([0xcd]))
            args[2]='level'
            value=fixture['decode']
        elif address==NOTIFY:
            if args[2]: args.append(bytes(cpu.mem_read(args[2],8)))
        elif address==CLOCK:
            value=fixture['now']
        elif address==0x20000d36:
            args.append(bytes(cpu.mem_read(TX,32)))
            if fixture['reply']: cpu.mem_write(RAM+LINK+3,b'\1')
        traces[cpu].append((address,*args,value))
        cpu.reg_write(X0+10,value)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    for cpu in cpus:
        cpu.mem_map(0x4000c000,8192)
        cpu.mem_map(IRQ,4096)
        for start,size in ((0x40001000,0x80),(0x4000c000,8192),(IRQ,4096)):
            cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,io,begin=start,end=start+size-1)
        for address in arity:
            cpu.hook_add(UC_HOOK_CODE,service,begin=address,end=address)

    memory=bytearray(0x8000)
    def store(offset,*words):
        pack_into('<'+'I'*len(words),memory,offset,*words)
    def seed(connected=True,options=1,flags=0,mode=0,frequency=2456000):
        memory[0x6be8:0x6f50]=bytes(0x6f50-0x6be8)
        store(0x3224,CLOCK)
        store(0x32ec,0x4000c300,MODEM,rng.randrange(2),RAM+0x4f00 if connected else 0,
              TIMER,0,BANK)
        store(0x4f00,FRONT,FRONT+4,0x410,FRONT+8,FRONT+12,0x28)
        store(0x6be8,RX)
        store(0x6c6c,0xa8c00000)
        memory[LINK+7]=mode
        memory[LINK+10]=32
        store(LINK+20,TX,RX)
        memory[LINK+28:LINK+30]=bytes([options,7])
        store(LINK+32,frequency,0x33445566,0x555555,NOTIFY)
        memory[LINK+53:LINK+58]=bytes([40,8,17,23,28])
        store(EXCHANGE,0x08070605,FRAME,0x4500,flags,3)
        store(0x6f24,RAM+0x4e00)
        store(0x6f38,RAM+0x4e10)
        memory[FRAME-RAM:FRAME-RAM+2]=bytes([1,17])
        memory[DATA-RAM:DATA-RAM+256]=bytes(range(256))
        memory[RX-RAM:RX-RAM+8]=bytes([6,5,4,3,2,1,0,0])
        memory[TX-RAM:TX-RAM+260]=bytes(260)
        memory[0x6bfc]=rng.randrange(64)
        fixture.update(signal=0,reply=False,reject=0,middle=0x6543,fallback=False,
                       allocate=True,decode=0,now=0x4b50,command=0,timeout=5)
    def compare(entry,*args):
        results=[]
        registers=bytearray(rng.randbytes(0x2000))
        pack_into('<I',registers,0x200,fixture['command'])
        pack_into('<I',registers,0x264,fixture['timeout'])
        for cpu in cpus:
            traces[cpu].clear()
            polls[cpu]=slots[cpu]=random_words[cpu]=0
            cpu.mem_write(RAM+0x2418,bytes(memory[0x2418:0x7400]))
            cpu.mem_write(0x4000c000,bytes(registers))
            cpu.mem_write(0x40001000,bytes([0xa6])*128)
            cpu.mem_write(IRQ,bytes(4096))
            result=invoke(cpu,entry,args,budget=200000)
            results.append(result if entry in (POWER,NEW_ADDRESS,CLEAR,CONFIGURE,PROBE) else None)
        a,b=cpus
        if traces[a]!=traces[b]:
            left,right=traces[a],traces[b]
            spot=next((i for i,(u,v) in enumerate(zip(left,right)) if u!=v),
                      min(len(left),len(right)))
            raise ValueError(('radio I/O',hex(entry),args,counts[hex(entry)],spot,
                              left[spot:spot+3],right[spot:spot+3]))
        if results[0]!=results[1]:raise ValueError(('radio result',hex(entry),args,results))
        for region,size in ((RAM+0x2418,0x7400-0x2418),(0x4000c000,0x2000)):
            first,second=a.mem_read(region,size),b.mem_read(region,size)
            if first!=second:
                raise ValueError(('radio state',hex(entry),args,counts[hex(entry)],
                                  [(hex(region+i),x,y)for i,(x,y) in enumerate(zip(first,second))
                                   if x!=y][:15]))
        memory[0x2418:0x7400]=a.mem_read(RAM+0x2418,0x7400-0x2418)
        counts[hex(entry)]+=1
        return results[0]

    seed()
    for x in range(-128,128): compare(POWER,x&0xffffffff)
    for x in range(128):
        seed()
        fixture['middle']=rng.randrange(65536) if x else 0
        fixture['fallback']=not x
        compare(NEW_ADDRESS)
        if not x and random_words[cpus[0]]!=255:raise ValueError('fallback retry count')
    for front,phy,length in product((False,True),range(4),(0,1,28,64,251,255)):
        seed(front)
        compare(TRANSMIT,phy,length)
        compare(RECEIVE,phy,length,0)
        compare(RECEIVE,phy,length,length+3)
        compare(PREAMBLE,phy&1,length,0xa5,phy>>1)
        fixture['reply']=bool(length & 1)
        compare(TEST_CHANNEL,17,phy&1,length,phy)
        compare(IDLE)
        compare(CLEAR)
        compare(RESTORE)
        compare(PREPARE)
    for previous,mode,requested,valid in product((3,6,7,8),(0,3,6,7,8),(6,7,13),(0,1)):
        seed(mode=mode)
        memory[LINK+8:LINK+10]=bytes([previous,valid])
        fixture['command']=1
        fixture['reject']=valid
        memory[0x4e0b]=memory[0x4e17]=valid
        compare(RESUME)
        compare(OPERATION,requested)
    for start_mode in (0,4,9):
        seed(mode=start_mode)
        compare(REFRESH)
        compare(INIT)
    for channel in range(64):
        seed(options=channel&3,frequency=rng.getrandbits(32))
        memory[LINK+29]=channel
        for flags in (0,1,2,17,33):
            compare(SELECT,0xff,flags)

    # Configuration boundaries, callback rejection, default fields, existing
    # frame release, reallocation and allocation failure. Frequency in kHz.
    frequencies=(0,1,2389999,2390000,2402000,2403999,2404000,2425999,2426000,
                 2426001,2479999,2480000,2490000,2490001,0xffffffff)
    for frequency,options,callback,old,allocate in product(
            frequencies,(0,1,0x40,0x41),(0,NOTIFY),(0,FRAME),(False,True)):
        seed()
        memory[CONFIG-RAM:CONFIG-RAM+32]=rng.randbytes(32) if old else bytes(32)
        memory[CONFIG-RAM]=options
        store(CONFIG-RAM+4,frequency,0x88123456,0x555555,callback)
        store(EXCHANGE+4,old)
        fixture['allocate']=allocate
        compare(CONFIGURE,CONFIG)

    for options,sent,reply,signal,timeout,status in product(
            (0,1,0x31,0x81),(0,1),(0,1),(0,2,3),(0,7),(0,7,255)):
        seed(options=options,flags=2)
        memory[LINK+2:LINK+4]=bytes([sent,reply])
        if options==0x31: memory[RX-RAM]=7
        fixture.update(signal=signal,timeout=timeout,decode=status)
        compare(COMPLETE)

    # Full probe path down to frame construction, wrapping timestamp, timer
    # programming and registered completion callback. CLOCK is an injected
    # counter. Run all channel selection and task state logic in firmware.
    full=0
    for frequency,flags,options,length,wrap in product(
            frequencies,(0,2),(0,1,8,0x40,0x43,0x59),(0,23,251),(0,1)):
        seed(options=options,flags=flags,frequency=frequency)
        fixture.update(now=0x4400 if wrap else 0x4ad0,command=wrap)
        if frequency==1: store(LINK+36,0)
        result=compare(PROBE,DATA if length else 0,length,0x17,6)
        if not result:
            target=unpack('<I',memory[0x6c4c:0x6c50])[0]
            if target!=COMPLETE:raise ValueError(('probe callback target',hex(target)))
            memory[LINK+2:LINK+4]=b'\x01\x01'
            compare(target)
            full+=1
    expected={RESTORE,POWER,TRANSMIT,RECEIVE,PREAMBLE,RESUME,IDLE,OPERATION,TEST_CHANNEL,
              NEW_ADDRESS,REFRESH,INIT,PREPARE,SELECT,CLEAR,COMPLETE,CONFIGURE,PROBE}
    if set(counts)!={hex(a) for a in expected}:raise ValueError('missing radio path')
    print('PASS radio path',sum(counts.values()),dict(counts),'including',full,
          'probe and completion chains')
