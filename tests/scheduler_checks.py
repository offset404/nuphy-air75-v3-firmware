"""Direct CPU comparisons for the clock and scheduler, including live pool
allocation, message ownership, expiry, callbacks and posting during dispatch.
Only hardware services and external callback implementations are simulated."""
from collections import Counter
from random import Random
from struct import pack, unpack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

def scheduler_diff(before,after,init,invoke):
    cpus=tuple(map(init,(before,after)))
    first,second=cpus
    rng=Random(0x31d8c)
    counts=Counter()
    logs={c:[] for c in cpus}
    heap,settings,token=RAM+0x3a30,RAM+0x7100,RAM+0x71f0
    ticks,entropy,sample,prepare,error,sleep,work,task,one,two,three=range(RAM+0x7400,RAM+0x74b0,16)
    arity={ticks:0,entropy:0,sample:0,prepare:0,error:2,sleep:1,work:1,task:2,
           one:0,two:0,three:0,0x42102:0,0x42a6e:0,0x42530:0,0x42926:0}
    replies={ticks:0,entropy:0x98765432,sample:0,sleep:0}
    callback_events=0
    cancel=0
    flags=0
    def u32(c,a):return unpack('<I',c.mem_read(a,4))[0]
    def put(a,data):
        for c in cpus:c.mem_write(a,data)
    def word(a,value):put(a,pack('<I',value&0xffffffff))
    def half(a,value):put(a,pack('<H',value&0xffff))
    def byte(a,value):put(a,bytes((value,)))
    def call(c,address,size,user):
        args=tuple(c.reg_read(X0+10+i) for i in range(arity[address]))
        logs[c].append((address,*args))
        if address==task:
            # A handler is allowed to cancel old bits and post new ones.
            i=args[0]
            c.mem_write(RAM+0x3220,pack('<H',cancel))
            c.mem_write(u32(c,RAM+0x3218)+2*i,pack('<H',callback_events))
            if flags: c.mem_write(RAM+0x6c4c,pack('<I',one))
        if address==sleep:
            base=u32(c,RAM+0x3304)
            if u32(c,RAM+0x6dfc) and u32(c,base+8)&0x330000:
                raise ValueError('unmasked radio in sleep callback')
        c.reg_write(X0+10,replies.get(address,0))
        c.reg_write(PC,c.reg_read(X0+1))
    def bus(c,op,address,width,value,user):
        logs[c].append((op,address,width,value if op==17 else 0))
    for c in cpus:
        c.mem_map(0x4000c000,4096)
        # Valid instruction boundaries for synthetic external callback PCs.
        # Hooks consume the calls before any callback instruction executes.
        c.mem_write(ticks,bytes(first.mem_read(0x31e9c+4,2))*88)
        for address in arity:
            c.hook_add(UC_HOOK_CODE,call,begin=address,end=address)
        for a in (0x40001038,0x4000c20c,0x4000c268):
            c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,bus,begin=a,end=a+3)
    def run(group,addr,*args,returns=True,want=None):
        results=[]
        for c in cpus:
            logs[c].clear()
            try: results.append(invoke(c,addr,args,budget=350000))
            except Exception as e:
                raise ValueError((group,hex(addr),args,hex(c.reg_read(PC)),logs[c][-10:])) from e
        label=(group,hex(addr),args,counts[group])
        if returns and (results[0]!=results[1] or (want is not None and results[0]!=want)):
            raise ValueError((label,'return',results,want))
        if logs[first]!=logs[second]:
            raise ValueError((label,'trace',logs[first][:20],logs[second][:20]))
        for a,n in ((RAM+0x2418,0x7400-0x2418),(0x4000c000,0x300)):
            x,y=[c.mem_read(a,n) for c in cpus]
            if x!=y:
                raise ValueError((label,[(hex(a+i),u,v)for i,(u,v) in enumerate(zip(x,y))if u!=v][:12]))
        counts[group]+=1
        return results[0]
    def setup():
        put(RAM+0x2ee0,bytes(0x40f4))
        put(heap,rng.randbytes(0x1800))
        put(settings,pack('<IH',heap,0x1800)+bytes(54))
        run('setup',0x327e0,settings,want=0)
        for i in range(3,7):
            run('register',0x327a8,task,want=i)
        word(RAM+0x3224,ticks)
        put(RAM+0x6c68,pack('<IIHHI',ticks,0xa8c00000,32768,50,0))
        word(RAM+0x6c18,error)
        return tuple(u32(first,RAM+i) for i in (0x3218,0x321c,0x3230))
    events,arena,handlers=setup()
    # Compare successive clock readings and their conversions, including
    # wraps, validation failures, and the high and low oscillator choices.
    for mode in range(256):
        byte(RAM+0x6bfe,mode)
        byte(RAM+0x6c01,0 if mode&2 else 20)
        word(RAM+0x6c14,prepare if mode&4 else 0)
        word(0x40001038,rng.randrange(0xa8c00000))
        word(RAM+0x6c3c,rng.randrange(1<<32))
        run('oscillator',0x32b28,0,want=0)
        word(0x4000c268,rng.randrange(1<<32))
        word(RAM+0x6c40,rng.randrange(1<<32))
        run('elapsed',0x320ec)
    for fault in range(6):
        fields=[ticks,0xffffffff,32000,800,0]
        if fault<5: fields[fault]=int(fault==4)
        put(settings,pack('<IIHHB3s',*fields,b'abc'))
        run('clock_config',0x32b28,settings,want=int(fault<5))
    word(RAM+0x6c14,0)
    for hz in (1,1600,31250,32000,32768,65535):
        half(RAM+0x6c70,hz)
        for now in (0,1,0,0x1000,0x1000,0xfffffff0,0xfffffff1,2,3):
            replies[ticks]=now
            run('elapsed',0x320ec)
    for ppm in (*range(0,510),65535):
        half(RAM+0x6c72,ppm)
        run('accuracy',0x32a18)
        for peer in range(8):run('drift',0x329d8,0,peer)
    for old in (0,1,25,1234,65000):
        for change in (-24,-21,-20,0,20,21,100,65536):
            for hook in (0,prepare):
                word(RAM+0x6c10,sample)
                word(RAM+0x6c14,hook)
                half(RAM+0x6c2c,old)
                replies[sample]=(old+change)&0xffffffff
                run('calibration',0x32ac6,returns=False)
    word(RAM+0x6c10,0)
    run('calibration',0x32ac6,returns=False)
    for source in (0,ticks,entropy):
        word(RAM+0x6c08,entropy if source==entropy else 0)
        word(RAM+0x3224,ticks if source else 0)
        for _ in range(120):
            lo,hi,replies[ticks],replies[entropy]=(rng.getrandbits(32) for _ in range(4))
            for a in (0x31fc4,0x32a5e,0x32a82,0x32aa6):
                run('random',a,lo,hi)
    # A shared queue mixes destinations; the last dequeue clears MESSAGE.
    events,arena,handlers=setup()
    run('send',0x31e3a,5,0,want=5)
    run('release',0x31d60,0,want=5)
    run('allocate',0x31d8c,0,want=0)
    for i in range(144):
        recipient=rng.randrange(9)
        buf=run('allocate',0x31d8c,1+rng.randrange(80))
        if buf:
            run('send',0x31e3a,recipient,buf,want=0 if 3<=recipient<7 else 3)
            if 3<=recipient<7:
                run('duplicate',0x31e3a,recipient,buf,want=5)
                run('owned',0x31d60,buf,want=4)
        if i%3:
            buf=run('receive',0x31dd2,rng.randrange(3,7))
            if buf:run('release',0x31d60,buf,want=0)
    for i in range(3,7):
        while True:
            buf=run('receive',0x31dd2,i)
            if not buf: break
            run('release',0x31d60,buf,want=0)
    if u32(first,RAM+0x3214):raise ValueError('queue not empty')
    # All bits and task IDs, including two reserved task groups.
    for task_id in range(10):
        for bit in range(16):
            mask=1<<bit
            run('post',0x3211a,task_id,mask)
            run('clear',0x32144,task_id,mask)
    for i in range(48):
        group,bit=divmod(i,16)
        mask=1<<bit
        put(arena+12*i,pack('<III',work,i+77,i%2))
        run('callbacks',0x31ec2 if group==0 else 0x31f44,group,mask,want=0)
    for j in range(3):
        run('callbacks',0x31ec2 if not j else 0x31f44,j,0,want=0)
    # A primary timer uses an absolute deadline and a reload in hardware
    # cycles. Two auxiliary groups run one-shot callbacks in system units.
    events,arena,handlers=setup()
    replies[ticks]=100
    run('absolute',0x32012,0,33,100,token,0,want=2)
    run('once',0x323b6,0,1,13,token,want=2)
    for i in range(17):
        run('absolute',0x32012,work,33+i,100+i,token,11 if i%2 else 0,want=0 if i<16 else 8)
    for i in range(33):
        run('once',0x323b6,work,i,10+i,token,want=0 if i<32 else 8)
    for i in range(50):
        run('deadline',0x32230,i,500+i)
        run('delay',0x32172,i,500+i)
    for now in (120,550,10000,12000,0xa8bfffff,4):
        replies[ticks]=now
        run('timer_scan',RAM+0x5b4,returns=False)
        for _ in range(25):run('loop',RAM+0x6e8,returns=False)
    for i in range(50):run('cancel',0x324f0,i)
    run('timer_scan',RAM+0x5b4,returns=False)
    for wrap in (0xa8c00000,0xffffffff,30000010,0x80000000):
        events,arena,handlers=setup()
        word(RAM+0x6c6c,wrap)
        word(RAM+0x6c0c,sleep)
        for now in (0,wrap-1,wrap-4,1):
            replies[ticks]=now
            for delta in (0,1,2,3,51,1600,0x80000000,0xffffffff):
                for addr in (0x3228e,0x3244e):
                    run('timer_add',addr,5,0x100,delta)
                    run('time_left',0x32548,5,0x100)
                run('timer_scan',RAM+0x5b4,returns=False)
                run('timer_drop',0x324a6,5,0x100)
        run('timer_scan',RAM+0x5b4,returns=False)
    # Exhaust the heap while registering callbacks and timer events.
    events,arena,handlers=setup()
    while run('fill_pool',0x31d8c,12):pass
    run('no_space',0x32012,work,1,10,token,0,want=11)
    run('no_space',0x323b6,work,1,20,token,want=8)
    run('no_space',0x3228e,4,1,10,want=0)
    word(RAM+0x3224,0)
    run('no_clock',0x3228e,4,1,1,want=0)
    events,arena,handlers=setup()
    for i in range(9):
        run('hooks',0x32684,three,i,returns=False)
    word(RAM+0x3304,0x4000c000)
    replies[ticks]=0x1000
    word(RAM+0x6c0c,sleep)
    for i in range(160):
        word(RAM+0x6dfc,(i&1)*heap)
        word(0x4000c008,rng.getrandbits(32))
        word(RAM+0x6c34,rng.choice([0xa8c00000,45,46,100,0x200000]))
        replies[sleep]=(i>>1)&1
        replies[ticks]=rng.choice([0,1,0xa8bfffff,0xa8bfff00,0xa8c00000-55])
        run('sleep',0x325a6,returns=False)
    for i in range(400):
        mode=rng.randrange(10)
        put(RAM+0x6de4,bytes((1,0,0,0,1,i&1,0,mode,0,i%2)))
        byte(RAM+0x6e2c,4 if i%7==0 else 0)
        put(RAM+0x6c4c,pack('<7I',one if i%2 else 0,0,two if i%3 else 0,*([three]*4)))
        byte(RAM+0x6c24,rng.randrange(7))
        put(events,pack('<7H',0,0,0,*(rng.choice([0,0,0,0x88,0x1234]) for _ in range(4))))
        callback_events=rng.getrandbits(16)
        cancel=rng.getrandbits(16)
        flags=i%3==0
        replies[task]=rng.getrandbits(16)
        run('dispatch',RAM+0x6e8,returns=False)
    print('PASS scheduler',sum(counts.values()),dict(counts),flush=True)
