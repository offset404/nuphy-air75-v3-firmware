"""RV32 libc comparison. Use two independent address spaces, including
the real bump pointer, first-fit free list and persistent random state."""
from random import Random
from collections import Counter
from struct import pack,unpack
from emulate import RAM

def libc_diff(before,after,init,invoke):
    pair=tuple(map(init,(before,after)))
    rng=Random(0x54de8)
    counts=Counter()
    def put(addr,data):
        for c in pair:c.mem_write(addr,data)
    def word(addr,value):put(addr,pack('<I',value))
    def read(addr):return unpack('<I',pair[0].mem_read(addr,4))[0]
    ctx=read(RAM+0x2ec0)
    if ctx!=RAM+0x2d84 or read(RAM+0x2e0c)!=RAM+0x6fd4:
        raise ValueError('initial context and break')
    def run(tag,addr,*args,want=None,returns=True):
        values=[invoke(c,addr,args,budget=120000) for c in pair]
        if returns and (values[0]!=values[1] or (want is not None and values[0]!=want)):
            raise ValueError((tag,hex(addr),args,values,want))
        for a,n in ((RAM+0x2418,0x7c00-0x2418),):
            x,y=[c.mem_read(a,n) for c in pair]
            if x!=y:
                raise ValueError((tag,args,[(hex(a+i),u,v)for i,(u,v) in enumerate(zip(x,y))if u!=v][:15]))
        counts[tag]+=1
        return values[0]
    def reset(offset=0):
        word(ctx,0)
        word(ctx+56,0)
        word(RAM+0x2e0c,RAM+0x6fd4+offset)
        put(RAM+0x33b0,bytes(8))
        put(RAM+0x6fd0,rng.randbytes(0xc30))
    # Both ends of the supported heap and misaligned extensions.
    for offset in (0,1,2,3,4,99,0xc24,0xc2c):
        for change in (0,1,4,12,256,0xc2c,0xc2d,0x7fffffff,0xffffffff,0xfffffffc):
            reset(offset)
            end=RAM+0x6fd4+offset
            moved=(end+change)&0xffffffff
            expected=end if RAM+0x6fd4<=moved<=RAM+0x7c00 else 0xffffffff
            run('break_direct',0x20e50,change,want=expected)
            word(RAM+0x2e0c,end)
            run('break',0x5513c,ctx,change,want=expected)
        for length in (0,1,4,6,23,24,1500,0x7ffffffe,0x80000000,0xfffffff8,0xffffffff):
            reset(offset)
            result=run('boundary',0x54f8c,ctx,length)
            if result and result&7:raise ValueError(('heap alignment',result))
    # Free nonadjacent blocks, split or coalesce them in both directions,
    # exercise exact fits, list holes and interrupted allocation sequences.
    for offset in range(4):
        reset(offset)
        live=[]
        for i in range(900):
            if not live or rng.randrange(100)<55:
                n=rng.choice([0,1,4,8,16,22,24,31,32,37,128,1024,rng.randrange(300)])
                address=run('allocate',0x54dd4,n)
                if address:
                    if address&7 or address+n>RAM+0x7c00:raise ValueError('invalid result')
                    if any(p<address+n and address<p+size for p,size in live):
                        raise ValueError('overlapping live chunks')
                    put(address,rng.randbytes(n))
                    live.append((address,n))
            else:
                address,_=live.pop(rng.randrange(len(live)))
                run('free',0x54dde,address,want=ctx)
        rng.shuffle(live)
        for address,_ in live:run('drain',0x54dde,address,want=ctx)
        if read(read(RAM+0x33b0)+4):raise ValueError('unmerged free list')
        run('free_null',0x54dde,0,want=ctx)
    for size in (1,3,8,33,257,513,1024):
        reset()
        x=run('allocate',0x54dd4,size)
        y=run('allocate',0x54dd4,48)
        for p in (0,x,y):run('free_direct',0x54ee8,ctx,p,want=ctx)
    # A repeated release enters the stock error branch.
    reset()
    p=run('allocate',0x54dd4,16)
    run('free',0x54dde,p)
    run('free_repeat',0x54dde,p)
    if read(ctx)!=12:raise ValueError('heap error propagation')
    for seed in (None,0,1,0xffffffff,0x80000000,0x12345678):
        reset()
        state=1 if seed is None else seed
        if seed is not None:run('seed',0x5505a,seed,returns=False)
        for i in range(256):
            if i==130:
                state=rng.getrandbits(32)
                run('reseed',0x5505a,state,returns=False)
            state=(state*6364136223846793005+1)&((1<<64)-1)
            run('random',0x550b4,want=(state>>32)&0x7fffffff)
    scratch=RAM+0x4800
    for i in range(4):
        for j in range(4):
            for n in (*range(82),97,129,256,312,512):
                put(scratch,rng.randbytes(1280))
                run('copy',0x54de8,scratch+640+i,scratch+j,n,want=scratch+640+i)
    for distance in (-128,-32,-5,-1,0,1,5,32,128,200):
        for n in range(205):
            initial=rng.randbytes(768)
            put(scratch,initial)
            dest=scratch+256+distance
            run('move',0x54e9e,dest,scratch+256,n,want=dest)
            if n and pair[0].mem_read(dest,n)!=initial[256:256+n]:
                raise ValueError('move data')
    print('PASS libc',sum(counts.values()),dict(counts),flush=True)
