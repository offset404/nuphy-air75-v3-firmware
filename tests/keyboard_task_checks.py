"""Exercise keyboard events, link startup and board initialization in two
independent CPUs. The transport debug marker stops at the actual ebreak."""
from pcmap import Runtime, body, opcode
from collections import Counter
from itertools import product,zip_longest
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def keyboard_task_diff(before,after,init,invoke):
    rng=Random(0x26f14)
    pair=[init(before),init(after)]
    trace={c:[] for c in pair}
    storage={c:bytearray(16) for c in pair}
    failures={c:0 for c in pair}
    counts=Counter()
    bus=0x40001000
    opcode=b'\x02\x90'
    breaks=[]
    for c,data in zip(pair,(before,after)):
        a,n=body(c,0x266d8,74)
        found=[Runtime(i) for i in range(a,a+n,2) if c.mem_read(i,2)==opcode]
        check(len(found)==1,'transport breakpoint')
        breaks.append(found[0])
    check(breaks[0]==0x26720,'original breakpoint')
    arity={0x324a6:2,0x32144:2,0x3228e:3,0x3211a:2,0x23094:0,0x2f58e:0,
           0x1a4be:0,0x2a638:0,0x1a448:0,0x1dc66:0,0x227d0:0,0x23194:0,0x192d6:0,
           0x2cb0e:0,0x2cb26:1,0x2cb3e:1,0x2951c:1,0x2cb56:2,0x2c9f0:0,0x2ca28:1,
           0x2cbfa:0,0x270d6:0,0x2ceda:0,0x2100c:0,0x21150:0,0x23a50:0,0x26758:1,
           0x2cb9e:4,0x27ace:0,0x15ed0:1,0x2688e:3,0x155ca:3,0x23028:0,
           RAM+0x14e:4,0x2a68a:1}
    def service(c,addr,size,_):
        args=tuple(c.reg_read(X0+10+i) for i in range(arity[addr]))
        result=0
        if addr==RAM+0x14e:
            op,page,ptr,n=args
            check((op,page,n)==(11,0x4f00,1),'page operation')
            args=(op,page,n)
            if failures[c]:
                failures[c]-=1
                result=1
            else:c.mem_write(ptr,bytes([marker]))
        if addr in (0x2688e,0x155ca):
            ptr,offset,n=args
            start=offset-0x61
            if addr==0x2688e:c.mem_write(ptr,bytes(storage[c][start:start+n]))
            else:storage[c][start:start+n]=c.mem_read(ptr,n)
            args+=(bytes(c.mem_read(ptr,n)),)
        if addr==0x2ceda and restart:c.mem_write(RAM+0x30b8,pack('<I',2))
        if addr in (0x2cb0e,0x2cb26,0x2cb3e,0x324a6,0x3228e,0x2ceda):
            args+=(bytes(c.mem_read(RAM+0x30b4,8)),)
        trace[c].append((addr,args,result))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))
    def gpio(c,op,addr,n,v,_):
        if op==UC_MEM_READ:v=int.from_bytes(c.mem_read(addr,n),'little')
        trace[c].append((op,addr,n,v&((1<<(n*8))-1)))
    for c in pair:
        for addr in arity:c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
        c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,gpio,begin=bus,end=bus+255)
    def put(addr,data):
        for c in pair:c.mem_write(addr,data)
    def run(name,addr,*args,returns=False,stop=False):
        results=[]
        for c,pc in zip(pair,breaks):
            trace[c].clear()
            results.append(invoke(c,addr,args,**({'until':pc} if stop else {})))
        case=(name,hex(addr),args,counts[name])
        if returns:check(results[0]==results[1],str((case,results)))
        for i,(x,y) in enumerate(zip_longest(*map(trace.get,pair))):
            if x!=y: raise ValueError((case,i,x,y))
        for base,size in ((bus,256),(RAM+0x2418,0x7000-0x2418)):
            x,y=[c.mem_read(base,size) for c in pair]
            if x!=y:raise ValueError((case,[(hex(base+i),j,k)for i,(j,k)in enumerate(zip(x,y))if j!=k][:8]))
        counts[name]+=1
    for mode in (1,4):
        for bits in range(1024):
            put(RAM+0x2e1c,bytes([mode]))
            put(RAM+0x2e28,bytes([bits%8]))
            put(RAM+0x30b4,bytes([bits%5,bits%256,bits%2]))
            run('task',0x26f14,3,bits,returns=True)
    for cmd,delay in product(range(5),(0,1,8,30,255)):
        put(RAM+0x30b4,bytes([cmd,delay,0]))
        run('command dispatch',0x26f14,4,0x8100,returns=True)
    for task,pending in product((0,4,255),(0,1)):
        put(RAM+0x2e28,bytes([task]))
        for cmd,duration in product(range(6),(0,1,8,29,30,31,255)):
            put(RAM+0x30b4,bytes([pending,0xff]))
            run('command',0x27140,cmd,duration,returns=True)
    for value in range(256):
        put(RAM+0x308a,bytes([value]))
        run('standby',0x2710a)
    for enabled,restart in product((0,1,2),(0,1)):
        put(RAM+0x30b8,pack('<I',enabled))
        run('BLE',0x272a0)
    for n,marker in product((0,1,5),(0,1,5,10,255)):
        for c in pair: failures[c]=n
        run('transport',0x266d8,stop=marker==5)
    for value in range(250):
        put(bus,rng.randbytes(256))
        put(RAM+0x2f9b,bytes([value]))
        saved=rng.randbytes(16)
        for c in pair:
            storage[c][:]=saved
            if value%2:storage[c][0]=0x55
        run('board',0x264ce)
    # Out-of-contract profiles in the original pick up an old stack byte.
    # Record this as an explicit difference, never as matching behavior.
    for fill,value in product((0,0x5a,0xff),range(250,256)):
        put(RAM+0x7f00,bytes([fill])*256)
        put(RAM+0x2f9b,bytes([value]))
        for c in pair:invoke(c,0x264ce)
        check(pair[0].mem_read(RAM+0x2ee8,2)==bytes([fill])*2,'uninitialized factory byte')
        check(pair[1].mem_read(RAM+0x2ee8,2)==bytes([185])*2,'bounded drive')
    print('PASS keyboard task',sum(counts.values()),dict(counts),flush=True)
    print('KNOWN DELTA board brightness 250..255, 18 cases: stock depends on stack, new level 185',flush=True)
