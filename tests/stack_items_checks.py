"""Radio configuration storage in an isolated, synthetic page image.
Run the real pool and controller callbacks, intercept only the board page operation.
"""
from pcmap import ptr_words
from collections import Counter
from itertools import product
from struct import pack,pack_into,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check

READ,COMMIT,WRITE=0x32d36,0x32fc8,0x33022
LOAD,SAVE=0x2a7fa,0x2a816
HEAP,CONFIG,DEST,SOURCE=(RAM+x for x in (0x3a30,0x6be8,0x5300,0x5500))
BASE=0x4000

def stack_items_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    counts=Counter()
    pages,calls={},{}
    observed=Counter()
    targets={0x32db2:LOAD,0x32e5a:LOAD,0x32f16:LOAD,0x32ffc:SAVE,0x330fe:LOAD,0x33214:LOAD}
    def target(c,pc,size,_):
        check(c.reg_read(X0+15)==targets[pc],'storage callback target')
        observed[pc]+=1
    for pc in targets: cpus[0].hook_add(UC_HOOK_CODE,target,begin=pc,end=pc)

    def service(c,pc,size,_):
        op,address,data,n=(c.reg_read(X0+10+i) for i in range(4))
        start=address-BASE
        check(0<=start<=len(pages[c])-n,'page address')
        calls[c].append((op,address,data,n))
        if op==11: c.mem_write(data,bytes(pages[c][start:start+n]))
        elif op==9: pages[c][start:start+n]=b'\xff'*n
        elif op==10: pages[c][start:start+n]=c.mem_read(data,n)
        else: raise AssertionError(('page operation',op))
        c.reg_write(X0+10,0)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus: c.hook_add(UC_HOOK_CODE,service,begin=RAM+0x14e,end=RAM+0x14e)

    def put(address,data):
        for c in cpus: c.mem_write(address,data)
    def run(tag,pc,*args):
        values=[]
        for c in cpus:
            calls[c]=[]
            values.append(invoke(c,pc,args,budget=200000))
        a,b=cpus
        if pc in (READ,WRITE,0x495f8):check(values[0]==values[1],str((tag,args,values)))
        check(calls[a]==calls[b] and pages[a]==pages[b],str((tag,args,calls)))
        left,right=[c.mem_read(RAM+0x2418,0x7000-0x2418) for c in cpus]
        if left!=right:
            raise AssertionError((tag,args,[(hex(RAM+0x2418+i),x,y)
                                  for i,(x,y) in enumerate(zip(left,right)) if x!=y][:10]))
        counts[tag]+=1
        return values[0]
    def setup(size=256,base=BASE,heap_size=4096,max_pages=15,load=LOAD,save=SAVE):
        cfg=bytearray(128)
        pack_into('<IH',cfg,0,HEAP,heap_size)
        pack_into('<IHB',cfg,8,base,size,max_pages)
        pack_into('<II',cfg,52,load,save)
        for c in cpus:c.mem_write(CONFIG,ptr_words(c,cfg,(52,56),True))
        put(HEAP,b'\xee'*heap_size)
        storage=bytearray(b'\xff'*(size*max_pages))
        for i in range(max_pages): pack_into('<I',storage,i*size,base+i*size)
        for c in cpus: pages[c]=storage.copy()
        run('pool',0x4961c)

    data=bytes(range(256))
    put(SOURCE,data)
    # All IDs exercise both table layouts and item-size restrictions.
    for identity in range(256):
        setup()
        length={2:16,3:16,4:4,16:8}.get(identity,1+identity%27)
        ok=identity in (2,3,4,16) or 32<=identity<=126
        check(run('missing',READ,identity,length,DEST)==10,'erased page')
        check(run('write',WRITE,identity,length,SOURCE)==(0 if ok else 10),'item ID')
        put(DEST,b'\xf0'*32)
        status=run('cached',READ,identity,length,DEST)
        check(status==(0 if ok else 10),'cache read status')
        if ok: check(cpus[0].mem_read(DEST,length)==data[:length],'cache payload')
        run('deferred',COMMIT,0)
        run('commit',COMMIT,1)
        put(DEST,b'\xfc'*32)
        check(run('reopen',READ,identity,length,DEST)==status,'stored item')
        if ok: check(cpus[0].mem_read(DEST,length)==data[:length],'reopened payload')
    # Read a primary-page item while a different dirty page occupies the
    # cache. Temporary allocations, including the early return, are visible.
    for ident,n in product((1,2,3,4,16),(0,1,4,8,9,16,17)):
        setup()
        run('seed',WRITE,2,16,SOURCE)
        run('commit',COMMIT,1)
        run('switch',WRITE,0x29,7,SOURCE)
        run('temporary',READ,ident,n,DEST)
        run('capacity',0x495f8)
        run('switch',WRITE,ident,n,SOURCE)
        run('commit',COMMIT,1)
    # Retiring, replacing and growing records on persistent and RAM pages.
    for base,capacity in product((0,BASE),(128,256,512)):
        setup(capacity,base,max_pages=1)
        for ident,n in ((32,4),(32,4),(32,15),(33,8),(34,9),(35,1),(35,12)):
            run('replace',WRITE,ident,n,SOURCE)
            run('lookup',READ,ident,n,DEST)
        run('commit',COMMIT,1)
        for ident in (32,33,34,35): run('lookup',READ,ident,4,DEST)
    for base,n in product((0,BASE),(55,56,57,116,119,120,121)):
        setup(128,base,max_pages=1)
        result=run('capacity_edge',WRITE,32,n,SOURCE)
        check(result==(0 if (n<56 if base else n<=120) else 10),'capacity')
    for load,save,heap_size in product((0,LOAD),(0,SAVE),(1024,4096)):
        setup(512,BASE,heap_size,load=load,save=save)
        for ident in (2,0x22,0x70):
            run('unavailable',READ,ident,16,DEST)
            run('unavailable',WRITE,ident,16,SOURCE)
            run('unavailable',COMMIT,1)
    check(set(targets)==set(observed),'storage callback coverage')
    return dict(counts)
