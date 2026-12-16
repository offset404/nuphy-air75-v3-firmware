"""Direct checks for initializer return codes and BLE pool boundaries."""
from pcmap import ptr_words
from collections import Counter
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

def radio_nv_diff(before,after,init,invoke):
    pair=(init(before),init(after))
    heap=RAM+0x3a30
    counts=Counter()
    pages,trace={},{}
    def page(c,address,size,data):
        op,target,ptr,n=(c.reg_read(X0+10+i) for i in range(4))
        trace[c].append((op,target,n))
        if op==11: c.mem_write(ptr,bytes(pages[c][target:target+n]))
        elif op==9: pages[c][target:target+n]=b'\xff'*n
        elif op==10: pages[c][target:target+n]=c.mem_read(ptr,n)
        else: raise ValueError(('operation',op))
        c.reg_write(X0+10,0)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in pair: c.hook_add(UC_HOOK_CODE,page,begin=0x2000014e,end=0x2000014e)
    def run(tag,entry,args=(),result=True):
        values=[invoke(c,entry,args,budget=200000) for c in pair]
        a,b=pair
        if result and values[0]!=values[1]: raise ValueError((tag,values))
        if pages[a]!=pages[b] or trace[a]!=trace[b]: raise ValueError((tag,'page model'))
        x,y=(c.mem_read(RAM+0x2418,0x7600-0x2418) for c in pair)
        if x!=y: raise ValueError((tag,[(hex(RAM+0x2418+i),u,v) for i,(u,v) in enumerate(zip(x,y)) if u!=v][:12]))
        counts[tag[0]]+=1
        return values[0]
    for size in (1024,1536,2048,3072,4064,4096,4128,4608,6144):
        for variant in range(8):
            config=bytearray(60)
            pack_into('<IH',config,0,heap,size)
            pack_into('<IHB',config,8,0 if variant==0 else 0x7800,256,1+variant%3)
            pack_into('<II',config,52,0 if variant==1 else 0x2a7fa,0 if variant==2 else 0x2a816)
            for c in pair:
                trace[c]=[]
                pages[c]=bytearray(0x8000)
                if variant==3: pack_into('<I',pages[c],0x7800,0x7800)
                c.mem_write(heap,b'\xa5'*size)
                c.mem_write(RAM+0x6be8,ptr_words(c,config,(52,56),True)+bytes(68))
            run(('begin',size,variant),0x4961c,result=False)
            initial=run(('capacity',size,variant),0x495f8)
            if initial!=size-568: raise ValueError(('initial payload',size,initial))
            saved=[]
            for length in (1,52,53,128):
                saved.append(run(('allocate',length),0x200013d6,(length,7)))
                run(('occupied',length),0x495f8)
            status=run(('pages',size,variant),0x32c76)
            if variant<4 and status!=1: raise ValueError(('unexpected format',size,variant))
            if variant>=4 and size>=1536 and status!=0: raise ValueError(('missing format',size,variant))
            for block in reversed(saved):
                if block: run(('release',block),0x2000149c,(block,),result=False)
            free=run(('restored',size,variant),0x495f8)
            if free!=initial: raise ValueError(('block recovery',size,free,initial))
    print('PASS BLE pool and page initialization',dict(counts),flush=True)
