"""Direct soft-float and integer padding calls, including stack arguments."""
from pcmap import code
from collections import Counter
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0
from format_checks import BUFFER,PUT,ARGS

def format_entry_diff(before,after,init,invoke):
    cpus=[init(x) for x in (before,after)]
    trace={c:[] for c in cpus}
    counts=Counter()
    def write(cpu,pc,n,_):
        trace[cpu].append(tuple(cpu.reg_read_batch([X0+i for i in range(10,14)])))
    for c in cpus:c.hook_add(UC_HOOK_CODE,write,begin=PUT,end=PUT)
    def run(pc,*args):
        pair=[]
        for c in cpus:
            trace[c].clear()
            c.mem_write(BUFFER,bytes([0xbb])*160)
            c.mem_write(ARGS,b'321'+bytes([0xaa])*32)
            rv=invoke(c,pc,(code(c,args[0]),*args[1:8]),budget=160000,stack_words=args[8:])
            pair.append((rv,list(trace[c]),c.mem_read(BUFFER,160),c.mem_read(ARGS,35)))
        if pair[0]!=pair[1]:
            raise ValueError((hex(pc),args,[(r[0],r[2][:36],r[3][:16]) for r in pair]))
        counts[pc]+=1
    for flags,width,limit in product((0,1,2,4,8,16,48,17,1024,1027,2048),(0,3,8,17),(0,3,96)):
        prefix=(PUT,BUFFER,1,limit)
        run(0x2b29e,*prefix,ARGS,3,width,flags)
        for base,negative in ((10,1),(16,0),(2,0)):
            run(0x2b356,*prefix,ARGS,3,negative,base,4,width,flags)
        for value in (-1.25,-0.0,0.125,123.456,65535.125):
            bits=unpack('<II',pack('<d',value))
            for pc in (0x2b58a,0x2b996):run(pc,*prefix,*bits,3,width,flags)
    print('PASS print primitives',sum(counts.values()),'paired cases',flush=True)
    return counts
