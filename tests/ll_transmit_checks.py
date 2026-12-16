"""Control packet builders and the real link list and TX queue walkers."""
from random import Random
from itertools import product
from collections import Counter
from struct import pack,pack_into
from emulate import RAM
from port import check

def ll_transmit_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    rng=Random(0x3fb56)
    counts=Counter()
    base=RAM+0x4000
    host=RAM+0x6d00
    memory=bytearray(0x1000)
    globals_=bytearray(0x300)
    def reset():
        memory[:]=rng.randbytes(len(memory))
        globals_[:]=rng.randbytes(len(globals_))
        pack_into('<I',globals_,0x1f8,base+0x900)
        pack_into('<I',memory,0x928,base+0xa00)
        memory[0x904]=rng.randrange(4)
    def compare(fn,*args):
        res=[]
        for cpu in cpus:
            cpu.mem_write(base,bytes(memory))
            cpu.mem_write(host,bytes(globals_))
            value=invoke(cpu,fn,args)
            check(cpu.mem_read(host,len(globals_))==globals_,'global change')
            res.append((None if fn==0x3fba2 else value,cpu.mem_read(base,len(memory))))
        a,b=res
        if a!=b:
            raise ValueError(('LL TX',hex(fn),counts[hex(fn)],args,a[0],b[0],
                  [(hex(i),x,y) for i,(x,y) in enumerate(zip(a[1],b[1])) if x!=y][:16]))
        counts[hex(fn)]+=1
        return a
    reset()
    for lo,hi,latency,timeout in product((0,5,6,3200,3201),(6,80,3200,3201),
                                          (0,1,499,500),(9,10,11,3200,3201)):
        compare(0x3fb56,lo,hi,latency,timeout)
    for n,match,size in product(range(4),range(4),range(10)):
        reset()
        pack_into('<I',globals_,0x240,base if n else 0)
        for i in range(n):
            p=i*512
            pack_into('<I4xH',memory,p,base+p+512 if i+1<n else 0,i+100)
            pack_into('<I',memory,p+0x118,base+0x700 if size else 0)
        for i in range(size):
            p=0x700+16*i
            pack_into('<I',memory,p,base+p+16 if i+1<size else 0)
        ptr,_=compare(0x4e8fc,match+100)
        count,_=compare(0x4d4c4,match+100)
        _,data=compare(0x3fba2,match+100)
        check(ptr==(base+512*match if match<n else 0),'find connection')
        check(count==(size if match<n else 0xffffffff),'queue length')
        if match<n:
            pos=match*512+0x188
            check(data[pos:pos+4]==pack('<I',size),'queued packets')
    def frame(fn,missing=False):
        pack_into('<II',memory,0x110,0 if missing else base+0x300,base+0x500)
        return compare(fn,base)
    for role,op,state in product((0,1),range(256),(1,0x20,0x23,0x30,0x40,0x44,0x50,0x55,0x65,0x7a,0x85)):
        reset()
        memory[11],memory[16],memory[22],memory[0x503]=role,state,3,op
        frame(0x3fbc8)
    valid_only=(0x3fda4,0x3fec2,0x3ff4c,0x3ffde,0x40026,0x40052,0x40080,0x40104,0x40186)
    optional=(0x3fce6,0x3fd18,0x3fd3a,0x3fd5c,0x3fd82,0x3fe2a,0x3fe50,0x3fe7a,0x3fea8,
              0x401f0,0x40248,0x40298,0x402e8,0x40394)
    for fn,i in product(valid_only+optional,range(96)):
        reset()
        memory[0x144:0x148]=bytes([i&7,(i>>3)&7,i%3,(i//3)%3])
        memory[0x15a]=i%4+1
        if i%2:memory[0x148:0x14a]=bytes(2)
        if i%3:memory[0x15e+(i&1)]=memory[0x143]
        if i%4:pack_into('<H',memory,0x1ca,(0,847,848,2120)[i%4])
        frame(fn,fn in optional and i%5==0)
    # Feed emitted channel parameters directly back to the parser on an
    # independent connection, comparing both the payload and installed state.
    for i in range(128):
        reset()
        pack_into('<HH',memory,0x74,6+i,160+i)
        pack_into('<HH',memory,0x5a,0,300)
        pack_into('<H',memory,0x64,i)
        _,wire=frame(0x402e8)
        memory[0x500:0x51a]=wire[0x300:0x31a]
        result,applied=frame(0x40464)
        check(result==0 and applied[0x68:0x78]==memory[0x68:0x78],'parameter round trip')
    check(len(counts)==29,'transmit entry coverage')
    print('PASS link transmit',sum(counts.values()),dict(counts),flush=True)
