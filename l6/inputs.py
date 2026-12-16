"""Additional state combinations. No new backends or reference-image edits."""
from edges import *

def submit(pair):
    def service(c,pc,n,_):
        trace.append((pc,*args(c,1 if pc==0x3b96e else 2)))
        ret(c,{0x3ba4e:found,0x3b96e:mtu,0x3ad70:4,0x3afb4:5}[pc])
    for c in pair:
        for p in (0x3ba4e,0x3b96e,0x3ad70,0x3afb4):hook(c,p,service)
    for trial,(conn,cid,length,mtu,found,credits) in enumerate(itertools.product(
        [7,0xfffe],range(3,9),[0,1,22,23,24,255],[0,23],[0,1],[0,1])):
        res=[]
        for c in pair:
            c.mem_write(D,pack('<HHI',cid,length,D+16))
            c.mem_write(RAM+0x32be,pack('<HxxB',23,credits))
            trace=[]
            rc=invoke(c,0x3b306,(conn,D))
            res.append((rc,trace,c.mem_read(D,8)))
        check(res[0]==res[1],('submit',trial,res))
    return trial+1

def formats(pair):
    from format_checks import pack_args
    # Integer precision, signed narrow and wide, ILP32 alignment and dynamic widths.
    rng=random.Random(0x2be52)
    for trial in range(5200):
        spec=rng.choice('duioxXb')
        kind=rng.choice(['','hh','h','l','ll','j','z','t'])
        wide=kind in ('ll','j')
        flags=rng.choice(['0','+','-',' ','#','0#','-+','- #',' 0+#'])
        fmt=('%'+flags+'*.*'+kind+spec).encode()+b'\0'
        width=rng.choice([-33,-5,-1,0,1,8,16,32,39])
        precision=rng.choice([-1,0,1,2,9,16,31,32])
        value=rng.choice([0,1,2,127,128,255,32768,65535,1<<31,0xffffffff,1<<63,(1<<64)-1,rng.getrandbits(64)])
        arg=D+256+4*(trial&1)
        data=pack_args([width,precision,pack('<Q',value) if wide else value],arg)
        limit=rng.choice([1,4,24,32,47,96])
        res=[]
        for c in pair:
            c.mem_write(D,fmt);c.mem_write(arg,data);c.mem_write(D+31,b'\xa5'*98)
            n=invoke(c,0x2be52,(code(c,0x2b290),D+32,limit,D,arg),budget=100000)
            out=bytes(c.mem_read(D+31,98))
            check(out[0]==165 and out[1+limit:]==b'\xa5'*(97-limit),'format guard')
            res.append((n,out))
        check(res[0]==res[1],('format',trial,fmt,value,width,precision,res))
    return trial+1

def vendor(pair):
    from vendor_checks import SERVICES
    rng=random.Random(0x243c20)
    addr=RAM+0x2de0;record=RAM+0x7000
    def service(c,pc,n,_):
        a=args(c,SERVICES[pc])
        trace.append((pc,a))
        if pc==0x2688e:c.mem_write(a[0],bytes(a[2]))
        if pc==0x200004f0:c.mem_write(a[0],bytes([a[1]&255])*a[2])
        if pc==0x155ca:trace.append(bytes(c.mem_read(a[0],a[2])))
        if pc in (0x2029a,0x202aa):trace.append(bytes(c.mem_read(a[0],8 if pc==0x2029a else 20)))
        ret(c,values.get(pc,0))
    for c in pair:
        for p in SERVICES:hook(c,p,service)
    codes=[*range(0x7820,0x782c),*range(0x7e00,0x7e5e),*range(0x8f,0xa6),0x7f00,0x7f3f]
    for trial in range(12000):
        key=codes[trial%len(codes)]
        seed=bytearray(rng.randbytes(0x4230))
        def put(a,v):seed[a-0x2de0]=v
        pack_into('<II',seed,12,RAM+0x5a00,RAM+0x5a20)
        for j in (0x3050,0x308c,0x308d,0x30a4,0x30c0,0x30c1,0x30c2,0x30c3,0x30c4,0x30c9,0x30ca,0x30cb,0x7008):
            put(j,rng.randrange(2))
        for j,valueset in [(0x2e1c,[1,2,3,4]),(0x2e1f,[0,1,2]),(0x2e23,[0,0xa1,0xa2]),(0x2e27,[0,1,255]),(0x39ca,range(6)),(0x39cb,range(5))]:
            put(j,rng.choice(valueset))
        values={p:rng.randrange(2) for p in [0x2967c,0x27b10,0x17758,0x20f62]}
        values[RAM+0x2066]=rng.getrandbits(32)
        values[RAM+0x20da]=rng.choice([0,199,200,201,0xffffffff])
        res=[]
        for c in pair:
            c.mem_write(addr,bytes(seed));trace=[]
            rc=invoke(c,0x243c2,(key,record),budget=80000)
            res.append((rc,trace,c.mem_read(addr,len(seed))))
        check(res[0]==res[1],('vendor',trial,key,res[0][:2],res[1][:2]))
    return trial+1
def run(a,b):
    for test in (submit,formats,vendor):
        print('PASS inputs',test.__name__,test([init(a),init(b)]),flush=True)
if __name__=='__main__':
    import mapped
    run(*mapped.install('growth'))
