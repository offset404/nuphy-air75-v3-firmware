"""Focused generation for branch gaps observed with the existing suite."""
from edges import *

def gauge(pair):
    rng=random.Random(0x220c2)
    def service(c,pc,size,_):
        v=c.reg_read(X0+10)
        if pc==RAM+0x2066:ret(c,now)
        elif pc==RAM+0x20da:ret(c,(now-v)&0xffffffff)
        elif pc==0x21032:ret(c,limit)
        else:
            trace.append(args(c,4))
            ret(c,0)
    for c in pair:
        for pc in (RAM+0x2066,RAM+0x20da,0x21032,0x1d87e):hook(c,pc,service)
    for trial in range(4096):
        now=rng.choice([0,1,10000,0xfffffff0]);limit=trial&1
        b=bytearray(0x3100)
        def stamp(a,delta):pack_into('<I',b,a,(now-delta)&0xffffffff)
        for a in (0x2fd8,0x2fdc,0x2fe4,0x2fe8,0x2ff0,0x3038):
            stamp(a,rng.choice([0,360,361,1000,1001,2000,2001,3260,3261]))
        for a in [0x2e13,0x2e14,0x2e15,0x2e16,0x3000,0x3002,0x302c,0x3050,0x3080,0x2fe1]:
            b[a]=rng.randrange(2)
        b[0x2e17:0x2e19]=bytes([trial%10,(trial//2)%10])
        b[0x2e12]=b[0x2e22]=rng.choice([0,1,2,9,10,11,95,96,100])
        b[0x2e20]=rng.randrange(4)
        b[0x2fec]=rng.randrange(4)
        b[0x2f9b]=rng.choice([0,49,50,51,200])
        res=[]
        for c in pair:
            c.mem_write(RAM+0x2e10,bytes(b[0x2e10:]))
            c.mem_write(0x400010a4,pack('<I',16 if trial&2 else 0))
            trace=[]
            invoke(c,0x220c2)
            res.append((trace,c.mem_read(RAM+0x2e10,0x2f0)))
        check(res[0]==res[1],('gauge',trial,res[0][0][:3],res[1][0][:3]))
    return trial+1

def layout(pair):
    # Change ONLY data in the emulator. The stock PCB has fixed row wiring.
    rng=random.Random(0x1b0a8)
    for trial in range(192):
        row=trial%6
        bank=(0,1,0)[trial//6%3]
        mask=0 if trial%7==0 else (1<<(trial%16))|(bank<<31)
        cols=[0 if not j or rng.randrange(3)==0 else ((j&1)<<31)|(1<<j) for j in range(16)]
        gpio=rng.randbytes(64)
        results=[]
        for c in pair:
            c.mem_write(0x55e68+4*row,pack('<I',mask))
            c.mem_write(0x55e28,pack('<16I',*cols))
            c.mem_write(D,b'\x99'*16)
            c.mem_write(0x400010a0,gpio)
            invoke(c,0x1b0a8,(D,row))
            results.append((c.mem_read(D,16),c.mem_read(0x400010a0,64)))
        check(results[0]==results[1],('pin',trial))
    return trial+1

def multilight(pair):
    # Artificial extension to reach unrolled paths. The two stock hooks
    # actually return 1 and 0. No assertion of factory multi-LED support.
    def extra(c,pc,n,user):
        if pc==0x1a43e:ret(c,enabled)
        else:
            a,b,p=args(c,3)
            if count:c.mem_write(p,bytes(range(20,20+count)))
            ret(c,count)
    for c in pair:
        hook(c,0x1a43e,extra);hook(c,0x1d142,extra)
    base=RAM+0x36d4
    for trial,(enabled,count,history) in enumerate(itertools.product(range(2),range(8),range(9))):
        res=[]
        for c in pair:
            c.mem_write(base-1,bytes([0xcc,history])+bytes(range(40))+b'\xcc')
            invoke(c,0x1d95c,(0,0,1))
            res.append(bytes(c.mem_read(base-1,43)))
        check(res[0]==res[1] and res[0][0]==res[0][-1]==204,('history',trial,res))
    return trial+1

def integers(pair):
    rng=random.Random(0x2b356)
    for trial in range(4800):
        flags=rng.choice([0,1,2,4,8,16,17,18,20,24,32,48,50,53,1024,1040,1041])
        base=rng.choice((2,8,10,16))
        length=rng.choice([0,1,2,3,16,29,30,31,32])
        width=rng.choice([0,1,2,8,length,32,33])
        prec=rng.choice([0,1,length,31,32,33])
        res=[]
        for c in pair:
            c.mem_write(D,b'\xaa'*80)
            c.mem_write(D+100,b'\xdb'+b'1'*length+b'\xcc'*(32-length)+b'\xdb')
            result=invoke(c,0x2b356,(code(c,0x2b290),D,0,80,D+101,length,trial&1,base),stack_words=(prec,width,flags))
            check(c.mem_read(D+100,1)==c.mem_read(D+133,1)==b'\xdb','digit guard')
            res.append((result,c.mem_read(D,80)))
        check(res[0]==res[1],('integer',trial,base,flags,length,width,prec,res))
    return trial+1

def divide(pair):
    rng=random.Random(0x51998)
    # Limb estimates near a multiple and around carries, plus close IEEE ratios.
    total=0
    for i in range(5000):
        n=rng.randrange(1,64)
        b=(1<<n)|rng.getrandbits(n)
        if i%4==0:b=rng.getrandbits(32) or 1
        q=rng.randrange(1,((1<<64)-1)//b+1)
        a=(b*q+rng.choice([-1,0,1,b//2,b-1]))&((1<<64)-1)
        for entry,expect in [(0x51998,a//b),(0x51d30,a%b)]:
            for c in pair:
                r=invoke(c,entry,unpack('<4I',pack('<QQ',a,b)))|c.reg_read(X0+11)<<32
                check(r==expect,('div',entry,a,b,r,expect))
            total+=1
        for entry,frac,emax in [(0x527ee,52,2047),(0x54004,23,255)]:
            def operand():
                exponent=rng.choice([0,1,2,3,emax//2,emax-1,emax-2])
                return (exponent<<frac)|rng.choice([1,3,(1<<frac)-2,(1<<frac)-1,rng.getrandbits(frac)])
            x,y=operand(),operand()
            res=[]
            for c in pair:
                arg=unpack('<4I',pack('<QQ',x,y)) if frac==52 else (x,y)
                low=invoke(c,entry,arg)
                res.append(low|(c.reg_read(X0+11)<<32 if frac==52 else 0))
            check(res[0]==res[1],('float',entry,i,x,y,res))
            total+=1
    return total

def run(a,b,d):
    for test in (layout,multilight,gauge,integers,divide):
        print('PASS',test.__name__,test([init(a),init(b)]),flush=True)
if __name__=='__main__':
    if len(sys.argv)>1:
        import mapped
        a,b=mapped.install()
    else:a,b=em.stock(),(root/'build/readable/lab-image.bin').read_bytes()
    run(a,b,None)
