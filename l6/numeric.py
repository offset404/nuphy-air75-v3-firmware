"""Division near a base-65536 quotient boundary, plus underflow ties."""
from edges import *
def run(a,b):
    pair=[init(i) for i in (a,b)]
    total=0
    rng=random.Random(0x51bae)
    for i in range(2048):
        exponent=32+i%16
        divisor=(1<<exponent)|rng.getrandbits(exponent)
        high=((1<<64)-1)//divisor>>16
        if not high:continue
        multiple=(rng.randint(1,high)<<16)*divisor
        for top in (multiple-1,multiple-divisor,multiple+1):
            for entry,expected in ((0x51998,top//divisor),(0x51d30,top%divisor)):
                words=unpack('<4I',pack('<QQ',top,divisor))
                for c in pair:
                    v=invoke(c,entry,words)|c.reg_read(X0+11)<<32
                    check(v==expected,(top,divisor,v,expected))
                total+=1
    print('PASS quotient boundaries',total,flush=True)
    total=0
    for sign,n,adjust in itertools.product([1,-1],[0,1,2,3,255,256,(1<<22)-1,(1<<23)-1,1<<23],[-1,0,1]):
        v=sign*(n+0.5)*2.0**-149
        bits=unpack('<Q',pack('<d',v))[0]+adjust
        result=[invoke(c,0x54bf4,unpack('<II',pack('<Q',bits))) for c in pair]
        check(result[0]==result[1],('narrow',bits,result))
        total+=1
    for mantissa,exp,divide in itertools.product([23,52],[-126,-127,-148,-149,-150,-151],[1.,1.5,2.,3.,4.,7.]):
        for base in (1.,1.5,1.75):
            wide=mantissa==52
            val=base*2.**(exp-896 if wide else max(exp,-149))
            bits=unpack('<4I',pack('<dd',val,divide)) if wide else unpack('<2I',pack('<ff',val,divide))
            rv=[]
            for c in pair:
                v=invoke(c,0x527ee if wide else 0x54004,bits)
                rv.append(v|c.reg_read(X0+11)<<32 if wide else v)
            check(rv[0]==rv[1],('underflow',bits,rv))
            total+=1
    print('PASS narrowing and underflow',total,flush=True)
if __name__=='__main__':
    import mapped
    run(*mapped.install('growth'))
