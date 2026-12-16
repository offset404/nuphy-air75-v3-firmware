"""Explicit asynchronous fixtures. No assertion about physical timing."""
from edges import *
from unicorn import UC_HOOK_MEM_READ
def charging(pair):
    def service(c,pc,n,_):
        if pc==RAM+0x2066:ret(c,5000)
        elif pc==RAM+0x20da:
            stamp=args(c,1)[0]
            if stamp==trigger:
                trace.append('update')
                c.mem_write(RAM+0x2e14,b'\1')
            ret(c,5000-stamp)
        elif pc==0x20f62:
            trace.append(('power',));ret(c,power)
        else:
            trace.append((pc,*args(c,4 if pc==0x1d87e else 1)));ret(c,0)
    for c in pair:
        for p in (RAM+0x2066,RAM+0x20da,0x20f62,0x20f68,0x1d87e):hook(c,p,service)
    for trial,(dirty,power,trigger,delta) in enumerate(itertools.product([0,1],[0,1],[1000,2200],[2200,3300])):
        buf=bytearray(0x3100)
        buf[0x2e12]=buf[0x2e22]=50
        buf[0x3086]=dirty;buf[0x3002]=1
        pack_into('<I',buf,0x2fe4,1000)
        pack_into('<I',buf,0x2ff0,delta)
        res=[]
        for c in pair:
            c.mem_write(RAM+0x2e10,bytes(buf[0x2e10:]));c.mem_write(0x400010a4,pack('<I',16))
            trace=[]
            invoke(c,0x220c2)
            res.append((trace,c.mem_read(RAM+0x2e10,0x2f0)))
        check(res[0]==res[1],('charging',trial,res[0][0],res[1][0]))
    return trial+1
def primary(pair):
    timer=0x4000c200
    def service(c,pc,n,_):
        trace.append((pc,bytes(c.mem_read(D+10,2))))
        if pc==0x425d6:c.mem_write(RAM+0x6deb,b'\0')
        else:
            check(args(c,1)==(D,),'transmit argument')
            if pc==0x4addc:c.mem_write(D+11,b'\x91')
        ret(c,0)
    def due(c,op,p,n,value,_):
        # Model the timeout becoming due while the live timer is read.
        trace.append(('timer',p,n))
        c.mem_write(RAM+0x6f20,b'\x04')
    for c in pair:
        c.mem_map(0x4000c000,8192)
        c.hook_add(UC_HOOK_MEM_READ,due,begin=timer+96,end=timer+99)
        for p in (0x425d6,0x4addc,0x4b788):hook(c,p,service)
    for trial,(kind,ch,second,third,countdown) in enumerate(itertools.product(
           [0,2,3],[37,38,39],[0,38],[0,39],[0,2,798,800,802])):
        res=[]
        for c in pair:
            c.mem_write(RAM+0x32fc,pack('<I',timer))
            c.mem_write(RAM+0x3398,bytes(4))
            c.mem_write(RAM+0x6f08,pack('<I',D))
            c.mem_write(RAM+0x6f20,bytes([kind,0]))
            c.mem_write(RAM+0x6de4,bytes([0,0,1])+bytes(17))
            c.mem_write(D,bytes(10)+bytes([ch,0x94])+bytes(13)+bytes([second,third])+bytes(120))
            c.mem_write(D+116,pack('<H',100))
            c.mem_write(timer+96,pack('<I',countdown))
            trace=[]
            invoke(c,0x4c0ce,budget=20000)
            res.append((trace,c.mem_read(D,147),c.mem_read(RAM+0x6de4,0x150)))
        check(res[0]==res[1],('primary',trial,res[0][0],res[1][0]))
    return trial+1
def run(a,b):
    for test in (charging,primary):
        print('PASS timed fixture',test.__name__,test([init(a),init(b)]),flush=True)
if __name__=='__main__':
    import mapped
    run(*mapped.install('growth'))
