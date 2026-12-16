"""State grids built from the remaining uncovered paths. Addresses at
hook/install boundaries are factory identities and pass through pcmap."""
from edges import *

def route(pair):
    info={0x31dd2:1,0x31d60:1,0x31e3a:2,0x3b828:1,0x48d2e:1}
    def service(c,pc,n,user):
        trace.append((pc,*args(c,info[pc])))
        ret(c, (D if present else 0) if pc==0x31dd2 else (D+96 if role else 0) if pc==0x3b828 else 0)
    for c in pair:
        for p in info:hook(c,p,service)
    for trial,(event,central,role,forward,present) in enumerate(itertools.product(
            (0,1,5,6,7,8,9,0x91,0x92,0x93,0xa2,0xfa),(0,8),(0,4,8),(0,1),(0,1))):
        message=bytearray(128)
        message[0]=0xd0 if event<128 else 0x91 if event in (0x92,0x93) else event
        message[1]=14 if event in (0x91,0x92) else 0
        message[2]=event
        message[7]=message[12]=central
        pack_into('<H',message,4,0x1405 if event in (0x91,0x93) else 0x29)
        pack_into('<I',message,8,D+64)
        pack_into('<H',message,65,0x29)
        message[96+12]=role
        state=bytearray(44);state[4]=5;state[19]=forward;state[27]=6
        res=[]
        for c in pair:
            trace=[]
            c.mem_write(D,bytes(message));c.mem_write(RAM+0x3358,bytes(state))
            rc=invoke(c,0x48d8e,(6,0x8003))
            check(rc==3 and trace[0]==(0x31dd2,6),'role event')
            if present:check(trace[-1] in ((0x31d60,D),(0x31e3a,5,D)),'message owner')
            res.append((trace,c.mem_read(RAM+0x3358,44)))
        check(res[0]==res[1],('route',trial,event,res))
    return trial+1

def role_options(pair):
    info={0x3211a:2,0x3619c:1,0x36340:0,0x36366:2,0x3fae0:3,0x34576:2,
          0x36372:2,0x36474:2,0x36576:2,0x3b828:1,0x3b722:3}
    def service(c,pc,n,user):
        arg=list(args(c,info[pc]))
        if pc==0x3b722:arg[1]=bytes(c.mem_read(arg[1],8))
        trace.append((pc,*arg));ret(c,D+512 if pc==0x3b828 and present else 0 if pc==0x3b828 else 3)
    for c in pair:
        for p in info:hook(c,p,service)
    total=0
    for present,iv,latency,timeout in itertools.product([0,1],[5,6,7,23,24,25],[0,1],[89,90,91]):
        res=[]
        for c in pair:
            c.mem_write(D+512,bytes(14)+pack('<HHH',iv,latency,timeout)+bytes(40))
            trace=[]
            rc=invoke(c,0x48fa0,(51,6,24,0,90,2))
            res.append((rc,trace))
        check(res[0]==res[1],('update',iv,res));total+=1
    def cases():
        for field,n,v in itertools.product([*range(26),255],[0,1,2,3,4,6,15,16,17,460,461],[0,1,3,4,5,6,7,8,10,11,3200,3201]):
            yield 0x301+field,n,v,3,0,D
        for field,state,previous,v in itertools.product([4,21,22],list(range(16))+[0xf1,0xf3,0xff],[0,1,128],[0,1,128,255]):
            yield 0x301+field,1,v,state,previous,D
        for field in [5,6,20]:yield 0x301+field,0,1,0,0,0
        for field in [0,1,65,66,67,255,65535]:
            for n in [1,2,3]:yield field,n,5,0,0,D
    for id,n,v,state,prev,p in cases():
        initial=bytearray(44);initial[15]=initial[18]=initial[26]=prev;initial[27]=7
        pack_into('<I',initial,40,state)
        res=[]
        for c in pair:
            c.mem_write(RAM+0x3358,bytes(initial))
            c.mem_write(D,pack('<H',v)+bytes(range(256))+bytes(210))
            trace=[]
            rc=invoke(c,0x492aa,(id,n,p))
            res.append((rc,trace,c.mem_read(RAM+0x3358,44),c.mem_read(RAM+0x6e64,64)))
        check(res[0]==res[1],('role setter',hex(id),n,v,state,prev,res));total+=1
    return total

def expire(pair):
    def service(c,pc,n,_):
        if pc==RAM+0x2066:ret(c,5000)
        elif pc==RAM+0x20da:ret(c,(5000-args(c,1)[0])&0xffffffff)
        elif pc==0x20f62:
            trace.append(('power',));ret(c,power)
        else:
            trace.append((pc,*args(c,4 if pc==0x1d87e else 1)));ret(c,0)
    for c in pair:
        for p in (RAM+0x2066,RAM+0x20da,0x20f62,0x20f68,0x1d87e):hook(c,p,service)
    for trial,(dirty,full,power,delay,delta,pin,pending) in enumerate(itertools.product(
             [0,1],[0,1],[0,1],[3260,3261],[2000,2001],[0,16],[0,1])):
        buf=bytearray(0x3100)
        buf[0x2e12]=buf[0x2e22]=50
        buf[0x2e14]=full;buf[0x3086]=dirty;buf[0x3002]=pending
        pack_into('<I',buf,0x2fe4,5000-delay)
        pack_into('<I',buf,0x2ff0,5000-delta)
        res=[]
        for c in pair:
            c.mem_write(RAM+0x2e10,bytes(buf[0x2e10:]));c.mem_write(0x400010a4,pack('<I',pin))
            trace=[]
            invoke(c,0x220c2)
            res.append((trace,c.mem_read(RAM+0x2e10,0x2f0)))
        check(res[0]==res[1],('expire',trial,res[0][0],res[1][0]))
    return trial+1

def growth_paths(pair):
    rng=random.Random(0x15594)
    def storage(c,pc,n,_):
        dest,number,length=args(c,3)
        check(length==2 and number==offset,'read width')
        if size:c.mem_write(dest,data[:size])
        ret(c,0)
    for c in pair:hook(c,0x2688e,storage)
    total=0
    for offset,size in itertools.product(range(256),range(3)):
        data=bytes([offset,255-offset])
        for c in pair:check(invoke(c,0x15594,(offset,))==int.from_bytes(data[:size],'little'),'LE read')
        total+=1
    for n,shift in itertools.product([*range(40),63,64,65,127,128,129,255,256,257,511],range(-9,10)):
        data=bytearray(rng.randbytes(576));expected=data[:]
        for i in range(n):expected[16+shift+i]=expected[16+i]
        for c in pair:
            c.mem_write(D,bytes(data));invoke(c,0x200004b8,(D+16+shift,D+16,n))
            check(c.mem_read(D,576)==expected,('overlap',n,shift))
        total+=1
    return total

def lighting(pair):
    def service(c,pc,n,_):
        if pc==RAM+0x2066:ret(c,now)
        elif pc==0x1589e:trace.append(args(c,4))
        else:trace.append((pc,));ret(c,0)
    for c in pair:
        for p in (RAM+0x2066,0x1589e,0x15b60,0x15e86):hook(c,p,service)
    rng=random.Random(0x1dc66)
    for trial in range(3456):
        mode=trial%24;page=trial//24%4
        enable=trial//96%4
        mask=rng.choice([0,1,2,4,7,255])
        now=rng.choice([0,1,10,0xffffffff,65535,rng.getrandbits(32)])
        settings=bytes([mode*4+enable,rng.randrange(256),rng.choice([0,255]),rng.choice([0,1,199,200,255]),rng.randrange(256),mask])
        frame=bytes((page,rng.choice([mask,255]),0,rng.choice([mode,255]),rng.choice([enable,0]),0,0,0))+pack('<I',rng.choice([0,1,1,1,1,1,2,3,4]))
        hist=bytearray([8])+bytearray(43)
        for i in range(8):
            led=rng.randrange(84)
            hist[1+i],hist[9+i]=pair[0].mem_read(RAM+0x262c+2*led,2)
            hist[17+i]=led
            pack_into('<H',hist,25+2*i,rng.choice([0,1,20,100,255,256,65534,65535]))
        res=[]
        for c in pair:
            trace=[]
            c.mem_write(RAM+0x2e00,frame)
            c.mem_write(RAM+0x2f98,settings)
            c.mem_write(RAM+0x2f91,b'\0')
            for offset in (0x36d4,0x3648):c.mem_write(RAM+offset,bytes(hist))
            invoke(c,0x1dc66,budget=200000)
            res.append((trace,c.mem_read(RAM+0x2418,0x7000-0x2418)))
        check(res[0]==res[1],('lighting',trial,mode,page,res[0][0][:2],res[1][0][:2]))
    return trial+1

def run(a,b):
    for test in (route,role_options,expire,growth_paths,lighting):
        print('PASS sweep',test.__name__,test([init(a),init(b)]),flush=True)
if __name__=='__main__':
    import mapped
    run(*mapped.install('growth'))
