"""Synthetic GAP/SMP and signed ATT tests. Both images run on independent
RV32 CPUs. Model the AES block peripheral, task delivery, deterministic
entropy, pool and HCI completion. No device, endpoint or persistent records."""
from pcmap import code as entry_pc
from collections import Counter
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check
from smp_aes import aes128

PARAM,GAP,PRIVATE,LINKS,SMP,ROLES,TASKS,ECC=[RAM+i for i in
    (0x6c78,0x6d00,0x3234,0x32d8,0x32dc,0x6dc0,0x6dd8,0x3348)]
PEER,SESSION,CONFIG,REMOTE,CONTEXT,COUNTER,KEY,MSG,INPUT,OUTPUT,SEED,MAIL,POOL,HOOK=[
    RAM+i for i in (0x4000,0x4100,0x4200,0x4300,0x4400,0x4500,0x4600,0x4700,0x4800,
                   0x4a00,0x4b00,0x4c00,0x5100,0x7200)]
NEW,TAKE,RELEASE,SEND,ALLOC,FREE=0x31d8c,0x31dd2,0x31d60,0x31e3a,RAM+0x13d6,RAM+0x149c
POST,DELAY,CLEAR,ENCRYPT,ENTROPY,RANDOM,SUBMIT,AES=0x3211a,0x3228e,0x324a6,0x3fab0,0x33472,0x3faac,0x3b306,0x41fb6
CENTRAL,PERIPHERAL,LOOKUP,DERIVE,GENERATE,ENCODER=[HOOK+i for i in range(0,24,4)]
VOID={0x3c104,0x3c140,0x3c1cc,0x3c56c,0x3cd12,0x3cda8}
FIELDS={1:6,2:6,3:16,4:16,5:1,6:16,7:10,8:16,9:7,10:16,11:1,12:64,13:16,14:0}

def smp_diff(before,after,init,invoke):
    check(aes128(bytes(range(16)),bytes(range(0,256,17))).hex()=='69c4e0d86a7b0430d8cdb78070b4c55a',
          'AES block fixture')
    cpus=[init(b) for b in (before,after)]
    log={c:[] for c in cpus}
    counts=Counter()
    def put(a,b):
        for c in cpus: c.mem_write(a,b)
    def write(a,fmt,*args): put(a,pack('<'+fmt,*args))
    def read(a,n): return bytes(cpus[0].mem_read(a,n))
    def word(a): return unpack('<I',read(a,4))[0]
    fail_at=tx_status=hook_status=random_status=0
    mail_missing=inbox_empty=False
    arity={NEW:1,TAKE:1,RELEASE:1,SEND:2,ALLOC:2,FREE:1,POST:2,DELAY:3,CLEAR:2,
           ENCRYPT:4,ENTROPY:2,RANDOM:0,SUBMIT:2,AES:3,CENTRAL:3,PERIPHERAL:3,LOOKUP:3,
           DERIVE:4,GENERATE:2,ENCODER:2}
    def hook(c,pc,width,_):
        def data(addr,n): return bytes(c.mem_read(addr,n))
        args=[c.reg_read(X0+10+i) for i in range(arity[pc])]
        status=0
        if pc==ALLOC:
            index=sum(address==ALLOC for address,_ in log[c])
            if index>=16 or args[0]>256: raise ValueError(('pool size',index,args))
            status=0 if index+1==fail_at else POOL+index*256+8
        elif pc==NEW: status=0 if mail_missing else MAIL
        elif pc==TAKE: status=0 if inbox_empty else MSG
        elif pc==SEND:
            n=16 if args[1]==MSG else next(v[0] for p,v in reversed(log[c]) if p==NEW)
            args.append(data(args[1],n))
        elif pc==AES:
            key,block=data(args[0],16),data(args[1],16)
            c.mem_write(args[2],aes128(key,block))
            args=[key,block]
        elif pc==SUBMIT:
            cid,n,ptr=unpack('<HHI',data(args[1],8))
            args=[args[0],cid,data(ptr,n)]
            status=tx_status
        elif pc in (CENTRAL,PERIPHERAL):
            op=args[1]
            # The firmware copies no argument for keypress, and only
            # the low nibbles of both distribution masks are protocol data.
            content=bytearray(data(args[2],FIELDS[op]))
            if op in (1,2):
                content[4]&=15
                content[5]&=15
            args[2]=bytes(content)
            status=hook_status
        elif pc==ENCRYPT:
            args[1:]=[data(p,n) for p,n in zip(args[1:],(8,2,16))]
            status=hook_status
        elif pc==ENTROPY:
            c.mem_write(args[0],bytes(range(230,230+args[1])))
            args=['random',args[1]]
        elif pc==RANDOM: status=random_status
        elif pc==LOOKUP:
            args[1]=data(args[1],8)
            status=hook_status
        elif pc==DERIVE:
            c.mem_write(args[3],bytes(range(32)))
            status=hook_status
        elif pc==GENERATE:
            c.mem_write(args[0],bytes(range(64)))
            c.mem_write(args[1],bytes(range(64,96)))
        elif pc==ENCODER:
            c.mem_write(args[1],data(args[0],7))
            status=hook_status
        log[c].append((pc,tuple(args)))
        c.reg_write(X0+10,status)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        c.mem_write(HOOK,pack('<H',0x8082)*12)
        for pc in arity: c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
    def run(label,pc,*args):
        values=[]
        for c in cpus:
            log[c].clear()
            try: values.append(invoke(c,pc,args,budget=180000))
            except Exception as err:
                raise RuntimeError((label,hex(pc),args,hex(c.reg_read(PC)),log[c][-8:])) from err
        a,b=cpus
        if pc not in VOID: check(values[0]==values[1],str((label,hex(pc),args,values,log[a][-5:])))
        if log[a]!=log[b]: raise AssertionError((label,args,log[a],log[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7100-0x2418) for c in cpus)
        if x!=y:
            raise AssertionError((label,args,[(hex(i+RAM+0x2418),l,r) for i,(l,r)
                                               in enumerate(zip(x,y)) if l!=r][:8]))
        counts[label]+=1
        return values[0]
    def calls(pc): return [args for entry,args in log[cpus[0]] if entry==pc]
    key=bytes(range(16))
    def setup(role=4,active=False):
        put(PEER,bytes(0x2200))
        put(ROLES-96,bytes(132))
        put(PARAM,bytes(136))
        write(PARAM+36,'3H',40,7,16)
        write(TASKS,'10B',5,3,8,6,12,7,4,0,3,2)
        write(LINKS,'4I',PEER,0,ROLES,ROLES+12)
        for c in cpus:c.mem_write(ROLES,pack('<6I',CENTRAL,0,entry_pc(c,0x3bd76),PERIPHERAL,0,LOOKUP))
        write(GAP,'BBBB',1,2,0,5)
        write(GAP+12,'III6s',KEY+16,KEY,COUNTER,b'ABCDEF')
        put(PRIVATE,b'UVWXYZ')
        put(KEY,key+key[::-1])
        write(COUNTER,'I',0x12345678)
        write(PEER,'BxHBB6sB',7,7,3,1,b'abcdef',role)
        put(PEER+24,key)
        write(PEER+40,'I',0xffffffff)
        write(PEER+48,'HxxI',2,SESSION if active else 0)
        write(PEER+60+2,'H',8)
        write(PEER+60+48,'H',4)
        write(PEER+120+2,'H',0xffff)
        write(SESSION,'HBBBB',7,role==8,17,5,2)
        write(SESSION+40,'I',REMOTE)
        write(SESSION+108,'I',CONFIG)
        write(SESSION+128,'I',CONTEXT)
        write(CONFIG-4,'H',7)
        write(CONFIG,'BB16sBxHHB',3,0,key,1,0x0705,0,16)
        write(REMOTE,'BBBBHH',1,0,1,14,0x0301,0)
        write(ECC,'I',SEED+32)
        write(SEED+32,'II',GENERATE,DERIVE)
        write(MSG,'BBHHHI',0xa0,0,7,6,7,INPUT)
        put(INPUT,bytes(range(256)))
        put(OUTPUT,b'\xaa'*128)
        # A valid sequence of pool extents lets the real L2CAP reservation
        # place the six-byte prefix inside the correct allocation.
        write(RAM+0x3384,'III',POOL+4096,POOL+4096,POOL)
        for i in range(16): write(POOL+i*256,'IHH',POOL+(i+1)*256,248,1)

    setup()
    for role in range(16):
        write(TASKS+4,'B',role)
        run('initialize',0x3cd12)
        run('central',0x3cd6c)
        run('peripheral',0x3cd8a)
        check(word(SMP+4)==(ROLES if role&8 else 0),'central callback table')
        check(word(SMP+8)==(ROLES+12 if role&4 else 0),'peripheral callback table')
    run('start',0x3cda8,6)
    check(word(ROLES)==0x3d33c and word(ROLES+12)==0x3e2c2,'role dispatch')
    check(word(ROLES-48)==0x3bef4,'session listener')
    for addr_type in range(4):
        write(GAP+2,'B',addr_type)
        for public in (0,1):
            address=run('address',0x33760,public)
            check(address==(GAP+24 if public or not addr_type else PRIVATE),'address selection')
        for pc in (0x33784,0x3378e,0x3379a,0x337a6): run('GAP fields',pc)

    setup()
    for src,dst in product((INPUT,0),(OUTPUT,0)):
        for pc in (0x3c2a0,0x3c3b8,0x3c3e2,0x3c416,0x3c440,0x3c47c,0x3c4a6,
                   0x3c4c2,0x3c4ec,0x3c516,0x3c542):
            run('decode',pc,src,dst)
    for mask in range(256):
        write(INPUT,'7B',1,3,0,5,16,mask,255-mask)
        write(OUTPUT+4,'H',0xa0b0)
        run('key masks',0x3c2a0,INPUT,OUTPUT)
        check(read(OUTPUT+4,2)==bytes([0xb0|(~mask&15),0xa0|(mask&15)]),'distribution masks')
        write(INPUT+1,'B',mask)
        run('failure code',0x3c4a6,INPUT,OUTPUT)
    for io,oob,length in product(range(6),range(3),(0,6,7,8,15,16,17,255)):
        write(INPUT,'7B',2,io,oob,1,length,5,7)
        result=run('pair features',0x3c2a0,INPUT,OUTPUT)
        expected=18 if not 7<=length<=16 else 24 if io>4 or oob>1 else 0
        check(result==expected,'pairing parameter status')
    for peer_len,local_len,cfg,requested in product((7,10,15,16,17),(7,16),(0,CONFIG),(0,REMOTE)):
        write(REMOTE+3,'B',peer_len)
        write(CONFIG+24,'B',local_len)
        write(SESSION+108,'I',cfg)
        write(SESSION+40,'I',requested)
        run('local features',0x3c140,SESSION,OUTPUT)
        run('selected length',0x3c280,SESSION)
    run('local absent',0x3c140,0,OUTPUT)
    run('no key size',0x3c280,0)

    for fail_at,tx_status,hook_status in product((0,1),(0,7),(0,1)):
        setup()
        run('send',0x3c070,7,7,INPUT,ENCODER)
        run('end',0x3c0cc,7,INPUT+1)
        run('respond',0x3c104,PEER,REMOTE)
        run('security request',0x34406,7,5)
    tx_status=fail_at=hook_status=0
    for role,enabled,hook_status,op in product((4,8),(0,1),(0,5),range(0,17)):
        setup(role)
        if not enabled: write(SMP+4,'II',0,0)
        write(INPUT,'7B',op,3,0,1,16,7,5)
        run('SMP dispatch',0x3c56c,MSG)
        run('SMP channel',0x3c668,MSG)
    hook_status=0
    for handle,io,oob,length in product((7,99),(3,5),(0,2),(6,16,17)):
        setup()
        write(MSG+2,'H',handle)
        write(INPUT,'7B',1,io,oob,1,length,7,5)
        run('feature dispatch',0x3c56c,MSG)
    for subevent,role,enabled,hook_status in product((0,5,8,0x30,0xff),(4,8),(0,1),(0,1)):
        setup(role)
        write(MSG,'BBBxH8sH',0x92,0x3e,subevent,7,b'abcdefgh',0x1234)
        if not enabled: write(SMP+8,'I',0)
        run('LE event',0x3c668,MSG)
    hook_status=0
    for random_status,stage,status,mail_missing in product((0,2),(None,0,1),(0,7),(False,True)):
        setup()
        write(MSG,'BBxxHxxI',0x92,14,0x2018,INPUT)
        write(INPUT,'B8s',status,b'ABCDEFGH')
        if stage is not None:
            write(SMP,'I',SEED)
            write(SEED,'BB16s',stage,3,b'1234567890abcdef')
        run('random completion',0x3c668,MSG)
        if stage==0 and not status and not random_status:
            write(INPUT+1,'8s',b'IJKLMNOP')
            run('second completion',0x3c668,MSG)
            if not mail_missing: check(read(MAIL,18)==b'\xc1\0ABCDEFGHIJKLMNOP','128-bit event')
    mail_missing=False
    for inbox_empty,recipient,events in product((False,True),(8,255),(0,1,2,3,4,6,8,0x4000,0x8000,0x8003)):
        setup()
        write(TASKS+2,'B',recipient)
        write(MSG,'BB',0x92,2)
        run('events',0x3cc5e,6,events)
    inbox_empty=False

    for fail_at,tx_status,role,size in product((0,1,2,3),(0,7),(4,8),(6,7,16,17)):
        setup(role)
        write(CONFIG+24,'B',size)
        run('start pairing',0x3ca4c,role==8,6,7,CONFIG)
        setup(role)
        write(CONFIG+24,'B',size)
        run('GAP authentication',0x33ea2,CONFIG-4,0)
    tx_status=fail_at=0
    for role in (4,8):
        setup(role)
        status=run('GAP handshake',0x33ea2,CONFIG-4,0)
        check(status==0 and word(PEER+52)!=0 and word(PEER+56)!=0,'pairing state created')
        if role==8: check(calls(SUBMIT)==[(7,6,bytes([1,3,0,1,16,7,5]))],'request on channel 6')
        run('pairing busy',0x3ca4c,role==8,6,7,CONFIG)
        run('no peer',0x3ca4c,role==8,6,9,CONFIG)
        # The C9 controller adapter accepts at most the 16-byte key field.
        for hook_status,enabled,n in product((0,1),(0,1),(0,7,15,16)):
            setup(role)
            if not enabled: write(SMP+4,'I',0)
            run('encryption',0x3c17c,7,KEY,0x1234,INPUT,n)
            write(INPUT+26,'B',n)
            run('bond activation',0x33f80,7,1,INPUT,1)
    hook_status=0

    for role,state,method in product((4,8),(0,17,18,81,82),range(8)):
        setup(role,True)
        write(SESSION+3,'BBB',state,6,method)
        run('submit',0x3c906,KEY,7)
    for role,number in product((4,8),(0,123456,999999,1000000)):
        setup(role,True)
        run('user passkey',0x3404a,number,7)
    for role,kind in product((4,8),range(4)):
        setup(role,True)
        write(GAP+2,'B',kind)
        run('legacy confirmation',0x3c1cc,SESSION,KEY,INPUT,OUTPUT)
    for active,hook_status in product(range(3),(0,1,0x105)):
        setup(4,True)
        if not active: write(ECC,'I',0)
        elif active==1: write(SEED+36,'I',0)
        run('DHKey provider',0x3c192,SESSION)
    hook_status=0
    for fail_at,identity,address in product((0,1),(KEY,0),(OUTPUT,0)):
        setup()
        status=run('private address',0x3c7cc,identity,address)
        matched=run('resolve address',0x3c9ee,identity,address)
        if not status:
            check(matched==0 and read(OUTPUT+5,1)[0]>>6==1,'private address round trip')
            run('different identity',0x3c9ee,KEY+16,address)
    fail_at=0

    # The sign counter is prepended in big endian in the CMAC input.
    # The synthetic input is the AES-CMAC one-block known-answer vector.
    setup()
    cmac_key=bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')[::-1]
    put(KEY,cmac_key)
    put(PEER+24,cmac_key)
    put(INPUT,bytes.fromhex('2e409f96e93d7e117393172a')[::-1])
    write(COUNTER,'I',0x6bc1bee2)
    status=run('CMAC known answer',0x3c820,INPUT,12,OUTPUT)
    check(status==0 and read(OUTPUT,12)==bytes.fromhex('e2bec16b44414d6bb4160a07'),'signed command bytes')
    check(run('accept signature',0x3cb0e,7,1,INPUT,12,OUTPUT)==0 and word(PEER+40)==0x6bc1bee2,
          'peer sign counter event')
    for length,counter in product((1,3,11,12,13,16,27,28,29,64,120,244),(0,1,0x12345678,0xffffffff)):
        setup()
        write(COUNTER,'I',counter)
        check(run('sign',0x3c820,INPUT,length,OUTPUT)==0,'signature result')
        check(word(COUNTER)==(counter+1)&0xffffffff,'signing counter advancement')
        check(run('verify',0x3cb0e,7,1,INPUT,length,OUTPUT)==0,'signature verification')
    for fail_at in range(1,8):
        setup()
        run('sign allocation',0x3c820,INPUT,12,OUTPUT)
        run('verify allocation',0x3cb0e,7,1,INPUT,12,OUTPUT)
    fail_at=0
    for previous,flags,required in product((0,5,6,7,0xffffffff),(0,2),(0,1)):
        setup()
        write(COUNTER,'I',6)
        write(PEER+4,'B',flags)
        write(PEER+40,'I',previous)
        run('counter setup',0x3c820,INPUT,14,OUTPUT)
        run('counter state',0x3cb0e,7,required,INPUT,14,OUTPUT)
    return dict(counts)
