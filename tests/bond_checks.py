"""BLE bond manager differential tests, with synthetic item storage.

Compare the real stock and reconstructed CPU implementations. The mocked
boundary is persistence, GAP requests, the link directory and callbacks.
No user records, hardware keys or devices are used by the test.
"""
from pcmap import fixture as stub_pc
from pcmap import fixture
from collections import Counter
from struct import pack
from random import Random
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

RECORDS,PEER,OUT,EVENT,NEW,KEYS=map(lambda n:RAM+n,(0x5000,0x5100,0x5180,0x5200,0x5260,0x5300))
# Anchor synthetic callbacks to valid instructions in both images.
# Interior padding can move when GCC relaxes a neighboring routine.
CALLBACKS,STATE_EVENT=RAM+0x5400,stub_pc(0x2685a)
READ,WRITE,COMMIT=0x32d36,0x33022,0x32fc8
ALLOC,FIND,VISIT=RAM+0x13d6,0x3b828,0x3baa6
REMOVE,ACTIVE,RESOLVE,ENTER=0x46ed0,0x344e4,0x340a8,0x3404a
SIZES={0x3b8b4:1,0x3fad8:1,ALLOC:2,FIND:1,VISIT:1,REMOVE:1,ACTIVE:0,COMMIT:1,RESOLVE:2,ENTER:2,
       0x332f0:0,0x3faa0:0,0x3fad4:0,0x3faa4:2,0x3fad0:4,0x37134:3,
       0x37b66:2,0x33f80:4,0x33ea2:2,0x34450:3,0x38268:3,0x396fc:1,
       0x34406:2,0x3402a:1,0x344ba:2,0x34576:2,STATE_EVENT:3,READ:3,WRITE:3}
# Capture pointed-to argument contents, including those on different stacks.
BUFFERS={0x3b8b4:((0,6),),0x3faa4:((1,6),),0x3fad0:((1,6),(2,16),(3,16)),0x37134:((2,1),),
         0x33f80:((2,28),),0x33ea2:((0,32),),0x34450:((2,20),),RESOLVE:((0,16),(1,6))}
RETURNS=(0x48d8e,0x48fa0,0x4900a,0x49060,0x491ae,0x492aa,0x485ee,0x488ce,0x480b8,0x473ea,0x473a0,0x475aa,0x4763c,0x476b4,0x47a28,0x47bcc,0x47d2a,0x47db2,0x47e4e,0x47eac)

PASSCODE,EXCHANGE,ERROR,ROLE,RSSI=(fixture(0x2f58c),fixture(0x2f58e),fixture(0x2f590),fixture(0x2f594),fixture(0x2f598))
MESSAGE,ATTRIBUTE=RAM+0x5500,RAM+0x5600
TAKE,RELEASE,POST,FIRST,NEXT,READ_ATTR=0x31dd2,0x31d60,0x3211a,0x384e8,0x3898a,0x38a4c
SIZES.update({PASSCODE:4,EXCHANGE:4,ERROR:2,ROLE:2,RSSI:2,TAKE:1,RELEASE:1,POST:2,
              FIRST:5,NEXT:4,READ_ATTR:8,0x344e8:3,0x37742:2,0x46e9c:0,
              0x36372:2,0x36474:2,0x36576:2})

SIZES.update({0x31e3a:2,0x327a8:1,0x3409e:1,0x36028:2,0x3619c:1,
              0x3631a:1,0x36340:0,0x3634c:1,0x36366:2,0x3663c:1,0x36662:1,0x36696:1,
              0x37276:6,0x3b722:3,0x3bafc:0,0x3fae0:3})
BUFFERS[0x3b722]=((1,8),)

def bond_diff(before,after,init,invoke):
    rng=Random(0xb07d75)
    cpus=[init(image) for image in (before,after)]
    cases=Counter()
    paths=Counter()
    items={}
    logs={c:[] for c in cpus}
    advertising=Counter()
    def memory(c,addr,size): return bytes(c.mem_read(addr,size))
    def service(c,pc,n,_):
        args=[c.reg_read(X0+10+i) for i in range(SIZES[pc])]
        result=0
        if pc==READ:
            key,size,dst=args
            result=3 if key in unavailable else 0
            # A failed read has a deterministic output in this fixture.
            data=items.get(key,bytes([255])*size)[:size]
            assert len(data)==size,(key,size)
            c.mem_write(dst,data)
            args[2]=data
        elif pc==WRITE:
            key,size,src=args
            data=memory(c,src,size)
            args[2]=data
            if write_failure: result=1
            else: items[key]=data
        elif pc==0x36028:
            request=memory(c,args[1],10)
            # Only the at-capacity path leaves bytes 1..7 uninitialized in
            # stock. Downstream users may still read them. Record this delta
            # separately and check all ten bytes in every configured mode.
            fallback=phase%3 >= (memory(c,RAM+0x6bff,1)[0]&3)
            if fallback:
                assert request[0]==3
                if c is cpus[1]:assert request[1:8]==bytes(7)
                else:advertising['original_nonzero']+=int(any(request[1:8]))
            if c is cpus[0]:
                advertising['capacity' if fallback else 'configured']+=1
                if request[0]==3 and not fallback:advertising['configured_mode3']+=1
            args[1]=request[:1]+request[8:] if fallback else request
            result=phase%2
        elif pc in (0x3631a,0x3634c,0x37276): result=phase%3
        elif pc==0x327a8: result=255 if phase%5==0 else 9
        elif pc==0x3bafc: result=phase%3
        elif pc==TAKE: result=MESSAGE if phase%7 else 0
        elif pc==FIRST:
            result=ATTRIBUTE if phase%4 else 0
            c.mem_write(args[4],pack('<H',39))
        elif pc==NEXT: result=ATTRIBUTE+16 if phase%5 else 0
        elif pc==READ_ATTR:
            c.mem_write(args[3],pack('<H',phase%4))
            c.mem_write(args[4],pack('<H',2))
            args[3:5]=[phase%4,2]
            result=int(phase%5==1)
        elif pc in (0x36372,0x36474,0x36576): result=phase&15
        elif pc==ALLOC:
            result=0 if allocation_error else RECORDS
        elif pc==FIND:
            result=PEER if linked else 0
        elif pc==REMOVE:
            result=int(args[0]==stop_at)
        elif pc==RESOLVE:
            result=int(memory(c,args[0],16)!=match)
        elif pc==ENTER: result=pin_result
        elif pc==0x3402a: result=0x8410+args[0]
        elif pc==ACTIVE: result=busy
        elif pc==0x3b8b4: result=linked
        elif pc==0x34576: result=phase%7
        for i,size in BUFFERS.get(pc,()):
            args[i]=memory(c,args[i],size)
        logs[c].append((pc,*args,result))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    for c in cpus:
        for pc in SIZES: c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def put(a,b):
        for c in cpus: c.mem_write(a,b)
    def byte(a,v): put(RAM+a,bytes([v&255]))
    def word(a,v): put(RAM+a,pack('<I',v))
    def run(entry,*args):
        nonlocal items
        snapshot=items.copy()
        results=[]
        for c in cpus:
            items=snapshot.copy()
            logs[c].clear()
            saved=[(X0+i,i*0x765432) for i in (8,9,*range(18,28))]
            c.reg_write_batch(saved)
            v=invoke(c,entry,args,budget=80000)
            assert all(c.reg_read(i)==value for i,value in saved)
            results.append((v if entry in RETURNS else None,logs[c],items,
                            memory(c,RAM+0x2418,0x7000-0x2418)))
        if results[0]!=results[1]:
            for part,(left,right) in enumerate(zip(*results)):
                if left==right: continue
                if part in (1,3):
                    k=next((i for i,(a,b) in enumerate(zip(left,right)) if a!=b),min(len(left),len(right)))
                    if part==3: k0=hex(RAM+0x2418+k)
                    else: k0=k
                    raise ValueError((hex(entry),cases[entry],args,part,k0,left[k:k+2],right[k:k+2]))
                raise ValueError((hex(entry),cases[entry],args,part,left,right))
        cases[entry]+=1
        paths.update(e[0] for e in results[0][1])
        return results[0][0]

    for phase in range(144):
        # Distinct local, peer, identity and signing material plus subscription
        # fixtures. Exercise missing items, erased records and write failures.
        count=(0,1,2,4,5,3)[phase%6]
        slot=rng.randrange(count) if count else 0
        linked=bool(phase%7)
        unavailable=set()
        write_failure=not phase%11
        allocation_error=not phase%13
        busy=not phase%9
        stop_at=rng.randrange(6)
        pin_result=(0,1,254,42)[phase%4]
        items={2:rng.randbytes(16)}
        blank=bytes([255])*6
        for i in range(6):
            base=0x20+6*i
            addr=blank if (i+phase)%5==0 else rng.randbytes(6)
            flags=rng.randrange(65536) if phase%4 else phase&3
            record=addr+rng.randbytes(6)+pack('<HBB',flags,(phase+i)%3,i&1)
            put(RECORDS+16*i,record)
            items[base]=record
            for k in (1,2):
                size=(0,6,7,13,16,17,255)[(phase+i+k)%7]
                items[base+k]=rng.randbytes(26)+bytes([size,255 if phase%2 else 0])
            items[base+3]=rng.randbytes(16) if phase%8 else bytes([255])*16
            items[base+4]=rng.randbytes(16) if phase%3 else bytes([255])*16
            items[base+5]=rng.randbytes(4)
            rows=bytearray(64)
            for j in range((0,1,3,16)[phase%4]):
                rows[4*j:4*j+4]=pack('<HBB',j+10,j+2,0)
            items[0x70+i]=bytes(v^255 if k%4!=3 else v for k,v in enumerate(rows))
            if (i+phase)%9==0: unavailable.add(base)
            if (i+phase)%11==0: unavailable.add(0x70+i)
            if (i+phase)%13==0: unavailable.add(base+2)
        element=0x20+6*slot
        kind=phase%5
        role=(4,8,8,4,12)[(phase//3)%5]
        addr=items[element][6:12] if kind==2 else items[element][:6]
        if phase%6==4: addr=rng.randbytes(6)
        match=items[element+3] if phase%4 else b''
        put(PEER,pack('<HHBB',0,51,1,kind)+addr+bytes([role])+rng.randbytes(47))
        put(NEW,addr+rng.randbytes(10))
        put(EVENT,rng.randbytes(24))
        put(KEYS,rng.randbytes(128))
        put(RAM+0x330c,rng.randbytes(72))
        put(RAM+0x2eb8,rng.randbytes(8))
        put(RAM+0x6e44,rng.randbytes(32))
        word(0x3314,RECORDS)
        word(0x3344,0)
        word(0x334c,CALLBACKS if phase%4 else 0)
        word(0x3350,CALLBACKS if phase%5 else 0)
        word(0x5404,STATE_EVENT if phase%3 else 0)
        word(0x6bf0,0 if phase%2 else 9)
        byte(0x6bf6,count)
        byte(0x3319,count)
        byte(0x3318,phase%3)
        byte(0x330f,phase&1)
        byte(0x3310,(phase>>1)&1)
        byte(0x2ebb,phase%3)
        byte(0x2ebe,(phase//5)%3)
        byte(0x2ebf,phase%2)
        for entry in (0x4700a,0x47034,0x47088,0x47104,0x4800c):
            run(entry)
        run(0x471c2,PEER)
        run(0x471ce,51,slot,phase,role,phase&1)
        run(0x47242,51,kind,phase&1)
        run(0x473a0,PEER+6)
        run(0x475aa,count if phase%3==0 else slot,OUT if phase%7 else 0)
        run(0x475f4,51,phase,0x12)
        for field in (phase,0x400+phase%36,0x400+(phase+13)%36,0xffff):
            run(0x47a28,field,OUT)
        run(0x47bcc,kind,PEER+6,OUT if phase%2 else 0)
        run(0x47cb0,51)
        run(0x47e4e,51,phase%3,rng.getrandbits(32))
        run(0x47eac,kind,PEER+6,51,role)
        run(0x47e94,51)
        run(0x47e28,CALLBACKS)
        run(0x4763c,slot,phase&1)
        attr=(0,10,11,0xfad0,400)[phase%5]
        value=(0,1,0,2,255)[(phase//3)%5]
        run(0x476b4,slot,attr,value)
        handle=0xffff if phase%2 else 51
        run(0x47d2a,handle,(phase>>1)&1)
        run(0x47db2,handle,attr,value)
        for k in range(4): word(0x5208+4*k,KEYS+32*k if phase&(1<<k) else 0)
        run(0x473ea,0,EVENT)
        run(0x473ea,NEW,0)
        if run(0x473ea,NEW,EVENT)==0:
            run(0x473ea,0,0)
            assert run(0x473ea,0,0)==1
        # Exercise the entire bond parameter setter including unknown IDs,
        # deferred removals, marker changes and the 0x420 success-status quirk.
        put(RAM+0x6bf8,pack('<H',(68,69,72)[phase%3]))
        word(0x3348,0 if phase%4==0 else CALLBACKS)
        for field in range(36):
            if field in (4,12): size=16
            elif field in (7,15): size=4
            elif field==16: size=0
            elif field in (23,26,27): size=7
            elif field==32: size=36
            else: size=1
            if phase%6==0: size=0
            elif phase%6==1 and field in (26,27): size=1
            if size==7: data=bytes([kind])+addr
            elif size==36: data=bytes([role,kind])+addr+rng.randbytes(28)
            elif size==4: data=pack('<I',(0,999999,1000000,4294967295)[phase%4])
            else: data=bytes([(0,1,2,3,4,5,6,7,9,16,17,255)[(phase+field)%12]])+rng.randbytes(15)
            put(OUT,data)
            run(0x480b8,field+0x400,size,OUT if size else 0)
        run(0x480b8,phase,2,OUT)
        # GAP events, hardware error hook, subscription iteration, task
        # message ownership and the three overlapping role state nibbles.
        word(0x5400,PASSCODE if phase%2 else 0)
        word(0x5408,EXCHANGE)
        word(0x5410,ROLE)
        word(0x5414,RSSI)
        word(0x3358,CALLBACKS+16)
        word(0x6c18,ERROR)
        put(RAM+0x6e64,rng.randbytes(64))
        if phase%3==0:
            put(RAM+0x6e74,memory(cpus[0],RAM+0x6e64,16))
            put(RAM+0x6e84,memory(cpus[0],RAM+0x6e94,16))
        put(RAM+0x335c,rng.randbytes(40))
        put(MESSAGE,rng.randbytes(64))
        byte(0x5500,0xd0)
        byte(0x5501,(0,0,6,0x31)[phase%4])
        byte(0x5503,kind)
        put(MESSAGE+4,addr)
        put(MESSAGE+10,pack('<H',51))
        byte(0x2eba,(phase//4)%4)
        for event in (9,11,12,14,15,26,255):
            byte(0x5502,event)
            run(0x485ee,MESSAGE)
        for event in (0,1,2,3,4,5,6,19,20,27,28):
            byte(0x5502,event)
            byte(0x5501,(0,0,6,0x31)[phase%4])
            word(0x3380,phase%8)
            run(0x48a7e,MESSAGE)
        run(0x48d2e,MESSAGE)
        put(MESSAGE,bytes([0x91,0x0e,0,0,5,20,0,0])+pack('<I',KEYS))
        run(0x48d2e,MESSAGE)
        put(MESSAGE,pack('<BBBBHBB',0xd0,0,10,0,51,5,0))
        word(0x5514,KEYS if phase%4 else 0)
        word(0x3344,0)
        run(0x485ee,MESSAGE)
        put(MESSAGE,pack('<BBHBBHH',(0xb1,0xb0,0xd0,0x52)[phase%4],0,51,30 if phase%4==1 else 0,0,10,1))
        word(0x3344,EVENT)
        word(0x3340,0)
        put(ATTRIBUTE+10,pack('<H',15))
        for bits in (0x8007,2,1,4,0): run(0x488ce,51,bits)
        byte(0x6bff,phase%4)
        byte(0x336b,1)
        byte(0x3368,3 if phase%2 else 1)
        byte(0x3367,1)
        byte(0x3372,1)
        byte(0x336a,1)
        put(MESSAGE,bytes([0xd0,0,0])+addr)
        for bits in (0x8000,0x4000,1,2,4,0): run(0x48d8e,0,bits)
        run(0x48fa0,51,6,24,0,90,2)
        word(0x3380,phase%7)
        run(0x4900a,51,CALLBACKS,CALLBACKS+16)
        for field in range(25):
            run(0x491ae,0x300+field,OUT)
            n={1:16,2:16,3:4,10:6,17:2,18:2}.get(field,1)
            value=(0,1,2,3,6,7,15,255)[(field+phase)%8]
            put(OUT,bytes([value])+bytes(15))
            if field in (5,22,23):
                byte({5:0x3367,22:0x3372,23:0x336a}[field],int(value==0))
            run(0x492aa,0x300+field,n,OUT)
        run(0x491ae,phase,OUT)
        run(0x492aa,phase,2,OUT)
        run(0x49154)
        run(0x49060)
        run(0x47b32)
        run(0x4712c)
        run(0x47900)
        run(0x477a6)
        run(0x47ff4,phase)
    assert advertising['configured_mode3'] and advertising['capacity']
    print('Advertising payload scope',dict(advertising),flush=True)
    assert len(cases)==40 and not set(SIZES)-paths.keys(),set(SIZES)-paths.keys()
    print('PASS BLE bond manager',sum(cases.values()),'cases,',len(cases),'functions,',
          sum(paths.values()),'service calls',flush=True)
