"""Connection state and privacy comparisons in isolated RV32 CPUs.
All clocks, buffers, key bytes, identities and events below are synthetic.
The source images run their own list traversal, counters, arithmetic, RX
delivery and task dispatch with deterministic scheduler and pool adapters.
"""
from pcmap import code
from collections import Counter
from random import Random
from struct import pack,unpack_from
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

HOST=RAM+0x6ea8
CONN,FRAME,PACKETS,IDENTITY,INPUT=RAM+0x3800,RAM+0x4100,RAM+0x4300,RAM+0x4500,RAM+0x4700
MSG,POOL=RAM+0x4900,RAM+0x5000
CLOCK,WAKE,ERROR=0x5a800,0x5a840,0x5a880
ALLOC,FREE=RAM+0x13d6,RAM+0x149c
CREATE,SEND,HCI=0x31d8c,0x31e3a,0x46da2
TIMER,ABSOLUTE,CANCEL=0x323b6,0x32012,0x324f0
ROTATE,RESET=0x51776,0x51812
SERVICES={ALLOC:2,FREE:1,CLOCK:0,WAKE:1,ERROR:2,CREATE:1,SEND:2,HCI:4,
          TIMER:4,ABSOLUTE:5,CANCEL:1,ROTATE:2,RESET:0,0x32a5e:2,0x3211a:2,0x329d8:2,
          0x4ca80:1,0x4ca44:2,0x32ac6:0,0x421b2:1}
SERVICES.update({0x46d80:3,0x46d84:3,0x46d88:5,0x46d94:3,0x46d98:1,0x46d9c:2,0x46da0:1,
                 0x425d6:0,0x324a6:2,0x423d2:3,0x4264c:1,0x4e508:2,0x4e132:0,0x32230:2})
SERVICES.update({0x46da6:9,0x46db0:5,0x46db4:3,0x46db8:3,0x46dbc:5,0x46dc0:5,
                 0x46dc4:5,0x46dc8:11,0x46dde:4,0x46de2:1,0x46de6:1,0x46dea:0,
                 0x46dee:4,0x46df6:2,0x46dfa:1,0x46dfc:1})
SERVICES.update({0x424de:4,0x32684:2,RAM+0xd36:3})
RETURNS={0x4ff6a,0x4ccec,0x4ce22,0x4ce4a,0x4cf00,0x4d4e6,0x50104,0x50146,0x50294,0x4e9f8,0x50458}

def ll_session_diff(before,after,init,invoke):
    handlers=unpack_from("<38I",before,0x593a0-0x13000)

    RETURNS.update(handlers)
    cpus=[init(b) for b in (before,after)]
    assert tuple(code(cpus[1],pc) for pc in handlers)==unpack_from("<38I",after,0x593a0-0x13000)
    rng=Random(0x55025)
    trace={c:[] for c in cpus}
    counts=Counter()
    called=Counter()
    def memory(c,a,n): return bytes(c.mem_read(a,n))
    def service(c,pc,_,data):
        nonlocal used
        args=[c.reg_read(X0+10+i) for i in range(min(8,SERVICES[pc]))]
        if SERVICES[pc]>8:
            sp=c.reg_read(X0+2)
            args.extend(int.from_bytes(memory(c,sp+4*i,4),'little') for i in range(SERVICES[pc]-8))
        if pc==0x46dc8:
            for i in (4,5,6):
                if args[i]: args[i]=memory(c,args[i],6)
        if pc in (0x46dfa,0x46dfc):
            # Byte zero is reserved for the event code, left unspecified on stock.
            args[0]=memory(c,args[0]+1,4 if pc==0x46dfa else 8)
        result=0
        if pc==ALLOC:
            used+=1
            result=0 if used==fail_at else POOL+(used-1)*0x400
        elif pc==0x4e508:
            c.mem_write(args.pop(),pack('<I',phase//3))
            result=(0,1,0xffffffff)[phase%3]
        elif pc==CLOCK:
            result=(now+sum(t[0]==CLOCK for t in trace[c]))&0xffffffff
        elif pc==RAM+0xd36:
            args.append(memory(c,FRAME,args[2]+2))
            timer=RAM+0x6f20
            c.mem_write(timer,bytes([memory(c,timer,1)[0]|32]))
        elif pc==TIMER:
            c.mem_write(args[3],bytes([17]))
            result=17
        elif pc==ABSOLUTE:
            c.mem_write(args[3],bytes([18]))
            result=18
        elif pc==CREATE: result=MSG if phase%7 else 0
        elif pc==SEND:
            args.append(memory(c,args[1],4))
            result=int(phase%8==0)
        elif pc==HCI: result=int(phase%5==0)
        elif pc==ROTATE:
            args.append(memory(c,args[0],16))
            c.mem_write(args[1],rotated)
        elif pc==0x421b2: result=0xfffffff1
        elif pc==0x329d8: result=divisor
        elif pc==0x32a5e: result=phase%5
        trace[c].append((pc,*args,result))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    # Keep test callbacks in their own mapped range outside the application.
    # Interior addresses in a real function may contain compressed data or
    # padding, which can make the decoder fault before the hook runs.
    for c in cpus:
        c.mem_write(0x5a800,b'\x82\x80'*256)
        for pc in SERVICES: c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)
    def put(addr,value):
        for c in cpus: c.mem_write(addr,value)
    def byte(a,v): put(a,bytes([v&255]))
    def short(a,v): put(a,pack('<H',v&0xffff))
    def word(a,v): put(a,pack('<I',v&0xffffffff))
    def run(entry,*args):
        nonlocal used
        result=[]
        for c in cpus:
            used=0
            trace[c].clear()
            saved=[(X0+i,i*0x131313) for i in (8,9,*range(18,28))]
            c.reg_write_batch(saved)
            value=invoke(c,entry,args,budget=100000)
            assert all(c.reg_read(reg)==v for reg,v in saved)
            result.append((value if entry in RETURNS else None,trace[c],memory(c,RAM+0x2418,0x7000-0x2418),memory(c,0x40001022,32)))
        if result[0]!=result[1]:
            for part,(a,b) in enumerate(zip(*result)):
                if a==b: continue
                if part==0: raise ValueError((hex(entry),phase,args,a,b))
                i=next((j for j,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
                raise ValueError((hex(entry),phase,args,part,i if part==1 else hex(RAM+0x2418+i),a[i:i+3],b[i:i+3]))
        counts[entry]+=1
        called.update(t[0] for t in result[0][1])
        return result[0][0]
    # Each event table entry gets a distinct synthetic callback.
    for i in range(38):
        addr=0x5a900+4*i
        word(0x593a0+i*4,addr)
        for c in cpus: c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
        SERVICES[addr]=1
    used=0
    for phase in range(224):
        now=(10,10000,0xffffffd0,rng.getrandbits(32))[phase%4]
        divisor=(0,177,2400,100000,3000)[phase%5]
        rotated=rng.randbytes(6)
        fail_at=phase%6
        put(HOST,rng.randbytes(0x120))
        put(CONN,rng.randbytes(0x1200))
        put(POOL,rng.randbytes(0xc00))
        word(RAM+0x3224,CLOCK)
        word(RAM+0x33a0,WAKE if phase%5 else 0)
        word(RAM+0x339c,2 if phase%3 else 0)
        word(RAM+0x6c18,ERROR if phase%6 else 0)
        byte(RAM+0x6c74,phase%7==0)
        byte(RAM+0x6c00,phase)
        byte(RAM+0x6c01,phase>>1)
        short(RAM+0x6c70,(32768,0,64000,1600,32000)[phase%5])
        word(RAM+0x6c6c,(0xffffffff,0x1000000,1000000)[phase%3])
        byte(RAM+0x6bf7,phase%5)
        short(RAM+0x6bf8,(20,100,260,512,65535)[phase%5])
        word(RAM+0x6dfc,FRAME)
        short(HOST+0x2e,phase+9)
        n=phase%4+1
        def link_list(count):
            word(HOST+0x98,CONN if count else 0)
            word(HOST+0x9c,CONN+(count-1)*512 if count else 0)
            word(HOST+0xa8,0)
            short(HOST+0xb0,count)
            for i in range(count):
                p=CONN+i*512
                word(p,p+512 if i+1<count else 0)
                short(p+8,(1,3,2,7)[i])
                byte(p+11,(i+phase)&1)
                byte(p+0x1c,0x80 if phase%3 else 0)
                byte(p+0x1d,0)
                short(p+0x3a,8*(1+((i+phase)%3)))
                short(p+0x58,8+(phase%8))
                word(p+0x8c,8+(phase%8) if phase%3 else 10+i)
                word(p+0x90,1000+(i-1)*(phase%11))
                word(p+0x114,FRAME)
                word(p+0x120,0)
                short(p+0x1c8,phase%255)
                byte(p+0x55,phase%8+1)
        link_list(n)
        c=CONN+(phase//4%n)*512
        word(HOST+0xa4,c)
        word(c+0x108,2)
        byte(c+0x146,phase%3)
        byte(c+0x147,(phase>>1)%3)
        byte(FRAME,phase)
        for pos in (0xe4,0xec):
            word(c+pos,0xffffffff if phase%5 else phase)
            word(c+pos+4,(0,126,127,128)[phase%4])
        for entry in (0x4ccec,0x4cdb4,0x4cde2,0x4ce22,0x4ce4a,0x4ce16,0x4ce72,0x4cec2):
            run(entry,c)
        run(0x4cf00)
        for entry in (0x4cf22,0x4cfe4,0x4d092,0x4d18c):
            link_list(n)
            run(entry,c)
        for entry in (0x4d356,0x4d3ca,0x4ee5e,0x506e4,0x505a6):
            run(entry,c)
        run(0x4ee04,FRAME)
        run(0x50104,71,128,6)
        for p in (PACKETS,PACKETS+16):
            word(p,p+16 if p==PACKETS and phase%2 else 0)
            word(p+4,FRAME)
        word(c+0x120,PACKETS if phase%3 else 0)
        byte(c+0xf,phase)
        short(c+0x42,phase%3)
        run(0x50146,0 if phase%13==0 else (1,3,2,7)[phase//4%n])
        run(0x4d4e6,c,15)
        run(0x4d8f0,c if phase%3 else 0)
        run(0x4d91a,c if phase%5 else 0)
        link_list(phase%5)
        run(0x4e950)
        run(0x4eacc)
        run(0x4e9f8)
        run(0x4eafe,(1,2,3,7,99)[phase%5])
        link_list(phase%5)
        run(0x50458)

        # A comparison span includes ten state bytes beyond the address.
        # Vary all 16 positions, exact equality, empty lists and non-members.
        put(IDENTITY,rng.randbytes(128))
        word(IDENTITY+60,IDENTITY+64)
        word(IDENTITY+124,0)
        byte(HOST+0xc4,2)
        word(HOST+0xc8,IDENTITY)
        byte(IDENTITY+10,phase&1)
        byte(IDENTITY+18,phase&2)
        run(0x501d4,IDENTITY)
        run(0x50236,IDENTITY+64 if phase%3 else INPUT)
        run(0x50224,INPUT,phase)
        put(INPUT,memory(cpus[0],IDENTITY,64))
        k=phase%18
        if k<16: byte(INPUT+4+k,memory(cpus[0],INPUT+4+k,1)[0]^1)
        if k==16: byte(INPUT+3,memory(cpus[0],INPUT+3,1)[0]^1)
        if phase%4<2: put(INPUT+26,bytes(16))
        if phase%4 in (0,2): put(INPUT+42,bytes(16))
        status=run(0x50294,INPUT)
        if k==17: assert status==18
        run(0x503f0)
        run(0x50294,INPUT)
        run(0x50444)

        word(RAM+0x6c0c,phase%2)
        run(0x4e78c,c if phase%5 else 0)
        run(0x4eba2,CONN)
        word(HOST+0x90,CONN)
        byte(CONN+0x3a,(2,0,255)[phase%3])
        byte(CONN+0x40,255 if phase%2 else 3)
        for off,bank in ((0x32f0,0x6000),(0x32fc,0x6100),(0x3304,0x6200)):
            word(RAM+off,RAM+bank)
        put(RAM+0x6000,rng.randbytes(0x300))
        byte(RAM+0x6deb,phase%9)
        byte(RAM+0x6ded,phase%2)
        run(0x4eeb2)
        byte(RAM+0x6deb,phase%9)
        byte(RAM+0x6dec,3)
        run(0x4f034,12)
        run(0x4eff2,CONN)
        link_list(n)
        def event(kind,detail,handle):
            put(MSG,pack('<BBH',kind,detail,handle))
            return run(0x4ff6a,MSG)
        assert event(0x80,phase%42,1)==int(phase%42>=38)
        for detail in (8,12,19,26,48,87,255,100):
            event(0x81,detail,1 if phase%3 else 77)
        word(RAM+0x6bf0,phase%3)
        word(RAM+0x6c44,INPUT if phase%6 else 0)
        for p in (PACKETS,PACKETS+16,PACKETS+32):
            word(p,PACKETS+16 if p==PACKETS else 0)
            word(p+4,FRAME if phase%4 else 0)
        word(CONN+0x118,PACKETS if phase%3 else 0)
        word(CONN+0x120,PACKETS+32)
        word(CONN+0x110,FRAME)
        short(CONN+0x44,65534 if phase%5==0 else 3)
        event(0x81,5,1 if phase%2 else 77)
        if phase%2==0: run(0x4e7ee,CONN)
        run(0x4eb8e)

        # Exercise every real target of the 38-entry table, for present
        # and absent connections, both roles, and resolved/direct peers.
        link_list(n)
        adv,initiator,scan=RAM+0x5800,RAM+0x5900,RAM+0x5a00
        put(adv,rng.randbytes(768))
        word(HOST+0x58,adv)
        word(HOST+0x60,adv if phase%5 else 0)
        word(HOST+0x90,initiator if phase%7 else 0)
        word(HOST+0x7c,scan if phase%5 else 0)
        word(adv,0)
        byte(adv+8,1)
        word(adv+0x30,IDENTITY)
        word(initiator+0x84,IDENTITY)
        word(CONN+0x120,0)
        byte(CONN+0x160,127 if phase%5 else phase)
        byte(CONN+0x159,phase%2)
        short(CONN+0x197,phase*131)
        for target in handlers:
            run(target,1 if phase%3 else 77)

        # The link timer and DMA registers point to simulated RAM banks.
        # Capture every fragment before the firmware reuses its TX buffer.
        byte(HOST+0x78,0)
        byte(HOST+0x79,2)
        word(adv+0x4c,FRAME)
        word(adv+0xa8,POOL)
        short(adv+0x84,(0,14,248,250,251,252,253,255,300,510,722)[phase%11])
        byte(adv+0x80,phase%3)
        byte(adv+0x7c,(0,3,4,16,17,18)[phase%6])
        short(adv+0x82,phase)
        short(adv+0x88,phase)
        byte(RAM+0x6c01,7)
        short(RAM+0x6c70,32768)
        word(adv+0x98,now+(3 if phase%2 else 10))
        run(0x4f8f8)
        run(0x4f6be,adv)
        run(0x4f0ce,adv)
    assert len(counts)==83 and not set(SERVICES)-called.keys(),(counts,set(SERVICES)-called.keys())
    print('PASS LL sessions',sum(counts.values()),'cases,',len(counts),'functions,',
          sum(called.values()),'boundary calls',flush=True)
