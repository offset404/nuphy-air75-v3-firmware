"""Run the 70 host and HCI entry points in two isolated RV32 CPUs.
Capture controller arguments, actual event serialization and return rules.
Only fabricated test vectors are used. No radio or host stack is accessed.
"""
from collections import Counter
from random import Random
from struct import pack,pack_into
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

# Host, command, downstream controller, completion/status opcode, argument
# widths. b=byte, h=16-bit field, p=buffer, e=EDIV (pointer on host side).
# A missing controller denotes a command implemented locally.
ROUTES=(
    (0x3fa6c,0x44c5c,0x45404,0x0406,'hb'),
    (0x3fa70,0x44c74,0x45460,None,  'hb'),
    (0x3fa74,0x450da,None,   None,  'h'),
    (0x3fa78,0x44cac,None,   0x0c49,'b'),
    (0x3fa7c,0x44c78,None,   0x0c35,'bpp'),
    (0x3fa8c,0x44cd6,0x45488,0x1009,''),
    (0x3fa90,0x44cfc,0x454ac,0x2002,''),
    (0x3fa94,0x44d22,0x454d2,0x2005,'p'),
    (0x3fa98,0x44d46,0x45582,0x200a,'b'),
    (0x3fa9c,0x44d6a,0x4567c,0x200e,''),
    (0x3faa0,0x44d8c,0x45a32,0x2010,''),
    (0x3faa4,0x44db0,0x45834,0x2011,'bp'),
    (0x3faa8,0x44dd4,0x458c0,0x2013,'hhhhhhh'),
    (0x3faac,0x44df2,0x45a86,0x2018,''),
    (0x3fab0,0x44e16,0x45abc,0x2019,'hpep'),
    (0x3fac0,0x44e2e,0x45c0e,0x201a,'hp'),
    (0x3fac4,0x44e5e,0x45d3a,0x201b,'h'),
    (0x3fac8,0x44e8e,0x456a4,0x2020,'hhhhhhh'),
    (0x3facc,0x44ec0,0x457f4,0x2021,'hb'),
    (0x3fad0,0x44ef2,0x45d8a,0x2027,'bppp'),
    (0x3fad4,0x44f18,0x45e3e,0x2029,''),
    (0x3fad8,0x44f3e,0x45e8a,0x202d,'b'),
    (0x3fadc,0x44f64,0x45eea,0x202e,'h'),
    (0x3fae0,0x44f8a,0x45f38,0x2031,'bbb'),
    (0x3fae4,0x44fb0,0x45f80,0x2032,'hbbbh'),
    (0x3fb2e,0x44fd0,0x4632e,0x2037,'bbbbp'),
    (0x3fb32,0x44ff6,0x4649c,0x2038,'bbbbp'),
    (0x3fb36,0x4501c,0x4663c,0x2039,'bbppp'),
    (0x3fb3a,0x45042,0x467e4,0x203e,'bhhh'),
    (0x3fb3e,0x45068,0x468d8,0x203f,'bbbp'),
    (0x3fb42,0x4508e,0x46a3c,0x2040,'bb'),
    (0x3fb46,0x450b4,0x46b50,0x2042,'bbhh'),
    (0x3fb4a,0x450e6,0x46bfc,0x2051,'bbbbb'),
    (0x3fb4e,0x4510c,0x46c90,0x2052,'bb'),
    (0x3fb52,None,   0x46cc4,None,  'hbhp'),
)
STATUS={0x0406,0x2013,0x2019,0x2032}
RETURN_ZERO={0x0406,0x200e,0x2018,0x2019,0x201a,0x201b,0x2020,0x2021}
HANDLE_REPLY={0x201a,0x201b,0x2020,0x2021}
OUT_BYTES={0x1009:6,0x2002:3,0x2018:8}
FLAG,BANK=0x44c4c,0x4000d000
COMPLETE,COMMAND_STATUS,ALLOC,SEND=0x3f6a4,0x3f706,0x31d8c,0x31e3a
EVENT,INPUT,EDIV,LINK=RAM+0x5000,RAM+0x5400,RAM+0x5b00,RAM+0x4200
FLOW,LIMIT,LE_TASK=RAM+0x6ef4,RAM+0x6ee8,RAM+0x6dd8

def hci_cmd_diff(before,after,init,invoke):
    cores=[init(image) for image in (before,after)]
    rng=Random(0x44c5c)
    counts=Counter()
    trace=[]
    def read(cpu,addr,n): return bytes(cpu.mem_read(addr,n))
    def put(addr,data):
        for cpu in cores: cpu.mem_write(addr,data)
    def word(addr,v): put(addr,pack('<I',v&0xffffffff))
    def arg(cpu,k): return cpu.reg_read(X0+10+k)
    def service(cpu,addr,size,user):
        if addr==COMPLETE:
            op,n,p=tuple(arg(cpu,k) for k in range(3))
            if not 1<=n<=9: raise ValueError(('completion size',op,n))
            trace.append(('complete',op,read(cpu,p,n)))
            # Deliberately perturb the local reply before the caller resumes.
            # Real dispatch normally just copies it to the message queue.
            if mutate:
                cpu.mem_write(p,bytes([replacement]))
            return
        if addr==COMMAND_STATUS:
            trace.append(('status',arg(cpu,0),arg(cpu,1)))
            return
        if addr==ALLOC:
            trace.append(('alloc',arg(cpu,0)))
            value=EVENT if allocate else 0
        elif addr==SEND:
            trace.append(('send',arg(cpu,0),arg(cpu,1)))
            value=phase&1
        else:
            if addr!=controller:
                raise ValueError(('unexpected controller',hex(addr),opcode,controller))
            if opcode in OUT_BYTES:
                trace.append(('controller-output',addr))
                if real: return
                cpu.mem_write(arg(cpu,0),payload)
            else:
                trace.append(('controller',addr,tuple(arg(cpu,k) for k in range(len(signature)))))
                if real: return
            value=status
        cpu.reg_write(X0+10,value)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    def radio(cpu,op,addr,size,value,user):
        trace.append(('bank',addr,size,value&0xffffffff))
    def read_ediv(cpu,op,addr,size,value,user):
        ediv_reads.update(range(addr,addr+size))
    for cpu in cores:
        cpu.mem_map(BANK,4096)
        for address in (COMPLETE,COMMAND_STATUS,ALLOC,SEND,*(r[2] for r in ROUTES if r[2])):
            cpu.hook_add(UC_HOOK_CODE,service,begin=address,end=address)
        cpu.hook_add(UC_HOOK_MEM_WRITE,radio,begin=BANK,end=BANK+63)
        cpu.hook_add(UC_HOOK_MEM_READ,read_ediv,begin=EDIV,end=EDIV+7)

    # Check observable results and all mutable globals below the stack.
    # Pointer values for local replies may differ; compare their bytes.
    def run(pc,args):
        nonlocal trace,ediv_reads
        results=[]
        for cpu in cores:
            trace=[]
            ediv_reads=set()
            cpu.mem_write(EVENT,sentinel)
            cpu.mem_write(BANK,registers)
            cpu.mem_write(RAM+0x7800,bytes([phase^0x72])*0x800)
            saved=[(X0+i,0x178121*i) for i in (8,9,*range(18,28))]
            cpu.reg_write_batch(saved)
            try: result=invoke(cpu,pc,args)
            except Exception as exc:
                raise ValueError((hex(pc),phase,hex(cpu.reg_read(PC)),trace)) from exc
            if not all(cpu.reg_read(k)==v for k,v in saved): raise ValueError(('saved registers',hex(pc)))
            expected={args[2],args[2]+1} if pc==0x3fab0 else set()
            if ediv_reads!=expected: raise ValueError(('EDIV access',hex(pc),ediv_reads,expected))
            results.append((result if pc!=FLAG else None,trace,read(cpu,BANK,64),read(cpu,RAM+0x2418,0x7000-0x2418)))
        a,b=results
        if a!=b:
            raise ValueError(('HCI command',hex(pc),phase,args,a[:2],b[:2],
                              [(hex(i+0x2418),x,y) for i,(x,y) in enumerate(zip(a[-1],b[-1])) if x!=y][:8]))
        counts[pc]+=1
        return a[0]
    def verify(pc,expected_args):
        observed=[]
        if controller:
            observed.append(('controller-output',controller) if opcode in OUT_BYTES else
                            ('controller',controller,tuple(expected_args)))
        packet=bytearray(sentinel)
        error=(opcode==0x0c35 and not valid)
        if opcode is None or (opcode==0x0c35 and valid):
            result=status if controller else 0
        elif opcode in STATUS:
            observed.append(('status',status,opcode))
            size=6
            packet[:6]=pack('<HBBH',0xf91,status,1,opcode)
            result=0 if opcode in RETURN_ZERO else status
        else:
            reply=0x12 if error else status if controller else 0
            tail=pack('<H',expected_args[0]) if opcode in HANDLE_REPLY else payload
            observed.append(('complete',opcode,bytes([reply])+tail))
            if mutate: reply=replacement
            size=13+len(tail)
            pack_into('<HB',packet,0,0xe91,1+len(tail))
            pack_into('<H',packet,4,opcode)
            pack_into('<I',packet,8,EVENT+12)
            packet[12]=reply
            packet[13:size]=tail
            result=0 if opcode in RETURN_ZERO or pc==0x3fa7c else reply
        if opcode is not None and (opcode!=0x0c35 or error):
            observed.append(('alloc',size))
            if allocate: observed.append(('send',task,EVENT))
        if observed!=trace or read(cores[0],EVENT,len(packet))!=(packet if allocate else sentinel):
            raise ValueError(('event encoding',hex(pc),phase,trace,observed,read(cores[0],EVENT,len(packet)),packet))
        if command==0x450da and read(cores[0],LIMIT,2)!=pack('<H',expected_args[0]):
            raise ValueError('buffer size')
        if command==0x44cac and read(cores[0],FLOW,1)!=bytes([expected_args[0]]):
            raise ValueError('flow mode')
        return result

    word(RAM+0x3304,BANK)
    trace=[]
    ediv_reads=set()
    real=False
    for phase in range(48):
        registers=rng.randbytes(64)
        sentinel=rng.randbytes(32)
        run(FLAG,())
        value=int.from_bytes(registers[4:8],'little')|0x100
        if trace!=[('bank',BANK+4,4,value)]: raise ValueError('controller enable')
        allocate=phase%5!=0
        mutate=bool(phase&1)
        replacement=(0xaa+phase)&255
        task=phase+2
        put(LE_TASK,bytes([task]))
        status=(0,1,0x12,0x1a,0x80,0xf1,0xff,rng.randrange(256))[(phase//2)%8]
        put(INPUT,rng.randbytes(0x600))
        for host,command,controller,opcode,signature in ROUTES:
            payload=rng.randbytes(OUT_BYTES.get(opcode,0))
            args=[]
            for i,kind in enumerate(signature):
                if kind=='p': v=INPUT+i*0x100
                elif kind=='e':
                    v=(0,0xffff,0x1234,0x8042,0x0100,rng.getrandbits(16))[phase%6]
                    ediv_address=EDIV+phase%4
                    put(EDIV,bytes([0x5c])*8)
                    put(ediv_address,pack('<H',v))
                else:
                    mask=255 if kind=='b' else 65535
                    v=(0,1,mask,0x8137,rng.getrandbits(16))[(phase+i)%5]&mask
                args.append(v)
            if opcode==0x0c35:
                args=[int(bool(phase&1)),INPUT if phase&2 else 0,INPUT+32 if phase&4 else 0]
                put(INPUT+32,pack('<H',0x100 if phase&8 else 0))
                valid=(phase&15)==15
            for pc in (host,command):
                if pc is None: continue
                supplied=args[:]
                if pc==0x3fab0: supplied[2]=ediv_address
                result=run(pc,supplied)
                expected=verify(pc,args)
                if result!=expected: raise ValueError(('status propagation',hex(pc),phase,result,expected))
    # Retain actual controller lookup, address/limits reads, PHY selection
    # and security state updates on a synthetic in-memory connection.
    real=True
    allocate=True
    mutate=False
    for phase in range(32):
        for host,command,controller,opcode,signature in ROUTES:
            if host not in (0x3fa8c,0x3fa90,0x3fa94,0x3fab0,0x3fac0,0x3fae4,0x3fb52): continue
            put(RAM+0x6ea8,bytes(0x128))
            put(RAM+0x6f90,rng.randbytes(6))
            put(RAM+0x6bf4,rng.randbytes(16))
            word(RAM+0x6f40,LINK)
            put(LINK,bytes(0x200))
            role=(phase>>2)&1
            put(LINK+8,pack('<HBB',5,16,role))
            put(LINK+16,bytes([0x24]))
            put(LINK+0x4c,bytes([(phase>>3)&1]))
            put(INPUT,rng.randbytes(96))
            put(EDIV,rng.randbytes(8))
            handle=6 if phase%7==0 else 5
            args={0x3fa8c:(),0x3fa90:(),0x3fa94:(INPUT,),
                  0x3fab0:(handle,INPUT,EDIV+phase%4,INPUT+16),
                  0x3fac0:(handle,INPUT+16),0x3fae4:(handle,phase&3,2,1,phase&3),
                  0x3fb52:(handle,2,0,INPUT)}[host]
            run(host,args)
            if host==0x3fab0:
                # Independently check little-endian extraction from the host
                # buffer through to the controller's connection record.
                expected=(read(cores[0],INPUT,8)+read(cores[0],args[2],2)
                          if handle==5 and role==0 else bytes(10))
                if read(cores[0],LINK+399,10)!=expected:
                    raise ValueError(('connection random and EDIV',phase))
            elif host==0x3fa8c:
                if read(cores[0],EVENT+13,6)!=read(cores[0],RAM+0x6f90,6):
                    raise ValueError('controller address event')
    if len(counts)!=70: raise ValueError(('HCI entry count',len(counts)))
    print('PASS HCI commands',sum(counts.values()),'paired cases,',
          len(counts),'entries, including 224 real controller calls',flush=True)
    return counts
