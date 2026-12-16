"""Compare radio bring-up, record updates and ADC transactions on two RV32 CPUs.

All data is synthetic. The flash service reads/writes a per-CPU bytearray.
The clock, PRNG, lower radio stack and transport commands use deterministic
results. The actual on-device formatting, record update and ADC setup routines
execute in the simulator.
"""
from pcmap import code, ptr_words
from collections import Counter
from itertools import product
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM,END

def startup_modes_diff(before,after,init,invoke):
    pair=(init(before),init(after))
    rng=Random(0x2ab9a)
    counts=Counter()
    irq=0xe000e000
    timer=0xe000f000
    adc=0x40001056
    storage,trace,entropy,serial,reads={},{},{},{},{}
    arity={0x2cb56:2,0x2c9f0:0,0x2ca28:1,0x2cba2:4,0x2cbfa:0,0x270d6:0,0x2ceda:0,
           0x2000014e:4,0x2673e:0,0x20a30:0,0x5505a:1,0x550b4:0,0x327e0:1,0x26888:1,
           0x2951c:1}

    def service(c,addr,size,user):
        args=tuple(c.reg_read(X0+10+i) for i in range(arity[addr]))
        result=0
        if addr==0x2000014e:
            operation,target,ptr,n=args
            result=page_error
            if operation==6:
                serial[c]+=1
                factory=b'\x01\x20\x30\x40\xab\xcd'
                if first_read_invalid and serial[c]==1: factory=b'\xff'*6
                c.mem_write(ptr,factory)
                args=(operation,target,n,factory)
            else:
                if not (0<=target<=len(storage[c])-n): raise ValueError(('model range',target,n))
                payload=bytes(c.mem_read(ptr,n)) if operation==10 else None
                args=(operation,target,n,payload)
                if not result:
                    if operation==11: c.mem_write(ptr,bytes(storage[c][target:target+n]))
                    elif operation==9: storage[c][target:target+n]=b'\xff'*n
                    elif operation==10: storage[c][target:target+n]=payload
                    else: raise ValueError(('unexpected operation',operation))
        elif addr==0x2ceda and already_restarted:
            c.mem_write(RAM+0x310c,pack('<I',1))
        elif addr==0x20a30: result=0x10203040
        elif addr==0x550b4:
            # Force collisions with the factory suffix and other profiles.
            result=next(entropy[c])
            args=(result,)
        elif addr==0x327e0:
            config=ptr_words(c,c.mem_read(args[0],60),(32,36,40,44,48,52,56))
            if unpack('<3I',config[32:44])!=(0x20e46,0x2b17c,0x2a856):
                raise ValueError(('service callback addresses',config))
            if unpack('<2I',config[52:60])!=(0x2a7fa,0x2a816):
                raise ValueError(('storage callback addresses',config))
            args=(config,)
            result=library_error
        elif addr==0x2951c:
            if args[0]==0x57c00:
                number,page,text=(c.reg_read(X0+i) for i in (11,12,13))
                args+=(number,page,bytes(c.mem_read(text,13)))
            elif args[0]==0x57c30:
                args+=(c.reg_read(X0+11),)
        trace[c].append((hex(addr),*args))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    def peripheral(c,access,addr,width,value,user):
        if addr==irq+0x180 and value==0x1000:
            pc=c.reg_read(PC)
            step=4 if c.mem_read(pc,1)[0]&3==3 else 2
            if c.mem_read(pc+step,4)!=pack('<HH',1,1):
                raise ValueError(('missing radio IRQ settling cycles',hex(pc)))
        trace[c].append(('write',hex(addr),width,value))

    def adc_read(c,access,addr,width,value,user):
        if addr==adc+4:
            reads[c]+=1
            if reads[c]==polls+2:
                c.mem_write(addr,bytes([c.mem_read(addr,1)[0]&0xfe]))
        trace[c].append(('read',hex(addr),width))

    for c in pair:
        c.mem_map(irq,8192)
        for address in arity: c.hook_add(UC_HOOK_CODE,service,begin=address,end=address)
        for address,n in ((irq,512),(timer,24),(adc,8)):
            c.hook_add(UC_HOOK_MEM_WRITE,peripheral,begin=address,end=address+n-1)
        c.hook_add(UC_HOOK_MEM_READ,adc_read,begin=adc,end=adc+7)

    def setup(record):
        initial=rng.randbytes(0x60)
        for c in pair:
            storage[c]=bytearray([255])*0x8000
            storage[c][0x500:0x530]=record
            c.mem_write(RAM+0x561c,initial)
            c.mem_write(RAM+0x3110,b'\0')
            c.mem_write(RAM+0x310c,bytes(4))
    def both(address,data):
        for c in pair: c.mem_write(address,data)

    def run(tag,entry,*args,halt=False):
        results=[]
        for c in pair:
            reads[c]=serial[c]=0
            entropy[c]=iter((0x1234abcd,0x12343344,0x12341234,0x123498ac,0x135782cd,0x1010abcd))
            trace[c]=[]
            if halt:
                # Wait for the terminal spin loop, then confirm that one more
                # instruction leaves the PC unchanged and no service runs.
                c.reg_write_batch([(X0+1,END),(X0+2,RAM+0x8000)]+[(X0+10+i,v) for i,v in enumerate(args)])
                c.emu_start(code(c,entry),END,count=30000)
                stopped=c.reg_read(PC)
                if stopped==END: raise ValueError(('failure path returned',tag))
                c.emu_start(stopped,END,count=1)
                if stopped!=c.reg_read(PC): raise ValueError(('not halted',tag,hex(stopped)))
            else:
                results.append(invoke(c,entry,args,budget=200000))
        a,b=pair
        if entry in (0x2a816,0x2a856) and results[0]!=results[1]:
            raise ValueError((tag,results))
        if trace[a]!=trace[b]: raise ValueError((tag,trace[a],trace[b]))
        if storage[a]!=storage[b]: raise ValueError((tag,'nonvolatile data'))
        for address,n in ((RAM+0x2418,0x7600-0x2418),(irq,512),(timer,24),(adc,8)):
            x,y=(c.mem_read(address,n) for c in pair)
            if x!=y:
                raise ValueError((tag,[(hex(address+i),j,k) for i,(j,k) in enumerate(zip(x,y)) if j!=k][:12]))
        counts[tag[0]]+=1

    page_error=library_error=polls=0
    already_restarted=first_read_invalid=False
    blank=bytes([255])*48
    setup(blank)
    for running,already_restarted in product((0,1,2,0xffffffff),(False,True)):
        both(RAM+0x310c,pack('<I',running))
        run(('restart',running,already_restarted),0x2a78e)
    for page_error in (0,1,2,255):
        for words in (0,1,4,15,64):
            both(RAM+0x7000,rng.randbytes(256))
            run(('storage',words,page_error),0x2a816,0x7800,words,RAM+0x7000)
    page_error=0
    for polls in (0,1,2,16):
        for _ in range(32):
            both(adc,rng.randbytes(8))
            run(('adc',polls),0x2a856)
    addresses=(bytes(6),b'\xff'*6,b'\xff'*4+b'\0\xff',
               b'\x01\x02\x03\x04\x33\x44',b'\x99\x88\x77\x66\x12\x34',
               b'\xff\xff\xff\xff\xff\x01')
    for i,values in enumerate(product(addresses,repeat=3)):
        record=bytes([i%4])+b''.join(values)+rng.randbytes(29)
        setup(record)
        run(('reset',i),0x2a92e)
        for renew in (0,1):
            first_read_invalid=bool(i&1)
            requested=(0,1,2,3,0xffffffff,0x100)[i%6]
            setup(record)
            run(('initialize',i,requested,renew),0x2ab9a,requested,renew)
    for selected in (0,1,2,3,4,255):
        for requested in (0,1,2,3,4,255,0xffffffff):
            for renew in (0,1):
                setup(bytes([selected])+blank[1:])
                run(('empty',selected,requested,renew),0x2ab9a,requested,renew)
    for selected in (0,1,2,3,255):
        for requested in (0,1,2,3,255):
            setup(bytes([selected])+rng.randbytes(47))
            run(('remember',selected,requested),0x2aab6,requested)
    for channel in (0,1,2,3):
        for mask in range(256):
            for requested in (0,1):
                setup(rng.randbytes(25)+bytes([mask])+rng.randbytes(22))
                both(RAM+0x3110,bytes([channel]))
                run(('linked',channel,mask,requested),0x2ab06,requested)
    for library_error in (1,255):
        setup(blank)
        run(('library_failure',library_error),0x2ab9a,3,0,halt=True)
    library_error=0
    both(0x59094,b'?')
    setup(blank)
    run(('version_mismatch',),0x2ab9a,3,0,halt=True)
    print('PASS startup modes',dict(counts),flush=True)
