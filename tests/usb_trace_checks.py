"""Compare the real RV32 trace path and USB wake/stop register sequences."""
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM,USB,BUF

def usb_trace_diff(before,after,init,invoke):
    pair=(init(before),init(after))
    rng=Random(0x2951c)
    writes={c:[] for c in pair}
    counts={'port':0,'trace':0,'trace_error':0}
    ctl=0x4000101a
    irq=0xe000e000
    def record(c,access,address,size,value,data):
        if address==irq+0x180 and value==1<<22:
            pc=c.reg_read(PC)
            # Decode the store width independently before verifying both C.NOPs.
            width=4 if c.mem_read(pc,1)[0]&3==3 else 2
            if c.mem_read(pc+width,4)!=pack('<HH',1,1):
                raise ValueError(('missing USB interrupt settling cycles',hex(pc)))
        writes[c].append((hex(address),size,value))
    def service(c,address,size,user):
        if address==0x20b10:
            writes[c].append(('configure',c.reg_read(X0+10),c.reg_read(X0+11)))
        elif address==0x20001ebe:
            writes[c].append(('delay',c.reg_read(X0+10)))
        elif address==0x2c88e: c.reg_write(X0+10,0xffffffff)
        elif address==0x29c36: c.reg_write(X0+10,3)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in pair:
        c.mem_map(irq,4096)
        for addr in (0x20b10,0x20001ebe): c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
        for addr,n in ((USB,64),(ctl,2),(irq,512)):
            c.hook_add(UC_HOOK_MEM_WRITE,record,begin=addr,end=addr+n-1)
    def both(addr,data):
        for c in pair: c.mem_write(addr,data)
    def run(kind,code,*args):
        for c in pair:
            writes[c].clear()
            invoke(c,code,args,budget=200000)
        a,b=pair
        if writes[a]!=writes[b]: raise ValueError(('register sequence',hex(code),writes[a],writes[b]))
        for addr,n in ((USB,64),(ctl,2),(irq,512),(RAM+0x2418,0x7600-0x2418)):
            x,y=(c.mem_read(addr,n) for c in pair)
            if x!=y:
                raise ValueError((hex(code),args,[(hex(addr+i),j,k) for i,(j,k) in enumerate(zip(x,y)) if j!=k][:10]))
        counts[kind]+=1

    for i in range(128):
        both(ctl,rng.randbytes(2))
        both(USB,rng.randbytes(3))
        both(RAM+0x30e9,bytes([i%4]))
        run('port',0x297bc)
        run('port',0x2968e)
    # The firmware formatter and EP4 transport run unmodified here. Only
    # the final two tests substitute error returns from those services.
    text=RAM+0x7000
    name=RAM+0x7100
    both(name,b'Air75\0')
    for enabled in (0,1):
        for ready,busy in ((0,0),(1,0),(1,1)):
            for fmt in (None,b'',b'\n',b'%u:%s:%x',b'%u %x %u %u %u',b'Z'*60,b'Q'*61,b'W'*62,b'R'*100):
                both(RAM+0x30d5,bytes([enabled]))
                both(RAM+0x30dc,bytes([ready]))
                both(RAM+0x3103,bytes([busy]))
                both(RAM+0x5394,rng.randbytes(24))
                both(BUF+128,bytes(64))
                if fmt is not None: both(text,fmt+b'\0')
                run('trace',0x2951c,text if fmt is not None else 0,42,name,0x1234abcd,4,5)
                if enabled and ready and not busy and fmt==b'%u:%s:%x':
                    if not bytes(pair[1].mem_read(BUF+128,64)).startswith(b'\xfe\x01\0' + b'42:Air75:1234abcd'):
                        raise ValueError('trace content')
    for addr in (0x29c36,0x2c88e):
        for c in pair: c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
        run('trace_error',0x2951c,text)
    print('PASS USB trace and port',counts,flush=True)
