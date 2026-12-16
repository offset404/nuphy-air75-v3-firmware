"""Compare one-shot state, profile selection and ordered filter calls."""
import random,struct
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC

def filter_diff(before,after,init,invoke):
    cpus=[init(before),init(after)]
    rng=random.Random(0x17b44)
    record=0x20007200
    chain=[0x1bc90,0x2732e,0x19da4,0x1a090,0x1bcd2,0x1bf9e]
    services={0x17724:1,0x20340:0,0x1a120:1,0x16996:1,0x178d6:1,
              0x16e48:1,0x16b5a:1,0x16a60:2,0x1adc4:2,0x273a8:2,0x17a5c:1,
              0x1a0d4:0,0x167ee:0,0x26a3a:1,0x20001ebe:1,0x26722:0,0x2673e:0,
              **dict.fromkeys(chain,2)}
    trace=[]
    def service(c,addr,size,data):
        args=[c.reg_read(X0+10+i) for i in range(services[addr])]
        if addr in (0x16e48,0x16b5a,0x16a60):args[0]&=65535
        if addr==0x1adc4:args[1]&=65535
        trace.append((hex(addr),*args))
        result={0x16e48:3,0x16b5a:1,0x1adc4:code,0x20340:occupied}.get(addr,int(addr!=stop))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for addr in services:c.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)
    counts={}
    for i in range(2500):
        code=rng.choice([4,0x7c00,0x7c01,0x7c02,0x7c03,0x7c5a,0x7c5b,0x7c5c])
        occupied=rng.randrange(2)
        stop=rng.choice(chain+[0,0,0,0,0,0,0x17a5c])
        event=struct.pack('<HHIII',0x0104,123,1,rng.randrange(2),0)
        start=0x20002eee
        state=bytes([rng.randrange(2)])+rng.randbytes(144)
        mask=rng.randrange(256)
        for fn in (0x17726,0x17758,0x1793e,0x179a0,0x179fc,0x17abe,0x17b44):
            if i>=500 and fn!=0x17b44: continue
            values=[]
            for c in cpus:
                trace.clear()
                c.mem_write(start,state)
                c.mem_write(record,event)
                result=invoke(c,fn,(record if fn>=0x17abe else mask,))
                values.append((result if fn in (0x17758,0x17b44) else None,list(trace),c.mem_read(start,145).hex()))
            if values[0]!=values[1]:raise ValueError((hex(fn),mask,hex(code),values))
            counts[hex(fn)]=counts.get(hex(fn),0)+1
    return counts

if __name__=='__main__':
    from lab_checks import init,invoke,port,em
    print(filter_diff(em.stock(),port.load(),init,invoke))
