"""Deterministic EP1..4 stress cases. Calls stop at clock and wait routines.
Their mocked return values are chosen here without writing executable memory.
Run alongside tests/emulate.py using the identical original rebuild.
"""
from pcmap import Runtime
from emulate import *

def endpoints(img):
    c=cpu_init(img)
    c.mem_map(0xe000e000,0x1000)
    gp,sp=(c.reg_read(r) for r in (UC_RISCV_REG_GP,UC_RISCV_REG_SP))
    ready, busy, since=gp-1292,gp-1256,gp-1276
    packet=RAM+0x7200
    payload=bytes(range(64))
    c.mem_write(packet,payload)
    dma=unpack('<4I',c.mem_read(gp-1588,16))
    dst=[dma[i]+64 for i in (1,2,3)]+[dma[0]+128]
    def call(pos,arg=packet,n=8,events=()):
        c.reg_write(UC_RISCV_REG_RA,END)
        c.reg_write(UC_RISCV_REG_A0,arg)
        c.reg_write(UC_RISCV_REG_A1,n)
        pc=APP+pos
        for stop,val in events:
            run(c,pc,stop)
            if stop==RAM+0x1e24:
                require(c.reg_read(UC_RISCV_REG_A0)==100,'poll delay argument')
            c.reg_write(UC_RISCV_REG_A0,val)
            pc=Runtime(c.reg_read(UC_RISCV_REG_RA))
        run(c,pc,END)
        require(c.reg_read(UC_RISCV_REG_SP)==sp and c.reg_read(UC_RISCV_REG_GP)==gp,'stack and gp')
        return c.reg_read(UC_RISCV_REG_A0)
    def stamp(i):
        return unpack('<I',c.mem_read(since+4*i,4))[0]
    def tick(v):
        return RAM+0x2066,v
    def clear():
        c.mem_write(busy,bytes(4))
        c.mem_write(since,bytes(16))
        for a in dst:c.mem_write(a,b'\xff'*64)
    for i,entry in enumerate([0x16820,0x1693a,0x16a54,0x16b6e]):
        clear()
        c.mem_write(ready,b'\x00')
        require(call(entry)==0,'offline send')
        c.mem_write(ready,b'\x01')
        c.mem_write(busy+i,b'\x01')
        require(call(entry,events=[tick(0xfffffffe),tick(0), (RAM+0x1e24,0),tick(1),tick(2)])==0,
                'first timeout')
        require(stamp(i)==2 and c.mem_read(busy+i,1)==b'\x01','first timestamp')
        require(call(entry,events=[tick(1),tick(4),tick(4)])==0,'two ticks boundary')
        require(stamp(i)==2 and c.mem_read(busy+i,1)==b'\x01','retry too early')
        require(call(entry,events=[tick(2),tick(5),tick(5)])==0,'stale busy')
        require(c.mem_read(busy,4)==bytes(4) and stamp(i)==0,'stale busy reset')
        require(c.mem_read(dst[i],64)==b'\xff'*64,'timeout copied data')
        require(call(entry,events=[tick(6)])==1,'post-timeout retry')
        require(c.mem_read(dst[i],64)==payload[:8]+b'\xff'*56,'retry payload')
        require(c.mem_read(busy,4)==bytes(j==i for j in range(4)),'busy mask')
    print('EP1..4: 20 checks of offline sends, timeout, wraparound, retry and payload')
    clear()
    c.mem_write(0xe000e000,pack('<2I',0x34567800,0x12))
    for n in range(256):
        clear()
        test=call(0x16c36,n=n)
        valid=1<=n<=64
        require(test==(0 if valid else 3),'EP4 size status')
        expected=payload[:n]+b'\xff'*(64-n) if valid else b'\xff'*64
        require(c.mem_read(dst[3],64)==expected,'EP4 data')
        require(c.mem_read(busy+3,1)[0]==int(valid),'EP4 busy')
    require(call(0x16c36,arg=0)==3,'null packet')
    c.mem_write(ready,b'\x00')
    require(call(0x16c36)==1,'inactive')
    c.mem_write(ready,b'\x01')
    c.mem_write(busy+3,b'\x01')
    require(call(0x16c36)==2,'busy')
    require(c.mem_read(0xe000e100,8)==pack('<2I',0x34567800,0x12),'IRQ mask restore')
    print('Checked EP4: all 256 lengths, null input, inactive, busy and IRQ mask restore')
    call(0xd260,arg=APP+0x4480c)
    for before in [0,1]:
        for after in [0,1]:
            clear()
            c.mem_write(gp-1979,bytes([before]))
            c.mem_write(gp-1656,pack('<H',after<<7))
            call(0x17638,events=[tick(7)] if before!=after else [])
            require(c.mem_read(gp-1979,1)[0]==after,'mode cache')
            expected=bytes(i==after and before!=after for i in range(4))
            require(c.mem_read(busy,4)==expected,'mode change endpoint')
            if before!=after:
                # The USB bitmap path strips report ID 6 before EP2 transmission.
                report=bytes(19 if after else 8)
                require(c.mem_read(USB+0x24+4*after,1)[0]==len(report),'mode length')
                require(c.mem_read(dst[after],len(report))==report,'mode release payload')
    print('Verified all four six-key and bitmap mode transitions')

if __name__=='__main__':
    endpoints(stock())
