"""Offline RV32 simulation, fixed test data. No physical device APIs."""
from emulate import *
from random import Random

def replay(image):
    c=cpu_init(image)
    gp=c.reg_read(UC_RISCV_REG_GP)
    sp=c.reg_read(UC_RISCV_REG_SP)
    tx=unpack('<4I',c.mem_read(gp-0x634,16))
    ready,busy=gp-0x50c,gp-0x4e8
    tmp=RAM+0x7200
    def call(pos,a):
        c.reg_write(UC_RISCV_REG_A0,a)
        c.reg_write(UC_RISCV_REG_RA,END)
        run(c,APP+pos,END)
        require(c.reg_read(UC_RISCV_REG_SP)==sp and c.reg_read(UC_RISCV_REG_GP)==gp,'ABI state')
        return c.reg_read(UC_RISCV_REG_A0)
    # Original wired functions selected via the keyboard's transport selector.
    call(0xd260,APP+0x4480c)
    c.mem_write(ready,bytes([1]))
    # Stand in for the clock only in emulated memory. Host immediately polls after each report.
    from unicorn import UC_HOOK_CODE
    def tick(cpu,pc,n,data):
        cpu.reg_write(UC_RISCV_REG_A0,1)
        cpu.reg_write(UC_RISCV_REG_PC,cpu.reg_read(UC_RISCV_REG_RA))
    c.hook_add(UC_HOOK_CODE,tick,begin=RAM+0x2066,end=RAM+0x2066)
    def send(typ,data):
        if typ=='control' or typ=='media':
            i=3
            off=0xd2d0 if typ=='control' else 0xd308
            expected=bytes([3 if typ=='control' else 4])+pack('<H',data)
            arg=data
        else:
            off,i={'primary':(0xd29a,1),'bitmap':(0xd2aa,2),'mouse':(0xd2c0,3)}[typ]
            c.mem_write(tmp,bytes(24))
            c.mem_write(tmp+(typ=='bitmap'),data)
            expected=(bytes([2]) if typ=='mouse' else b'')+data
            arg=tmp
        require(call(off,arg)==1,'Stage failed: '+typ)
        require(c.mem_read(USB+0x20+4*i,1)[0]==len(expected),'Length')
        require(bytes(c.mem_read(tx[i]+64,len(expected)))==expected,'Report mismatch: '+typ)
        require(c.mem_read(busy,4)==bytes(int(p==i) for p in range(1,5)), 'Busy mask')
        interrupt(c,0x20+i)
        require(c.mem_read(busy,4)==bytes(4),'USB completion')
    up=bytes(8)
    mc=[('media',0x29f),('media',0)]
    sequence=mc+[('primary',bytes.fromhex('00003c0000000000')),('primary',up),
                 ('mouse',bytes([0,1,0,0,0])),('mouse',bytes(5)),('control',129),('control',0)]
    for mod in (8,128):
        sequence += [('primary',bytes([mod])+bytes(7))]+mc+[('primary',up)]
    for _ in range(10):
        for k,v in sequence: send(k,v)
    print('Verified',len(sequence)*10,'USB reports, incl. left/right Command, Mission Control, F3, system, mouse, releases')
    cases=[(0,0),(8,0),(128,0),(255,2**144-1)]+[(0x88,1<<k) for k in range(144)]
    cases.extend((m,0x1ffff) for m in range(256))
    rng=Random(753)
    cases.extend((rng.randrange(256),rng.getrandbits(144)) for _ in range(1100))
    cases.append((0,0))
    for m,v in cases:
        send('bitmap',bytes([m])+v.to_bytes(18,'little'))
    print('Verified',len(cases),'NKRO bitmaps and all modifier combinations')
    held=bytes([8])+bytes(7)
    send('primary',held)
    send('bitmap',bytes(19))
    send('media',0x29f)
    require(c.mem_read(tx[1]+64,8)==held,'Primary overwritten')
    send('media',0)
    send('primary',up)
    print('Mixed input passed, IF0 buffer retained Command')
    # Compare the separate non-USB paths at the entrance to their transport layer.
    for base,stop in ((0x44bc4,0x19a70),(0x44390,0x19ed2)):
        call(0xd260,APP+base)
        require(bytes(c.mem_read(gp-0x640,4))==pack('<I',APP+base),'Transport selector')
        c.reg_write(UC_RISCV_REG_A0,0x29f)
        c.reg_write(UC_RISCV_REG_RA,END)
        run(c,APP+0xd308,APP+stop)
        c.reg_write(UC_RISCV_REG_SP,sp)
        c.mem_write(gp-0x63c,bytes(2))
    print('Both wireless paths reached their original transport routines; no radio emulated')

def controls(img):
    c=cpu_init(img)
    def request(bm,req,val,idx,n,expected=b''):
        c.mem_write(BUF,pack('<BBHHH',bm,req,val,idx,n)+bytes(56))
        interrupt(c,0xb0)
        length=c.mem_read(USB+0x20,1)[0]
        require(c.mem_read(USB+0x22,1)[0]&3==0,'EP0 stalled')
        require(length==len(expected) and c.mem_read(BUF,length)==expected,'control data mismatch')
    request(0,9,1,0,0)
    request(128,8,0,0,1,bytes([1]))
    for mode in (0,1):
        request(0x21,11,mode,0,0)
        request(0xa1,3,0,0,1,bytes([mode]))
    for index in (0,1,2,3):
        request(0x21,10,0x500,index,0)
        request(0xa1,2,0,index,1,bytes([5]))
    request(0,9,0,0,0)
    request(128,8,0,0,1,bytes([0]))
    print('16 SET/GET setup-stage checks passed for configuration, protocol and idle')


def keymap_test(image):
    c=cpu_init(image)
    count=0
    for layer in range(9):
        for row in range(7):
            for column in range(17):
                for reg,value in [(UC_RISCV_REG_A0,layer),(UC_RISCV_REG_A1,row),(UC_RISCV_REG_A2,column),(UC_RISCV_REG_RA,END)]:
                    c.reg_write(reg,value)
                run(c,APP+0x7e2c,END)
                start=0x42828+2*(layer*96+row*16+column)
                expected=int.from_bytes(image[start:start+2],'little') if layer<8 and row<6 and column<16 else 1
                require(c.reg_read(UC_RISCV_REG_A0)==expected,'Factory key read mismatch')
                count+=1
    print(count,'keymap lookups including 768 valid positions and out-of-bounds cases passed')

if __name__=='__main__':
    from setup_test import sequence
    blob=stock()
    print("Compiled stock image",sha(blob))
    test(blob)
    controls(blob)
    sequence(blob)
    replay(blob)
    keymap_test(blob)
