"""Offline, row pin levels through key actions to raw USB packets."""
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from struct import pack,unpack
from port import check
from emulate import APP,USB,RAM

def factory_settings(image):
    nv=bytearray(8192)
    # The application image stores little-endian 16-bit words. The keymap
    # in the simulated profile is big endian, including both knob directions.
    for offset,start,size in [(0x42828,0x4a1,1536),(0x42808,0xaa1,32)]:
        for i in range(0,size,2):nv[start+i:start+i+2]=image[offset+i:offset+i+2][::-1]
    return bytes(nv)

def chord_diff(before,after,init,invoke):
    def run(image,command):
        c=init(image)
        nv=factory_settings(image)
        pins=unpack('<16I',image[0x42e28:0x42e68])
        tx=unpack('<4I',c.mem_read(RAM+0x2fb4,16))
        invoke(c,0x20260,(APP+0x4480c,))
        c.mem_write(RAM+0x30dc,b'\x01')
        c.mem_write(RAM+0x2f70,bytes(2))
        c.mem_write(RAM+0x2e2c,b'\x01')
        c.mem_write(RAM+0x2f1c,pack('<IIII',0,RAM+0x7000,0,0))
        c.mem_write(RAM+0x30c8,b'\x01')
        c.mem_write(RAM+0x30b0,bytes(4))
        c.mem_write(RAM+0x2eef,b'\x01')
        c.mem_write(RAM+0x3624,bytes(36))
        c.mem_write(RAM+0x7000,bytes(96))
        events=[]
        def hook(c,a,n,_):
            x,y,z=c.reg_read_batch((X0+10,X0+11,X0+12))
            if a==0x1b0a8:
                banks=[0xffffffff]*2
                for row,col in depressed:
                    if y==row:banks[pins[col]>>31]&=~(pins[col]&0x7fffffff)
                for i,level in enumerate(banks):
                    c.mem_write(0x400010a4+32*i,pack('<I',level))
                return
            if a==0x2688e:
                check(y+z<=len(nv),'profile offset')
                c.mem_write(x,nv[y:y+z])
            elif a==0x286e6:events.append((x,y,z))
            elif a in (0x243c2,0x161a8,0x1628c,0x2029a,0x20308):
                events.append((hex(a),x))
                return
            c.reg_write(X0+10,0)
            c.reg_write(PC,c.reg_read(X0+1))
        for a in (0x1b0a8,0x2688e,0x286e6,0x1d95c,0x157c0,0x1b350,0x197fa,
                  0x1aee2,0x243c2,0x161a8,0x1628c,0x2029a,0x20308):
            c.hook_add(UC_HOOK_CODE,hook,begin=a,end=a)
        cmd=(5,command)
        f3=(0,3)
        frames=[]
        for i,depressed in enumerate(([cmd],[cmd,f3],[cmd],[],[f3],[])):
            c.mem_write(0x40001038,pack('<I',32768*(i+1)))
            invoke(c,0x1a4be,budget=160000)
            frame=[]
            for ep,busy in enumerate(c.mem_read(RAM+0x3100,4),1):
                if not busy:continue
                length=c.mem_read(USB+0x20+ep*4,1)[0]
                frame.append((ep,bytes(c.mem_read(tx[ep]+64,length)).hex()))
                c.mem_write(USB+6,bytes([2,0x20+ep]))
                invoke(c,0x29cbc)
            frames.append(frame)
        return events,frames
    for column,mod in [(2,8),(10,128)]:
        left=run(before,column)
        right=run(after,column)
        check(left==right,f'Chord path mismatch {left} {right}')
        events,frames=left
        mission=[[(3,'049f02')],[(3,'040000')]]
        expected=[[(1,bytes([mod]).hex()+'00'*7)],*mission,[(1,'00'*8)],*mission]
        check(frames==expected,f'Unexpected reports {frames} {events}')
        print('PASS matrix to USB, Command column',column,frames,flush=True)

def layer_diff(before,after,init,invoke):
    import random
    rng=random.Random(0x757)
    nv=factory_settings(before)
    accessed={};ref,lab=map(init,(before,after))
    def emulated_read(c,a,n,_):
        out,offset,size=c.reg_read_batch((X0+10,X0+11,X0+12))
        accessed[c].append((offset,size))
        c.mem_write(out,nv[offset:offset+size])
        c.reg_write(PC,c.reg_read(X0+1))
    for c in ref,lab:
        accessed[c]=[]
        c.hook_add(UC_HOOK_CODE,emulated_read,begin=0x2688e,end=0x2688e)
    total=0
    def sync(addr,args,void=False):
        nonlocal total
        for log in accessed.values():log.clear()
        l,r=[invoke(c,addr,args,budget=80000)for c in (ref,lab)]
        if not void and l!=r:raise ValueError(('layer result',hex(addr),args,l,r))
        if accessed[ref]!=accessed[lab]:raise ValueError((hex(addr),args,accessed[ref],accessed[lab]))
        for p,n in ((RAM+0x33b8,36),(RAM+0x2ef0,3)):
            check(ref.mem_read(p,n)==lab.mem_read(p,n),'layer cache')
        total+=1
        return l
    positions=[(row<<8)|col for row in range(6) for col in range(16)]+[0xfc00,0xfd00]
    for layer in range(8):
        for pos in positions:
            x=sync(0x1adc4,(layer,pos | 0x73560000))
            if pos<0x600:
                expected=sync(0x1ae2c,(layer,pos>>8,pos&255))
                check(x==expected,'Factory and active map mismatch')
            sync(0x16a60,(pos|0xd8130000,layer),True)
            check(sync(0x16b5a,(pos|0x505a0000,))==layer,'saved layer')
    for i in range(1250):
        pos=rng.choice(positions)
        mask=rng.getrandbits(8)
        event=RAM+0x7000
        for c in ref,lab:
            c.mem_write(RAM+0x2eee,bytes([i%2,i%256]))
            c.mem_write(RAM+0x2ef3,bytes([mask]))
            c.mem_write(event,pack('<HHIII',pos,i,1,(i>>1)&1,0))
        sync(0x16e48,(pos|i<<16,))
        sync(0x17a60,(event,))
        sync(0x16c08,((i>>1)&1,pos))
        for c in ref,lab:c.mem_write(RAM+0x2ef3,bytes([mask^255]))
        sync(0x16c08,(0,pos))
    print('PASS layers',total,'lookups and transitions, identical profile reads and cache',flush=True)
