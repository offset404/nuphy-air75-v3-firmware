"""Drive dual-role keys at the GPIO level. Only simulated flash data changes."""
from pcmap import code
from struct import pack,unpack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
if __name__=='__main__':
    from lab_checks import init,invoke,port,em
from emulate import APP,RAM,USB,END
from chord import factory_settings
from port import check

A=(3,1)
SPACE=(5,6)
F3=(0,3)
FN=(5,11)
CMD=(5,2)
S=(3,2)

def simulate(image,init,invoke,sequence,remap,options=0):
    c=init(image)
    nv=bytearray(factory_settings(image))
    for (row,col),usage in remap.items():
        pos=0x4a1+2*(row*16+col)
        nv[pos:pos+2]=pack('>H',usage)
    pins=unpack('<16I',image[0x42e28:0x42e68])
    tx=unpack('<4I',c.mem_read(RAM+0x2fb4,16))
    invoke(c,0x20260,(APP+0x4480c,))
    for addr,data in [(0x30dc,b'\x01'),(0x2f70,pack('<H',options)),(0x2e2c,b'\x01'),
                      (0x2f1c,pack('<IIII',0,RAM+0x7000,0,0)),(0x30c8,b'\x01'),
                      (0x30b0,bytes(4)),(0x2eef,b'\x01'),(0x3624,bytes(36)),(0x7000,bytes(96))]:
        c.mem_write(RAM+addr,data)
    def peripheral(c,addr,size,data):
        x,y,z=c.reg_read_batch((X0+10,X0+11,X0+12))
        if addr==0x1b0a8:
            banks=[0xffffffff]*2
            for row,col in depressed:
                if y==row:banks[pins[col]>>31]&=~(pins[col]&0x7fffffff)
            for bank,level in enumerate(banks):
                c.mem_write(0x400010a4+32*bank,pack('<I',level))
            return
        if addr==0x2688e:
            check(y+z<=len(nv),'profile read outside simulated configuration')
            c.mem_write(x,bytes(nv[y:y+z]))
        c.reg_write(X0+10,0)
        c.reg_write(PC,c.reg_read(X0+1))
    # Same scan environment as chord.py. Skip unrelated indicator, encoder,
    # pointer and timer services. Do not replace decision or transport code.
    for a in (0x1b0a8,0x2688e,0x286e6,0x1d95c,0x157c0,0x1b350,0x197fa,0x1aee2):
        c.hook_add(UC_HOOK_CODE,peripheral,begin=a,end=a)
    pending=[]
    in_irq=False
    def armed(c,access,addr,size,value,data):
        if not in_irq and (addr-USB)%4==2 and not value&3:
            pending.append((addr-USB-0x22)//4)
    c.hook_add(UC_HOOK_MEM_WRITE,armed,begin=USB+0x26,end=USB+0x32)
    def interrupt_point(c,addr,size,data):
        if pending and not in_irq:c.emu_stop()
    # Some taps produce a press AND release in one scan. Deliver the host's
    # ACK before another transfer, running the regular ISR on the current
    # stack and restoring the interrupted CPU registers afterward.
    c.hook_add(UC_HOOK_CODE,interrupt_point,begin=0x20002066,end=0x20002066)
    def ack(ep):
        nonlocal in_irq
        in_irq=True
        check(1<=ep<=4 and c.mem_read(RAM+0x30ff+ep,1)[0],'missing busy flag')
        length=c.mem_read(USB+0x20+ep*4,1)[0]
        payload=tx[ep]+64 if ep<4 else tx[0]+128
        packet=(ep,c.mem_read(payload,length).hex())
        saved=c.context_save()
        c.mem_write(USB+6,bytes([2,0x20+ep]))
        c.reg_write(X0+1,END)
        c.emu_start(code(c,0x29cbc),END,count=20000)
        check(c.reg_read(PC)==END and not c.mem_read(RAM+0x30ff+ep,1)[0],'ACK failed')
        c.context_restore(saved)
        in_irq=False
        return packet
    frames=[]
    for ms,depressed in sequence:
        c.mem_write(0x40001038,pack('<I',(ms*32768+500)//1000))
        tick=invoke(c,0x200020b2)
        c.reg_write_batch(((X0+1,END),(X0+2,RAM+0x8000)))
        pc=code(c,0x1a4be)
        packets=[]
        for attempt in range(12):
            c.emu_start(pc,END,count=200000)
            pc=c.reg_read(PC)
            if pc!=END and not pending:raise ValueError(('poll stalled',ms,hex(pc)))
            while pending:packets.append(ack(pending.pop(0)))
            if pc==END:break
        check(pc==END and c.reg_read(X0+2)==RAM+0x8000,'poll failed')
        layer=c.mem_read(RAM+0x2ef3,1)[0]
        tap=c.mem_read(RAM+0x33dc,16)
        cursors=c.mem_read(RAM+0x2ef4,2)
        frames.append((tick,packets,layer,tap[:9].hex()+tap[12:13].hex(),cursors.hex()))
    return frames

def sequence_diff(before,after,init,invoke):
    # These expected frames come from the HID report formats. Each list
    # describes exactly one matrix poll, including any EP4 layer messages.
    def primary(mod=0,key=0):
        return (1,bytes([mod,0,key,0,0,0,0,0]).hex())
    empty,gui=primary(),primary(8)
    key_a,space=primary(key=4),primary(key=0x2c)
    mission_on,mission_off=(3,'049f02'),(3,'040000')
    layer_on,layer_off=(4,'a201'+'00'*62),(4,'a200'+'00'*62)
    mod_tap={A:0x2804}
    layer_tap={SPACE:0x412c}
    runs=[
        ('mod_tap',mod_tap,0,[(100,[A]),(160,[]),(410,[])],
         [[],[key_a,empty],[]]),
        ('threshold_minus_one',mod_tap,0,[(100,[A]),(299,[]),(530,[])],
         [[],[key_a,empty],[]]),
        ('threshold',mod_tap,0,[(100,[A]),(300,[])],
         [[],[gui,empty]]),
        ('rollover',mod_tap,0,[(65490,[A]),(65580,[]),(65800,[])],
         [[],[key_a,empty],[]]),
        ('double_tap',mod_tap,0,[(100,[A]),(160,[]),(210,[A]),(300,[]),(600,[])],
         [[],[key_a,empty],[key_a],[empty],[]]),
        ('cmd_hold',mod_tap,0,[(100,[A]),(299,[A]),(300,[A]),(430,[A,F3]),(500,[A]),(570,[])],
         [[],[],[gui],[mission_on],[mission_off],[empty]]),
        ('interrupted',mod_tap,0,[(100,[A]),(160,[A,S]),(240,[A]),(300,[])],
         [[],[gui,primary(8,0x16)],[gui],[empty]]),
        ('simultaneous',mod_tap,0,[(100,[A,S]),(190,[A]),(280,[])],
         [[gui,primary(8,0x16)],[gui],[empty]]),
        ('space_tap',layer_tap,0,[(100,[SPACE]),(160,[]),(410,[])],
         [[],[space,empty],[]]),
        ('layer_hold',layer_tap,0,[(100,[SPACE]),(310,[SPACE]),(380,[SPACE,F3]),(460,[F3]),(540,[])],
         [[],[layer_on],[primary(key=0x3c)],[layer_off],[empty]]),
        ('factory_fn_cmd',{},0,[(100,[CMD]),(200,[CMD,FN]),(300,[CMD,FN,F3]),(400,[CMD,F3]),(500,[CMD]),(600,[])],
         [[gui],[layer_on],[primary(8,0x3c)],[layer_off],[gui],[empty]]),
        ('nkro_tap',mod_tap,0x80,[(100,[A]),(160,[]),(410,[])],
         [[],[(2,'0010'+'00'*17),(2,'00'*19)],[]]),
        ('one_shot',{A:0x52a8},0x400,[(100,[A]),(160,[]),(430,[S]),(510,[])],
         [[],[],[primary(8,0x16)],[empty]])
    ]
    # Ten separate taps exercise rollover of the 8-slot FIFO cursors.
    wrap=[item for n in range(10) for item in [(100+400*n,[A]),(160+400*n,[]),(400+400*n,[])]]
    runs.append(('fifo_wrap',mod_tap,0,wrap,[[],[key_a,empty],[]]*10))
    polls=packets=0
    for label,mapping,options,steps,expected in runs:
        left=simulate(before,init,invoke,steps,mapping,options)
        right=simulate(after,init,invoke,steps,mapping,options)
        check(left==right,f'{label} path mismatch {left} {right}')
        for (ms,_),(tick,frame,layer,_,_),want in zip(steps,left,expected):
            check(tick==ms%65536,f'{label} bad test time {ms} -> {tick}')
            check(frame==want,f'{label} at {ms} ms expected {want}, saw {frame}')
            polls+=1
            packets+=len(frame)
        check(len(steps)==len(expected) and not left[-1][2],label+' retained a layer')
        cursors=bytes.fromhex(left[-1][4])
        check(cursors[0]==cursors[1],label+' retained a queued event')
        if label=='fifo_wrap':check(cursors==bytes([2,2]),'FIFO wrap')
    return dict(sequences=len(runs),polls=polls,packets=packets)

if __name__=='__main__':
    print(sequence_diff(em.stock(),port.load(),init,invoke))
