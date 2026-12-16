"""Direct calls into RTC, timer, serial and mode services on isolated RV32s.
Model the physical clock, storage bus, timer allocation and IO events only.
"""
from pcmap import code as mapped_pc
from collections import Counter
from struct import pack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from storage_checks import Serial, SYS, IRQ
from port import check


def time_entry_diff(before,after,init,invoke):
    cpus = [init(image) for image in (before,after)]
    devices = {c:Serial(c) for c in cpus}
    counts = Counter()
    logs = {c:[] for c in cpus}
    samples = {c:[] for c in cpus}
    counter = 0x4000c000
    ticks = SYS+0x38
    allocation = RAM+0x4600
    services = {0x32144:2,0x3211a:2,0x324a6:2,0x3228e:3,0x32b28:1,
                0x4961c:0,0x32c76:0,RAM+0x13d6:2,
                0x2967c:0,0x155ca:3,0x1fd5c:0,0x1fd88:0,0x1fdb0:1,0x200dc:1,
                0x2688e:3}
    reply = {0x32144:6,0x32b28:3}
    def service(c,pc,size,_):
        args = tuple(c.reg_read(X0+10+i) for i in range(services[pc]))
        if pc==0x155ca:
            args = (bytes(c.mem_read(args[0],args[2])),*args[1:])
        if pc==0x2688e:
            c.mem_write(args[0],bytes([0x78])*args[2])
            args = args[1:]
        logs[c].append((pc,args))
        c.reg_write(X0+10,reply.get(pc,0))
        c.reg_write(PC,c.reg_read(X0+1))
    def peripheral(c,op,address,size,value,_):
        if op==UC_MEM_READ:
            if address==ticks and samples[c]:
                c.mem_write(ticks,pack('<I',samples[c].pop(0)))
            value = int.from_bytes(c.mem_read(address,size),'little')
        logs[c].append((op,address,size,value & ((1<<(8*size))-1)))
    for c in cpus:
        c.mem_map(counter,4096)
        for start,n in ((SYS,0x40),(counter,0x300)):
            c.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,peripheral,begin=start,end=start+n-1)
        for pc in services:
            c.hook_add(UC_HOOK_CODE,service,begin=pc,end=pc)

    def write(address,fmt,*args):
        for c in cpus:
            c.mem_write(address,pack('<'+fmt,*args))
    def run(tag,entry,*args,result=None):
        outputs=[]
        for c in cpus:
            d=devices[c]
            d.trace.clear()
            logs[c].clear()
            # The factory transfer helpers inherit this register from their
            # RAM-only caller. The C port instead uses a typed MMIO pointer.
            c.reg_write(X0+8,0x40002000)
            value=invoke(c,entry,(mapped_pc(c,args[0]),) if entry==0x3266a else args)
            if result is not None:check(value==result,(tag,hex(entry),args,value,result))
            outputs.append((logs[c],d.trace,d.sent,d.command,d.busy,d.address))
        check(outputs[0]==outputs[1],(tag,hex(entry),args,outputs))
        for address,n in ((RAM+0x2418,0x7000-0x2418),(SYS,0x808),(IRQ,0x180),(counter,0x300)):
            x,y=(c.mem_read(address,n) for c in cpus)
            if x!=y:
                raise AssertionError((tag,hex(entry),args,
                    [(hex(address+i),a,b) for i,(a,b) in enumerate(zip(x,y)) if a!=b][:6]))
        counts[tag]+=1
    for mask in (0,1,0xa5,0xff):
        write(RAM+0x2e28,'B',mask)
        run('reschedule',0x271cc,result=6)
        write(SYS+0x2f,'B',mask)
        write(SYS+0x0e,'B',mask)
        write(SYS+0x31,'B',mask)
        run('rtc_clock',0x2b14e,result=3)
        run('rtc_irq',0x2b23e)
        write(RAM+0x3114,'I',1)
        run('rtc_arm',0x2b12a,mask*0x1010101)
    for delay in (0,1,5):
        for d in devices.values():d.delay=delay
        for value in (0,0x55,0xaa,0xff):
            run('begin',RAM+0x92,5)
            run('send',RAM+0xc0,value)
            for d in devices.values():d.status=value
            run('receive',RAM+0xb2,result=value)
            run('stop',RAM+0xa4)
        for command in (2,11,0x4b):
            for address in (0,0x123456,0xffffff):
                run('address',RAM+0xce,command,address)
                expected=list(address.to_bytes(3,'big'))+([0,0] if command!=2 else [])
                check(devices[cpus[0]].sent==expected,'serial address bytes')
                run('stop',RAM+0xa4)

    for upper in (0,1,63,64,0xffffffff):
        for lower in (0,63,64,0xfffffff0,0xffffffff):
            write(RAM+0x6c40,'I',upper)
            write(counter+0x268,'I',lower)
            run('downcounter',RAM+0x8c4,result=((upper<<26)&0xffffffff)|((~lower&0xffffffff)>>6))
    for sequence in ([0,0],[1,2,2,2],[0xffffffff,0,1,2,3,3]):
        for c in cpus:samples[c]=list(sequence)
        run('stable_clock',RAM+0x8f6,result=sequence[-1])
        check(all(not values for values in samples.values()),'clock settled early')
    for hz in (1600,32768):
        wrap=hz*300
        for c in cpus:c.mem_write(RAM+0x6c68,pack('<IIHHI',mapped_pc(c,RAM+0x8f6),wrap,hz,20,0))
        for now,last in ((0,0),(1,0),(hz,0),(1,479999),(wrap-1,42)):
            write(ticks,'I',now)
            run('install_clock',0x3266a,RAM+0x8f6,result=0)
            write(RAM+0x6c3c,'I',last)
            run('clock_delta',0x3295a,result=(now*1600//hz-last)%480000)

    head=RAM+0x3214
    records=RAM+0x5000
    write(head,'I',records)
    run('reset_inbox',0x31e9c)
    for i in range(6):
        p=records+32*i
        write(p,'IHBx',0x55555555,8,i)
        run('append',0x31d42,head,p+8)
    run('reset_inbox',0x31e9c)
    for length in (0,1,4):
        write(RAM+0x322c,'I',records if length else 0)
        for i in range(length):
            write(records+16*i,'BBHIII',3+i//2,0,1<<(i%2),7,42,
                  records+16*(i+1) if i+1<length else 0)
        for task in (3,4,5):
            for bits in (1,2,3):
                i=(task-3)*2+bits-1
                match=records+16*i if bits!=3 and i<length else 0
                run('find_timer',0x31ea2,task,bits,result=match)
    for block in (0,allocation):
        reply[RAM+0x13d6]=block
        for links in (0,1,5,11):
            write(RAM+0x6be8+23,'B',links)
            for c in cpus:c.mem_write(allocation,b'\xa5'*1024)
            run('initialize_radio_tasks',0x3269a)
    for offset in (0,2,3,4,5,17,18,19,20,21,22):
        for value in (0,1,4,5,0xff):
            write(records,'B',value)
            run('lighting',0x281b4,offset,1,records,0)
    return dict(counts)
