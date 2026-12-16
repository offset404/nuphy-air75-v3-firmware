"""Exercise a real inbound write PDU through ATT, GATT's service-changed
subscription and outbound L2CAP packets. Simulate only scheduler delivery,
buffer boundaries, timer service and transport completion."""
from pcmap import code
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from port import check
from att_checks import (INPUT,VALUE,TX,GATT,SERVICE,TABLE,DEFAULTS,CCCD,LIST,PEER,TASKS,
                        NEW,MAIL,PACKET,ERR,FREE,SEND)

def att_flow_diff(before,after,init,invoke):
    cpus=[init(b) for b in (before,after)]
    trace={c:[] for c in cpus}
    sinks={0x31dd2:1,0x31d60:1,NEW:1,SEND:2,FREE:1,0x3a1f4:2,0x3b306:2,
           0x323b6:4,0x324f0:1,0x3a0f2:2}
    def hook(c,pc,width,_):
        args=[c.reg_read(X0+10+i) for i in range(sinks[pc])]
        def data(a,n): return bytes(c.mem_read(a,n))
        rc=0
        if pc==0x31dd2: rc=MAIL if args[0]==6 else INPUT
        if pc==NEW: rc=MAIL
        if pc==SEND:
            # Compare the active ATT event only, including its payload pointer.
            args.append(data(args[1],5))
            if args[-1][4]==18: args.append(data(args[1]+8,10))
        if pc==0x3a1f4: rc=PACKET+16
        if pc==0x3b306:
            cid,n,p=unpack('<HHI',data(args[1],8))
            args=[args[0],cid,n,data(p,n)]
        if pc==0x323b6: c.mem_write(args[3],b'\x09')
        trace[c].append((pc,tuple(args)))
        c.reg_write(X0+10,rc)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        for pc in sinks: c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)

    def scenario(c,opcode,bits,prior,queued):
        def write(a,fmt,*values): c.mem_write(a,pack('<'+fmt,*values))
        def call(pc,*args): return invoke(c,pc,args,budget=50000)
        def data(a,n): return bytes(c.mem_read(a,n))
        trace[c].clear()
        c.mem_write(SERVICE,bytes(0x1700))
        c.mem_write(TABLE-8,bytes(48))
        write(TABLE+4,'I',CCCD)
        call(0x3794a)
        write(DEFAULTS+14,'B',6)
        write(TASKS,'10B',0,4,0,0,0,5,6,0,1,1)
        write(RAM+0x32d8,'I',PEER)
        write(PEER+2,'HB',7,1)
        write(PEER+20,'H',23)
        write(CCCD,'HBx',7,prior)
        write(TX,'HBBBx',7,255,255,0)
        write(TX+6,'HBBBx',0xffff,255,255,0)
        write(TABLE+12,'4I',SERVICE,0,TX,LIST)
        write(SERVICE,'IHBBI',0,4,16,0,GATT)
        write(LIST,'IHxxI',0,1,GATT+64)
        for i in range(4): write(GATT+i*16+10,'H',i+1)
        write(TABLE-4,'I',code(c,0x37e8e))
        write(RAM+0x3394,'I',code(c,0x3804e))
        write(RAM+0x3384,'III',PACKET+256,PACKET+256,PACKET)
        write(PACKET,'IHH',PACKET+256,248,1)
        write(VALUE,'BHH',opcode,4,bits)
        write(INPUT,'BBHHHI',160,0,7,4,5,VALUE)
        call(0x37788,4,0x8000)
        check(data(MAIL,5)==pack('<BBHB',176,0,7,18),'ATT write not delivered')
        if queued:
            write(DEFAULTS,'B',6)
            write(TABLE+8,'I',RAM+0x5200)
            status=call(0x398cc,6,0x8000)
            check(status==0,'GATT event not consumed')
        else:
            status=call(0x38394,MAIL,ERR,ERR+2)
            call(0x374e0,MAIL)
            call(0x37742,MAIL+8,18)
        c.mem_write(MAIL,bytes(32))
        indication=call(0x37b66,7,6)
        if not indication:
            write(VALUE,'B',30)
            write(INPUT+6,'H',1)
            call(0x37788,4,0x8000)
            check(data(MAIL,5)==pack('<BBHB',176,0,7,30),'Missing confirmation')
        return status,indication,data(CCCD,4),data(TX,6),trace[c]
    count=0
    for opcode,bits,prior,queued in product((18,0x52),(0,1,2,3),(0,2),(0,1)):
        a,b=[scenario(c,opcode,bits,prior,queued) for c in cpus]
        check(a==b,str((opcode,bits,prior,a,b)))
        status,indication,cccd,tx,events=a
        expected=prior if bits&1 else bits
        check(cccd[2]==expected and indication==int(expected!=2),'CCCD not applied')
        frames=[args[-1] for pc,args in events if pc==0x3b306]
        predicted=[]
        if not bits&1 and opcode==18: predicted.append(b'\x13')
        if queued and bits&1 and opcode==18: predicted.append(bytes.fromhex('0112040080'))
        if expected==2: predicted.append(bytes.fromhex('1d03000100ffff'))
        check(frames==predicted,str((frames,predicted,events)))
        count+=1
    return count
