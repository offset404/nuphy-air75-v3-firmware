"""Exercise the host channel code from encoded signalling bytes to outgoing
ACL and task messages. Model only the buffer, scheduler and controller edges.
Compare the defined portion of the message union; the firmware copies 24
bytes even when it has initialized only a 2, 4, 6, 8, 10, 12 or 22 byte value.
"""
from pcmap import code as mapped_pc
from pcmap import code
from collections import Counter
from itertools import product
from random import Random
from struct import pack,unpack_from,pack_into
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def l2cap_signal_diff(before,after,init,invoke):
    cpus=[init(im) for im in (before,after)]
    rng=Random(0x3a428)
    mem=bytearray(0x8000)
    calls,counts=[],Counter()
    alloc,free=RAM+0x13d6,RAM+0x149c
    channel,stream,service,frame,io,buf,mail,tx,rx,signal,body,words=[RAM+p for p in (
         0x4000,0x4200,0x4400,0x4600,0x4700,0x4840,0x4b00,0x4c00,0x4e00,0x5100,0x5210,0x5400)]
    accept=RAM+0x7200
    arity={alloc:2,free:1,0x31d8c:1,0x31e3a:2,0x323b6:4,0x324f0:1,0x3211a:2,
           0x3fa7c:3,0x496b2:2,0x3fb52:4,accept:3}
    def hook(c,pc,size,_):
        args=[c.reg_read(X0+10+k) for k in range(arity[pc])]
        def data(x,n):return bytes(c.mem_read(x,n))
        out=0
        if pc==alloc:
            out=0 if failure==args[1] else {0x4c01:rx,0x4c02:stream+256,0x4c03:buf-6}[args[1]]
        if pc==0x31d8c:out=0 if failure==1 else mail
        if pc==0x31e3a:
            raw=data(mail,32)
            if raw[0]==0xa2:
                op=raw[5]
                length={1:6,7:4,18:8,19:2,21:10,96:22,98:6,99:6,100:12}[op]
                if op==96:
                    # Open and close events share one event code. For direct
                    # close events only three fields are contractually valid.
                    length=22 if entry==0x3ac70 else 6
                if op==1:length={0:2,1:4,2:6}.get(raw[8],2)
                if op<96 and raw[1]:length=0
                if op==96 and length==6 and not has_stream:raw=raw[:10]+b'\0\0'+raw[12:]
                args.append(raw[:6]+raw[8:8+length])
                c.mem_write(mail,b'\0'*32)
            elif raw[0] in (0x90,0xa0):
                args.append(raw[:12])
        if pc==0x496b2:out=(args[0]-args[1])&0xffffffff
        if pc==0x323b6:c.mem_write(args[3],b'\x13')
        if pc==0x3fa7c:args=[args[0]]+[data(p,2) for p in args[1:]]
        if pc==0x3fb52:
            out=radio
            args.append(data(args[3],args[2]))
        if pc==accept:
            args[2]=data(args[2],10)
            out=decision
        calls.append((pc,args,out))
        c.reg_write(X0+10,out)
        c.reg_write(PC,c.reg_read(X0+1))
    for c in cpus:
        c.mem_write(accept,b'\x67\x80\0\0')
        for a in arity:c.hook_add(UC_HOOK_CODE,hook,begin=a,end=a)
    def put(p,fmt,*values):pack_into('<'+fmt,mem,p-RAM,*values)
    def seed():
        nonlocal has_stream
        has_stream=True
        mem[0x4000:0x6000]=rng.randbytes(0x2000)
        put(RAM+0x32b8,'IBBHBBBB',channel,1,1,64,4,2,3,1)
        put(RAM+0x32c8,'IB',service,7)
        put(RAM+0x32d2,'B',0)
        put(RAM+0x32d8,'I',RAM+0x4100)
        put(RAM+0x4102,'HB',33,1)
        put(RAM+0x4114,'H',23)
        mem[0x6de0]=1
        put(service,'HHHHBBxxI',101,128,6,2,4,5,accept)
        for i in range(4):
            put(channel+16*i,'BBHBBHBBxxI',1,0,64+i if i<2 else 0,11+i,0,33,9,3+i,stream+i*32 if i<2 else 0)
            put(stream+i*32,'6HIHHIHHBBxx',3,100+i,96,32,3,0,0,0,0,0,0,0,0,0)
            put(RAM+0x6d60+i*12,'HBBIHH',i+4,i+1,0,0,0,0)
        put(frame,'HHI',4,12,body)
        put(io,'HHBxHI',0xff90,33,2,8,body-4)
        put(body-4,'HH',4,4)
        put(words,'5H',101,65,80,41,12)
    def run(pc,*args):
        nonlocal entry
        entry=pc
        states=[]
        for c in cpus:
            calls.clear()
            c.mem_write(RAM+0x2418,bytes(mem[0x2418:0x7000]))
            v=invoke(c,pc,(*args[:4],mapped_pc(c,args[4])) if pc==0x3b388 else (*args[:3],mapped_pc(c,args[3]),*args[4:]) if pc==0x3b412 else args,budget=100000)
            result=None if pc in void else v
            states.append((result,calls[:],c.mem_read(RAM+0x2418,0x7000-0x2418)))
        a,b=states
        if a!=b:raise ValueError(('L2CAP signal',hex(pc),counts[hex(pc)],args,a[:2],b[:2],
            [(hex(i+0x2418),x,y) for i,(x,y) in enumerate(zip(a[-1],b[-1])) if x!=y][:10]))
        mem[0x2418:0x7000]=a[-1]
        counts[hex(pc)]+=1
        return a[0]
    entry=radio=failure=decision=0
    has_stream=True
    void={0x3a54e,0x3a6a8,0x3aa00,0x3ab56,0x3abd0,0x3ac70,0x3accc,0x3ad0a,0x3ada2,
          0x3b6e6,0x3b6f8,0x3b722,0x3b738}
    seed()
    for i in range(128):
        put(words,'H',i%4)
        for pc in (0x3b4ce,0x3b4f6,0x3b542,0x3b558,0x3b5b6,0x3b618):
            run(pc,body+1,words)
        run(0x3a6a8,signal,body+1)
        for pc in (0x3a11a,0x3a178,0x3a428,0x3a486,0x3a4b4,0x3a4e2,0x3a530,0x3a64a):
            size=i%13
            if pc==0x3a428 and size>=2 and size<(2,4,6,2)[i%4]:continue
            run(pc,words+24,body+1,size)
    for failure,radio,link,size,cid in product((0,1),(0,2,7,18,31,37),(33,0xfffe,36),(0,1,4,64,65),range(3,9)):
        seed()
        put(frame,'HHI',cid,size,body)
        run(0x3afb4,link,frame)
        run(0x3b306,link,frame)
        if 4<=cid<=7:
            run(0x3ad70,link,frame)
            run(0x3ad70,link,frame)
            run(0x3b0a0,cid)
    for failure,radio,credit,offset,n in product((0,0x4c03),(0,2,7),(0,1,2),(0,23),(24,31,32,33,90)):
        seed()
        put(stream,'H',credit)
        put(stream+12,'IHH',tx,n,offset)
        put(stream+29,'B',255)
        run(0x3abd0,channel,98)
        run(0x3abd0,channel,99)
        if credit:run(0x3b110,channel)
        run(0x3b218)
        run(0x3b2cc,0)
        run(0x3ada2,channel,radio)
    radio=0
    for failure,state,with_stream in product((0,1),range(8),(0,1)):
        seed()
        has_stream=with_stream
        put(channel,'B',state)
        if not with_stream:put(channel+12,'I',0)
        run(0x3aaf8,7,33,frame)
        run(0x3aaf8,7,33,0)
        run(0x3ab56,7,33,0,18,1,body)
        run(0x3ac70,channel,0,0)
        run(0x3accc,channel,0,7)
        run(0x3ad0a,channel,23)
    for failure,credit in product((0,1,0x4c03),(0,1,2)):
        for pc in (0x3b388,0x3b412,0x3b640,0x3b6e6,0x3b6f8,0x3b722,0x3b738):
            seed()
            mem[0x32bd]=255
            mem[0x32c2]=credit
            if pc==0x3b388:run(pc,33,19,4,words,0x3b542)
            elif pc==0x3b412:run(pc,33,18,words,0x3b4f6,4,5,0)
            elif pc==0x3b640:run(pc,33,1,0,channel)
            elif pc==0x3b6f8:run(pc,64)
            elif pc==0x3b722:run(pc,33,words,5)
            else:run(pc,33,1,words)
    failure=0
    for decision,remote,mtu,mps in product((0,1,0xffff),(64,127,128),(22,23,64),(22,23,64)):
        seed()
        put(channel+16+2,'H',0)
        put(words,'5H',101,remote,mtu,mps,8)
        run(0x3a54e,33,55,words)
    for code,state,size in product((1,6,7,18,19,20,21,22,30,31),(2,3,4),(1,2,4,8,10)):
        seed()
        put(channel,'B',state)
        put(signal,'BBH',code,11,size)
        values={6:[64,100],20:[101,64,64,64,4],21:[64,64,64,3,0],22:[100,4]}
        put(body,'5H',*(values.get(code,[0])+[0]*5)[:5])
        if code==20:put(channel+18,'H',0)
        run(0x3a8b0 if code&1 else 0x3a756,33,signal,body)
    for failure,grant,length,first in product((0,1,0x4c01),(0,1,3,4),(6,14,32,128,129),(6,12,14)):
        seed()
        put(stream+8,'H',grant)
        put(frame,'HHI',64,first+2,body)
        put(body,'H',length)
        run(0x3ae40,33,frame)
        if first<length and failure==0:
            put(frame,'HHI',64,length-first,body+24)
            run(0x3ae40,33,frame)
    failure=0
    for cid,kind,delta in product(range(2,10),(1,2),(0,1)):
        seed()
        put(io,'HHBxHI',0xff90,33,kind,16+delta,body-4)
        put(body-4,'HHBBH4H',12,cid,18,4,8,6,12,1,120)
        run(0x3a6ca,frame,io)
        run(0x3aa00,io)
    check(len(counts)==42,'all L2CAP payload and signalling entries')
    print('PASS L2CAP signalling',sum(counts.values()),dict(counts),flush=True)
