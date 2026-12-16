"""Compare RV32 GATT reads with the same database, link and buffer fixtures.

Most cases run through the real ATT encoder, shared-pool header positioning
and notification callback. Only the L2CAP submission is intercepted there.
A second set stops at the unencoded row boundary for exact argument checks.
"""
from pcmap import fixture
from collections import Counter
from itertools import product
from struct import pack,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM
from adv_task_checks import Bench

CAN,MULTIPLE,SINGLE,GROUP,TYPE=0x39044,0x390ac,0x3915a,0x3918a,0x393a6
MTU,LOOKUP,FIRST,NEXT,READ=0x4989c,0x38076,0x384e8,0x3898a,0x38a4c
KEY_SIZE,SECURITY,ALLOC=0x37d68,0x3b858,0x375c6
GROUP_RESPONSE,TYPE_RESPONSE,SUBMIT,SENT=0x49db2,0x49c76,0x3b306,fixture(0x2f58c)
EVENT,FAIL,HANDLES,ATTR,SCRATCH,POOL=0x4100,0x4120,0x4141,0x4200,0x4500,0x4a00
OUTPUT=POOL+32
RESP=0x6d48
CONN=0x32

def gatt_read_diff(before,after,init,invoke):
    counts=Counter()
    frames=[]
    for integrated in (False,True):
        t=Bench(before,after,init,invoke,{},0x3918a+integrated)
        m=t.mem
        arity={MTU:1,LOOKUP:2,FIRST:5,NEXT:4,READ:8,KEY_SIZE:1,SECURITY:3,ALLOC:5}
        if integrated:
            arity.update({SUBMIT:2,SENT:2})
        else:
            arity.update({GROUP_RESPONSE:2,TYPE_RESPONSE:2})
        state={}
        def attr(i): return RAM+ATTR+16*i
        def service(cpu,entry,size,user):
            args=[cpu.reg_read(X0+10+i) for i in range(arity[entry])]
            handles=state['handles']
            result=0
            if entry==KEY_SIZE:
                result=7+(args[0]&7)
            elif entry==SECURITY:
                result=state.get('security',0)
            elif entry==MTU:
                result=state['mtu']
            elif entry==ALLOC:
                result=0 if state.get('no_memory') else RAM+OUTPUT
            elif entry in (LOOKUP,FIRST):
                output=args.pop()
                if entry==LOOKUP:
                    i=handles.index(args[0]) if args[0] in handles else None
                else:
                    start,end=args[:2]
                    i=next((i for i,h in enumerate(handles) if start<=h<=end),None)
                    args.append(bytes(cpu.mem_read(args[2],args[3])))
                if i is not None:
                    result=attr(i)
                    cpu.mem_write(output,pack('<H',0x100+i))
            elif entry==NEXT:
                output=args.pop()
                i=(args[0]-attr(0))//16+1
                if i<len(handles) and handles[i]<=args[1]:
                    result=attr(i)
                    cpu.mem_write(output,pack('<H',handles[i]-1))
            elif entry==READ:
                i=(args[1]-attr(0))//16
                result=state.get('errors',{}).get(i,0)
                if not result:
                    n=state['lengths'][i]
                    value=bytes((i*29+j+17)&255 for j in range(n))
                    if n:cpu.mem_write(args[3],value)
                    cpu.mem_write(args[4],pack('<H',n))
            elif entry in (TYPE_RESPONSE,GROUP_RESPONSE):
                n,width,address=unpack('<HHI',cpu.mem_read(args[1],8))
                args.extend([n,width,bytes(cpu.mem_read(address,n*width))])
                result=state.get('transmit',0)
            elif entry==SUBMIT:
                cid,n,address=unpack('<HHI',cpu.mem_read(args.pop(),8))
                frame=bytes(cpu.mem_read(address,n))
                args.extend([cid,n,address,frame])
                result=state.get('transmit',0)
                if cpu is t.cpus[0]:
                    frames.append((state['entry'],frame))
            t.trace[cpu].append((hex(entry),*args,result))
            cpu.reg_write(X0+10,result)
            cpu.reg_write(PC,cpu.reg_read(X0+1))
        for cpu in t.cpus:
            for entry in arity:cpu.hook_add(UC_HOOK_CODE,service,begin=entry,end=entry)
        def seed(handles=(0x20,0x25,0x38,0x40)):
            t.seed()
            state.clear()
            state.update(handles=list(handles),mtu=23,lengths=[2]*len(handles))
            t.store(0x32a4,RAM+SCRATCH)
            t.store(0x3384,RAM+POOL+768,RAM+POOL,RAM+POOL)
            t.store(POOL,RAM+POOL+768)
            t.half(POOL+4,760,0x16)
            t.store(0x3394,SENT)
            t.half(EVENT+2,CONN)
            t.half(EVENT+8,0x12,0xffff)
            m[EVENT+12]=2
            t.half(EVENT+13,0x2800)
            for i,h in enumerate(handles):
                t.half(ATTR+i*16+10,h)
                m[ATTR+i*16+8]=1
        def run(entry):
            state['entry']=entry
            m[EVENT+4]=16 if entry==GROUP else 8
            t.run(entry,RAM+EVENT,RAM+FAIL)
        if not integrated:
            for mask,status in product(range(256),(0,5,12,15,20)):
                seed()
                state['security']=status
                t.run(CAN,CONN,mask,0x104)
            for count,bad,problem in product(range(5),range(4),('missing','forbidden','permission','ok')):
                seed()
                keys=state['handles'].copy()
                if problem=='missing':keys[bad]=0x77
                if problem=='forbidden':m[ATTR+bad*16+8]=0
                if problem=='permission':
                    m[ATTR+bad*16+8]=16
                    state['security']=5
                t.half(EVENT,keys[bad])
                t.run(SINGLE,CONN,RAM+EVENT)
                t.half(HANDLES,*keys)
                t.store(EVENT,RAM+HANDLES)
                t.half(EVENT+4,count)
                t.run(MULTIPLE,CONN,RAM+EVENT)
        for entry,mtu,n,scenario in product((GROUP,TYPE),(7,12,18,23,40,64,251),
                (0,1,2,4,12,16),range(14)):
            seed()
            state['mtu']=mtu
            state['lengths']=[n]*4
            if scenario==1:state['no_memory']=True
            if scenario==2:state['transmit']=4
            if scenario==3:t.half(EVENT+10,0x12)
            if scenario==4:state['lengths'][1]=n+1
            if scenario==5:state['errors']={0:11}
            if scenario==6:state['errors']={1:14}
            if scenario==7:m[ATTR+8]=0
            if scenario==8:m[ATTR+24]=0
            if scenario==9:
                m[ATTR+8]=16
                state['security']=15
            if scenario==10:
                m[ATTR+40]=4
                state['security']=5
            if scenario==11:t.half(EVENT+10,0x21)
            if scenario==12:m[EVENT+12]=16
            if scenario==13:state['lengths'][0]=mtu-4
            run(entry)
        # At the end of the handle space, the stock type iterator saturates
        # the cursor and relies on the MTU bound to terminate.
        for entry in (GROUP,TYPE):
            seed((0xffff,))
            run(entry)
        counts.update(t.counts)
    if not frames or any(frame[0]!=(17 if e==GROUP else 9) or
                         (len(frame)-2)%frame[1] for e,frame in frames):
        raise AssertionError('GATT row headers')
    print('PASS GATT reads',sum(counts.values()),dict(counts),'L2CAP frames',len(frames))

def gatt_sequence_diff(before,after,init,invoke):
    """Feed raw Read By Group Type and Read By Type payloads through the
    parser, real service list traversal, scratch reads and ATT serialization.
    Peer MTU, lower-layer reserve/submit and completion are the only fixtures."""
    peer_mtu,reserve=0x3b96e,0x3a1f4
    t=Bench(before,after,init,invoke,{peer_mtu:1,reserve:2,SUBMIT:2,SENT:2},0x384e8)
    m=t.mem
    def packet(cpu,args):
        cid,n,addr=unpack('<HHI',cpu.mem_read(args[1],8))
        return [args[0],cid,n,addr,bytes(cpu.mem_read(addr,n))]
    t.special[SUBMIT]=packet
    nodes,types,values,raw=0x4600,0x4700,0x4800,0x4901
    frames=0
    for entry,mtu,count,scenario in product((GROUP,TYPE),(23,32,64),(1,2,4),range(6)):
        t.seed()
        t.store(0x32a4,RAM+SCRATCH,RAM+nodes)
        t.store(0x3384,RAM+POOL+768,RAM+POOL,RAM+POOL)
        t.store(POOL,RAM+POOL+768)
        t.half(POOL+4,760,0x16)
        t.store(0x3394,SENT)
        t.half(EVENT+2,CONN)
        m[EVENT+4]=16 if entry==GROUP else 8
        t.half(raw,0x20,0x25 if scenario==1 else 0xffff,0x2800 if entry==GROUP else 0x2900)
        t.half(types,0x2800,0x2900)
        for i in range(count):
            node=nodes+12*i
            base=ATTR+32*i
            handle=0x20+2*i
            t.store(node,RAM+node+12 if i+1<count else 0,2,RAM+base)
            t.store(base,2,RAM+types,1|handle<<16,RAM+values+16*i)
            t.store(base+16,2,RAM+types+2,1|(handle+1)<<16,RAM+values+16*i+10)
            t.store(values+16*i,2,RAM+values+16*i+8)
            t.half(values+16*i+8,0x1800+i,0x5110+i)
            if i==1 and scenario==2:m[base+8]=m[base+24]=0
            if i==0 and scenario==3:m[base+8]=m[base+24]=0
        t.defaults[peer_mtu]=mtu
        t.defaults[reserve]=0 if scenario==4 else RAM+OUTPUT
        t.defaults[SUBMIT]=7 if scenario==5 else 0
        t.run(0x49c1c,0,0,RAM+raw,6,RAM+EVENT+8)
        t.run(entry,RAM+EVENT,RAM+FAIL)
        packets=[call[-2] for call in t.trace[t.cpus[0]] if call[0]==hex(SUBMIT)]
        if scenario in (3,4):
            if packets:raise AssertionError('Unexpected GATT submission on failure')
        else:
            if len(packets)!=1:raise AssertionError(('GATT submission missing',entry,scenario))
            frame=packets[0]
            expected=[17,6] if entry==GROUP else [9,4]
            if list(frame[:2])!=expected or len(frame)>mtu:
                raise AssertionError(('GATT header',entry,frame))
            frames+=1
    print('PASS raw ATT query through database',sum(t.counts.values()),'calls',frames,'frames')
