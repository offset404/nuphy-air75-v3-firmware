"""Matrix GPIO through the production BLE report queue to GATT notifications.
Use the factory keymap and the actual BLE report transport table. No radio I/O.
"""
from collections import Counter
from itertools import product
from struct import pack, unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from chord import factory_settings
from emulate import RAM
from port import check

F3=(0,3)
A=(3,1)
GATT=0x39654
LOOKUP,ALLOC,NOTIFY,FREE=0x38076,0x375c6,0x387ee,0x37742
HID,VALUE,EVENT,TX=(RAM+x for x in (0x2974,0x5100,0x5200,0x5300))
ENQUEUE,QUEUE_STEP,ROUTE,SUBMIT=0x2da88,0x2d620,0x2e90a,0x2db56
HANDLE=43

def ble_matrix_diff(before,after,init,invoke):
    counts=Counter()
    def replay(image,column,slot,retry,nkro):
        c=init(image)
        keymap=factory_settings(image)
        pins=unpack('<16I',image[0x42e28:0x42e68])
        stages=[]
        packets=[]
        pressed=[]
        busy=False
        def read(ptr,n): return bytes(c.mem_read(ptr,n))
        def hook(c,pc,n,_):
            nonlocal busy
            x,y,z,w=c.reg_read_batch((X0+10,X0+11,X0+12,X0+13))
            result=0
            if pc==0x1b0a8:
                banks=[0xffffffff]*2
                for row,col in pressed:
                    if row==y: banks[pins[col]>>31]&=~(pins[col]&0x7fffffff)
                for i,level in enumerate(banks):
                    c.mem_write(0x400010a4+i*32,pack('<I',level))
                return
            if pc==0x2688e:
                check(y+z<=len(keymap),'factory profile offset')
                c.mem_write(x,keymap[y:y+z])
            elif pc==GATT:
                for i in range(y): c.mem_write(x+i*16+10,pack('<H',0x800+i))
            elif pc==LOOKUP:
                check(0x800<=x<0x82a,'attribute handle')
                c.mem_write(y,pack('<H',0x829))
                result=HID+(x-0x800)*16
            elif pc==ALLOC:
                check(x==HANDLE and y==0x1b and z<=28,'notification allocation')
                result=TX
            elif pc==NOTIFY:
                handle,size,data=unpack('<HHI',read(y,8))
                check(x==HANDLE and data==TX and z==0,'notification')
                result=0x16 if busy else 0
                packets.append((handle,read(data,size),result))
                busy=False
            elif pc==FREE:
                check(y==0x1b and packets[-1][2]==0x16,'unsent notification')
                stages.append((pc,packets[-1]))
            elif pc==0x327a8: result=9 if x==0x2d732 else 7
            elif pc==0x47a28: c.mem_write(y,b'\x01')
            elif pc==RAM+0x2178: c.mem_write(x,bytes(48))
            elif pc==0x320ec: result=2048
            elif pc==0x3228e: stages.append((pc,x,y,z))
            elif pc in (ENQUEUE,ROUTE):
                stages.append((pc,x,read(y,z)))
                return
            elif pc==QUEUE_STEP:
                stages.append((pc,))
                return
            elif pc==SUBMIT:
                stages.append((pc,x,y,read(w,z)))
                return
            c.reg_write(X0+10,result)
            c.reg_write(PC,c.reg_read(X0+1))

        # Profile and row pins, unrelated visual / encoder / pointer tasks,
        # asynchronous scheduler, controller setup and outgoing ATT service.
        for pc in (0x1b0a8,0x2688e,0x286e6,0x1d95c,0x157c0,0x1b350,0x197fa,0x1aee2,
                   0x49588,0x3724a,0x396d0,0x327a8,0x47a28,0x480b8,0x492aa,0x37134,
                   0x34576,0x3211a,0x32144,0x324a6,0x3228e,0x320ec,RAM+0x2178,
                   GATT,LOOKUP,ALLOC,NOTIFY,FREE,ENQUEUE,QUEUE_STEP,ROUTE,SUBMIT):
            c.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
        def call(pc,*args): return invoke(c,pc,args,budget=200000)
        # Select a previously linked slot and initialize both BLE tasks.
        c.mem_write(RAM+0x3110,bytes([slot]))
        c.mem_write(RAM+0x5635,bytes([1<<slot]))
        c.mem_write(RAM+0x6de1,b'\x04')
        call(0x2c9f0)
        call(0x2cbfa)
        c.mem_write(EVENT,pack('<BBBB6sH',0,0,5,0,bytes(range(1,7)),HANDLE))
        call(0x2d840,4,EVENT)
        check(read(RAM+0x3142,1)==b'\x01','link not ready')
        c.mem_write(VALUE,b'\x01\0')
        for index in (13 if nkro else 28,32):
            check(call(0x2de9c,HANDLE,HID+index*16,VALUE,2,0)==0,'subscribe')
        call(0x20260,0x57390)
        for addr,data in [(0x30dc,b'\x01'),(0x2f70,pack('<H',0x80 if nkro else 0)),(0x2e2c,b'\x01'),
                          (0x2f1c,pack('<IIII',0,RAM+0x7000,0,0)),(0x30c8,b'\x01'),
                          (0x30b0,bytes(4)),(0x2eef,b'\x01'),(0x3624,bytes(36)),(0x7000,bytes(96))]:
            c.mem_write(RAM+addr,data)
        command=(5,column)
        frames=[]
        for i,pressed in enumerate(([command],[command,F3],[command],[],[F3],[],[A],[])):
            c.mem_write(0x40001038,pack('<I',32768*(i+1)))
            stages.clear()
            packets.clear()
            busy=retry and i==1
            call(0x1a4be)
            if retry and i==1:
                check((0x3228e,9,4,3) in stages,'retry not armed')
                check(call(0x2d732,9,4)==0,'send event retained')
            head,tail=unpack('<II',read(RAM+0x58dc,8))
            check(head==tail,'report left in queue')
            frames.append((tuple(stages),tuple(packets)))
        return frames

    for (column,modifier),slot,retry,nkro in product(((2,8),(10,128)),range(3),
                                                     (False,True),(False,True)):
        left=replay(before,column,slot,retry,nkro)
        right=replay(after,column,slot,retry,nkro)
        check(left==right,'BLE matrix traces '+repr((left,right)))
        length=19 if nkro else 8
        ordinary=b'\x00\x10'+bytes(17) if nkro else b'\0\0\x04'+bytes(5)
        reports=[bytes([modifier])+bytes(length-1), b'\x04\x9f\x02', b'\x04\0\0', bytes(length),
                 b'\x04\x9f\x02', b'\x04\0\0', ordinary, bytes(length)]
        for i,((stages,packets),report) in enumerate(zip(left,reports)):
            shared=len(report)==3
            route=2 if shared else int(nkro)
            payload=report[1:] if shared else report
            handle=0x81f if shared else (0x80c if nkro else 0x81b)
            attempted=(handle,payload,0)
            expected=((handle,payload,0x16),attempted) if retry and i==1 else (attempted,)
            check(packets==expected,str((column,slot,retry,i,stages,packets,expected)))
            check(stages.count((ENQUEUE,route,report))==1,'matrix to enqueue')
            check(stages.count((QUEUE_STEP,))==len(expected),'queue drain')
            check(stages.count((ROUTE,route,report))==len(expected),'route')
            check(stages.count((SUBMIT,4 if shared else (6 if nkro else 1),1,payload))==len(expected),'HID map')
            counts[('bitmap_' if nkro else 'six_key_')+('retry_poll' if retry and i==1 else 'poll')]+=1
    return dict(counts)
