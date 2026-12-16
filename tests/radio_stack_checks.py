"""Configuration -> BLE validation -> ADC -> task tables -> word callbacks.

No interception at the library, allocator, storage callback, ADC, record or
task initializer. Only the physical page service and entropy source are
replaced. MMIO is private emulated memory, including the ADC 'ready' bit.
"""
from pcmap import ptr_words
from collections import Counter
from random import Random
from struct import pack,pack_into,unpack
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0,UC_RISCV_REG_PC as PC
from emulate import RAM

def radio_stack_diff(before,after,init,invoke):
    pair=(init(before),init(after))
    rng=Random(0x327e0)
    reg=0x40001056
    irq=0xe000e000
    arg=RAM+0x7100
    heap=RAM+0x3a30
    counts=Counter()
    pages,trace,entropy,adc_reads={},{},{},{}
    def service(c,address,size,user):
        result=0
        if address==0x2000014e:
            op,target,ptr,n=(c.reg_read(X0+10+i) for i in range(4))
            data=None
            if op==6:
                data=b'\x11\x22\x33\x44\x55\x66'
                c.mem_write(ptr,data)
            else:
                if not (0<=target<=0x8000-n): raise ValueError(('storage model',op,target,n))
                if op==9: pages[c][target:target+n]=b'\xff'*n
                elif op==10:
                    data=bytes(c.mem_read(ptr,n))
                    pages[c][target:target+n]=data
                elif op==11: c.mem_write(ptr,bytes(pages[c][target:target+n]))
                else: raise ValueError(('storage command',op))
            trace[c].append(('page',op,target,n,data))
        elif address==0x20a30: result=0x12345678
        elif address==0x5505a: trace[c].append(('seed',c.reg_read(X0+10)))
        elif address==0x550b4:
            result=next(entropy[c])
            trace[c].append(('random',result))
        c.reg_write(X0+10,result)
        c.reg_write(PC,c.reg_read(X0+1))

    def adc_ready(c,access,address,width,value,user):
        adc_reads[c]+=1
        if adc_reads[c]==4:
            c.mem_write(reg+4,bytes([c.mem_read(reg+4,1)[0]&0xfe]))

    def writes(c,access,addr,width,value,user):
        trace[c].append(('io',hex(addr),width,value))

    for c in pair:
        c.mem_map(irq,8192)
        for address in (0x2000014e,0x20a30,0x5505a,0x550b4):
            c.hook_add(UC_HOOK_CODE,service,begin=address,end=address)
        c.hook_add(UC_HOOK_MEM_READ,adc_ready,begin=reg+4,end=reg+4)
        for address,n in ((reg,8),(irq,512),(irq+4096,24)):
            c.hook_add(UC_HOOK_MEM_WRITE,writes,begin=address,end=address+n-1)

    def initialize(settings,record,valid_page):
        fill=rng.randbytes(0x1800)
        adc=rng.randbytes(8)
        for c in pair:
            pages[c]=bytearray([255])*0x8000
            pages[c][0x500:0x530]=record
            if valid_page:
                for address in range(0x7800,0x7c00,256):
                    pack_into('<I',pages[c],address,address)
            trace[c]=[]
            adc_reads[c]=0
            entropy[c]=iter((0xabc05566,0x12345566,0x888899aa,0x14153546,0x7865cdef))
            c.mem_write(RAM+0x30d5,b'\0')
            c.mem_write(heap,fill)
            c.mem_write(arg,ptr_words(c,settings,(40,52,56),True))
            c.mem_write(reg,adc)
            c.mem_write(RAM+0x564c,bytes(range(48)))
            c.mem_write(RAM+0x6be8,bytes(128))
            c.mem_write(RAM+0x3214,bytes(32))

    def run(tag,entry,args,expected=None):
        results=[invoke(c,entry,args,budget=400000) for c in pair]
        a,b=pair
        if expected is not None and results!=[expected,expected]:
            raise ValueError((tag,'result',results,expected))
        if trace[a]!=trace[b]: raise ValueError((tag,trace[a],trace[b]))
        if pages[a]!=pages[b]: raise ValueError((tag,'page contents'))
        for start,n in ((RAM+0x2418,0x7600-0x2418),(reg,8),(irq,512),(irq+4096,24)):
            x,y=(c.mem_read(start,n) for c in pair)
            if x!=y:
                raise ValueError((tag,[(hex(start+i),u,v) for i,(u,v) in enumerate(zip(x,y)) if u!=v][:16]))
        counts[tag[0]]+=1

    def verify_tasks(links):
        c=pair[1]
        get=lambda a:unpack('<I',c.mem_read(RAM+a,4))[0]
        capacity=14+3*((links>>2)+(links&3))
        if c.mem_read(RAM+0x6c25,2)!=bytes([3,capacity]): raise ValueError('task counters')
        if get(0x3230)!=get(0x321c)+576: raise ValueError('task slab size')
        if get(0x3218)!=get(0x3230)+capacity*4: raise ValueError('event vector offset')
        if unpack('<3I',c.mem_read(get(0x3230),12))!=(0x31ec2,0x31f44,0x31f44):
            raise ValueError('initial task handlers')

    blank=bytes([255])*48
    for links in range(256):
        settings=bytearray(60)
        pack_into('<IH',settings,0,heap,0x1800)
        settings[23]=links
        if links&1:
            settings[15:23]=rng.randbytes(8)
            settings[24:26]=rng.randbytes(2)
        if links&2: pack_into('<I',settings,40,0x2a856)
        if links&4:
            pack_into('<IHB',settings,8,0x7800,256,2)
            pack_into('<II',settings,52,0x2a7fa,0x2a816)
        initialize(settings,blank,links&8)
        run(('library',links),0x327e0,(arg,),0)
        verify_tasks(links)
    for pointer,size,address,read,write,status in [
        (0,0x1800,0,0,0,2),(0x4000,0x1800,0,0,0,2),(heap,0,0,0,0,2),
        (heap,0x1800,255,0,0,3),(heap,0x1800,1,0,0,6),
        (heap,0x1800,1,0x2a7fa,0,6),(heap,0x1800,1,0,0x2a816,6),
        (heap,1024,1,0x2a7fa,0x2a816,0)]:
        settings=bytearray(60)
        pack_into('<IH',settings,0,pointer,size)
        pack_into('<I',settings,8,0x7800)
        pack_into('<II',settings,52,read,write)
        settings[26:32]=bytes([address])*6
        initialize(settings,blank,False)
        run(('validation',pointer,size,address,read,write),0x327e0,(arg,),status)
        if size==1024 and pair[1].mem_read(RAM+0x321c,4)!=bytes(4):
            raise ValueError('failed pool allocation')
    for selected in (0,1,2,3,255):
        for requested in (0,1,2,3,4,0xffffffff):
            for renew in (0,1):
                for valid in (False,True):
                    for initialized in (False,True):
                        record=bytes([selected])+(rng.randbytes(47) if initialized else blank[1:])
                        initialize(bytes(60),record,valid)
                        run(('chain',selected,requested,renew,valid,initialized),0x2ab9a,(requested,renew))
                        verify_tasks(13)
                        slot=min(3,selected if requested==0xffffffff else requested)
                        page=0x7800+256*slot
                        if unpack('<I',pages[pair[1]][page:page+4])[0]!=page: raise ValueError('word callbacks')
                        if pages[pair[1]][0x500]!=slot: raise ValueError('saved radio channel')
                        if pair[1].mem_read(RAM+0x30a0,4)!=pack('<I',0x2a7f8): raise ValueError('idle hook')
                        if pair[1].mem_read(RAM+0x6bf0,4)!=pack('<I',page): raise ValueError('runtime page')
                        if adc_reads[pair[1]]!=4: raise ValueError('ADC sampling')
    print('PASS BLE initialization and pool',dict(counts),flush=True)
