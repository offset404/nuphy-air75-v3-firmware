"""Model the 8 KiB settings area entirely in Python, below the page API."""
from random import Random
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC

STORAGE=0x2000014e
LOG=0x2c82c
BEGIN=0x1bb8a
OPTIONS=0x1bb8c
READ,WRITE=0x2688e,0x26918
RESET,LOAD=0x1bb8e,0x1bbee
BUF=0x20006000

def profile_diff(before,after,init,invoke):
    rng=Random(0x2608)
    cpus=[init(before),init(after)]
    def trap(cpu,addr,size,state):
        store,trace=state
        op,at,ptr,n=cpu.reg_read_batch([X0+k for k in range(10,14)])
        if addr==STORAGE:
            at-=0x5000
            if not (0<=at<at+n<=len(store)) or op not in (9,10,11):
                raise ValueError(('settings range',op,at,n))
            if op==11:
                cpu.mem_write(ptr,bytes(store[at:at+n]))
            elif op==9:
                if at%256 or n!=256:
                    raise ValueError('bad erase')
                store[at:at+n]=b'\xff'*n
            else:
                if store[at:at+n]!=b'\xff'*n:
                    raise ValueError('write without erase')
                store[at:at+n]=cpu.mem_read(ptr,n)
            trace.append((op,at,n,bytes(store[at:at+n])))
        elif addr==LOG:
            trace.append((addr,op,at,ptr))
        else:
            trace.append((addr,op if addr==OPTIONS else None))
        cpu.reg_write(X0+10,0)
        cpu.reg_write(PC,cpu.reg_read(X0+1))
    states=[(bytearray(),[]) for _ in cpus]
    for cpu,state in zip(cpus,states):
        for target in (STORAGE,LOG,BEGIN,OPTIONS):
            cpu.hook_add(UC_HOOK_CODE,trap,state,target,target)
    count=0
    def test(initial,entry,*args):
        nonlocal count
        data=rng.randbytes(1024)
        outputs=[]
        for cpu,(store,trace) in zip(cpus,states):
            store[:]=initial
            trace.clear()
            cpu.mem_write(BUF,data)
            invoke(cpu,entry,args,budget=5000000)
            outputs.append((store,trace,cpu.mem_read(BUF,len(data))))
        if outputs[0]!=outputs[1]:
            a,b=outputs[0][1],outputs[1][1]
            index=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
            raise ValueError(('profile',hex(entry),args,index,a[index:index+1],b[index:index+1]))
        count+=1
        return bytes(outputs[0][0])
    blank=b'\xff'*8192
    random=rng.randbytes(8192)
    for entry in (READ,WRITE):
        for initial in (blank,random):
            for offset in (0,1,0xfe,0xff,256,0x1eff,0x1fff,0x2000,0xffffffff):
                for n in (0,1,31,32,33,255,256,257,601):
                    for alignment in range(4):
                        test(initial,entry,BUF+alignment,offset,n)
    fresh=test(blank,LOAD)
    if fresh[0x49d:0x4a1]!=bytes((0x26,0x10,8,0)):
        raise ValueError('factory signature not committed')
    for initial in (fresh,random,blank):
        loaded=test(initial,LOAD)
        restored=test(initial,RESET)
        if loaded!=restored or restored[0x49d:0xac1]!=fresh[0x49d:0xac1]:
            raise ValueError('profile reset did not restore defaults')
    for i in range(3):
        damaged=bytearray(fresh)
        damaged[0x49d+i]^=1
        damaged[0x4a1]^=1
        if test(damaged,LOAD)!=fresh:
            raise ValueError('failed signature repair')
    custom=bytearray(fresh)
    custom[0x4a0:0x4a3]=bytes((0xab,0x12,0x34))
    if test(custom,LOAD)!=custom:
        raise ValueError('valid user profile unexpectedly changed')
    print('PASS settings differential',count,'cases, complete page traces and factory keymaps',flush=True)
