"""Controller application tests. The original and translated RV32 implementations
run from the same snapshots. Observe service calls and all live RAM."""
from pcmap import code as entry_pc
from pcmap import fixture
from collections import Counter
from itertools import product
from random import Random
from struct import pack_into,unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import RAM

class Bench:
    def __init__(self,before,after,init,invoke,arity,seed):
        self.invoke=invoke
        self.cpus=[init(before),init(after)]
        self.rng=Random(seed)
        self.trace={c:[] for c in self.cpus}
        self.defaults={}
        self.mem=bytearray(0x8000)
        self.counts=Counter()
        self.special={}
        def service(cpu,entry,size,user):
            args=[cpu.reg_read(X0+10+i) for i in range(arity[entry])]
            ret=self.defaults.get(entry,0)
            if entry in self.special:args=self.special[entry](cpu,args)
            self.trace[cpu].append((hex(entry),*args,ret))
            cpu.reg_write(X0+10,ret)
            cpu.reg_write(PC,cpu.reg_read(X0+1))
        for cpu in self.cpus:
            for a in arity:cpu.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
    def seed(self):
        self.mem[0x2418:0x7400]=self.rng.randbytes(0x7400-0x2418)
        self.defaults.clear()
    def store(self,off,*words): pack_into('<'+'I'*len(words),self.mem,off,*words)
    def half(self,off,*words): pack_into('<'+'H'*len(words),self.mem,off,*words)
    def run(self,entry,*args,void=False):
        results=[]
        for cpu in self.cpus:
            self.trace[cpu].clear()
            cpu.mem_write(RAM+0x2418,bytes(self.mem[0x2418:0x7400]))
            ret=self.invoke(cpu,entry,(args[0],entry_pc(cpu,args[1]),*args[2:]) if entry in (0x498ba,0x49972) else args,budget=120000)
            if not void:results.append(ret)
        a,b=self.cpus
        if self.trace[a]!=self.trace[b] or len(set(results))>1:
            raise ValueError(('controller',hex(entry),self.counts[hex(entry)],args,results,
                              self.trace[a],self.trace[b]))
        x,y=(c.mem_read(RAM+0x2418,0x7400-0x2418) for c in self.cpus)
        if x!=y:
            raise ValueError(('controller RAM',hex(entry),self.counts[hex(entry)],
                    [(hex(0x2418+i),a,b)for i,(a,b)in enumerate(zip(x,y)) if a!=b][:14]))
        self.mem[0x2418:0x7400]=x
        self.counts[hex(entry)]+=1

def adv_task_diff(before,after,init,invoke):
    hooks=[fixture(0x2f58c+2*i) for i in range(8)]
    arity={0x31dd2:1,0x31d60:1,0x4ff6a:1,0x4523e:4,0x32a18:0,0x42a00:0,0x4eb8e:0,
           0x41fa4:0,0x50444:0,0x200013d6:2,0x421b2:1,0x425d6:0,0x4e8fc:1,0x4eafe:1,
           0x50104:3,0x20001b5e:2,0x20001c1e:1,**dict.fromkeys(hooks,0)}
    arity[hooks[7]]=1
    t=Bench(before,after,init,invoke,arity,0x4a090)
    m=t.mem
    A,RX,TX,LINK,ID,PEER=0x4100,0x4500,0x4600,0x4700,0x4900,0x4a00
    for minimum,limit in product(range(40),(1,17,90,254,255,300)):
        t.half(A,minimum)
        t.run(0x49f34,limit,RAM+A,void=True)
    for mask,event in product([1<<i for i in range(16)]+[0,0xffff,0x23,0x3c],(0x80,0x81,0x82,0)):
        t.seed()
        t.store(0x6f14,*hooks[:2])
        t.store(0x6f24,RAM+RX)
        t.store(0x6f38,RAM+LINK)
        t.store(RX+0x6c,*hooks[2:4])
        t.store(LINK+0x8c,*hooks[4:6])
        if not event:
            for off in [0x6f14,RX+0x6c,LINK+0x8c]:t.store(off,0,0)
        m[A]=event
        t.defaults[0x31dd2]=RAM+A if event else 0
        t.run(0x49f70,5,mask)
    for size in (0,22,27,69,251,252,65535):
        t.seed()
        t.half(0x6bf8,size)
        t.defaults[0x32a18]=5
        t.run(0x4a090,19,void=True)
    for present,extended,full,fail in product(range(2),repeat=4):
        t.seed()
        t.store(0x6f00,RAM+LINK if present else 0,RAM+LINK)
        m[0x6ee6:0x6ee8]=bytes([2 if full else 1,2])
        t.defaults[0x200013d6]=0 if fail else RAM+A
        t.defaults[0x421b2]=0xff
        t.run(0x4a2d2,extended)
    for mode,hop,i,lat,timeout in product(range(5),[4,5,16,17],[5,6,3200,3201],[499,500],[3200,3201]):
        t.seed()
        t.store(0x6f5c,hooks[6] if mode else 0,hooks[7])
        t.store(0x6efc,RAM+A)
        t.store(A+76,RAM+TX,RAM+RX)
        m[A+11]=0x9a if mode==4 else 0x92
        t.half(RX+24,i,lat,timeout)
        m[RX+35]=hop|0xe0
        t.defaults[hooks[6]]=4
        t.defaults[0x4e8fc]=RAM+LINK if mode>=2 else 0
        t.run(0x4a434,RAM+A)
    for resolve,policy,kind,scenario in product(range(2),range(4),[1,3,5],range(12)):
        t.seed()
        m[0x6ea9]=resolve
        m[A+13]=policy
        m[A+16]=kind
        m[A+19]=kind
        m[A+96]=4 if scenario==2 else 0
        m[A+60]=2 if scenario in (4,5) else 0
        m[A+61]=m[A+69]=scenario%2
        m[A+75]=64 if scenario<10 else 180
        if scenario%3==0:m[A+62:A+68]=m[A+70:A+76]
        t.store(A+48,RAM+ID if scenario<7 else 0)
        m[ID+1]=scenario%2
        t.store(0x6f68,RAM+PEER)
        t.store(PEER+8,0)
        if scenario%3==2:m[PEER+1:PEER+8]=m[A+69:A+76]
        t.defaults[0x20001b5e]=scenario==3
        t.defaults[0x20001c1e]=RAM+ID if scenario in (1,7) else 0
        t.run(0x4a60a,RAM+A)
    print('PASS advertising task',sum(t.counts.values()),dict(t.counts))
