"""Differential ATT packet tests. L2CAP, peer store, signing and task sinks
are fixtures. Actual encoder/decoder pairs run in both RV32 images."""
from pcmap import fixture
from itertools import product
from struct import unpack
from emulate import RAM
from adv_task_checks import Bench

def att_packet_diff(before,after,init,invoke):
    hook=fixture(0x2f58c)
    arity={0x3b828:1,0x344e8:3,0x3fae4:5,0x5173c:0,0x327a8:1,0x3a21e:1,0x345e2:1,
           0x3775e:1,0x3cda8:1,0x47ff4:1,0x39898:1,0x49060:0,0x3cb0e:5,0x3a0ec:0,
           0x3ba7e:2,0x3b96e:1,0x3a1f4:2,0x3ba4e:2,0x3c820:3,0x3b306:2,0x2000149c:1,hook:2}
    t=Bench(before,after,init,invoke,arity,0x498ba)
    m=t.mem
    P,D,F=0x4100,0x4200,0x4400
    def submit(cpu,args):
        cid,n,addr=unpack('<HHI',cpu.mem_read(args[1],8))
        return [args[0],cid,n,addr,bytes(cpu.mem_read(addr,min(n,258)))]
    t.special[0x3b306]=submit
    def seed():
        t.seed()
        t.store(0x3384,RAM+F+512,RAM+F+256,RAM+F)
        t.store(F,RAM+F+256)
        t.store(F+256,RAM+F+512)
        t.half(F+4,248,0)
        t.half(F+260,248,1)
        t.store(0x3394,hook)
        t.defaults.update({0x327a8:3,0x49060:17,0x3a0ec:251,0x3a1f4:RAM+F+16})
    seed()
    t.run(0x49588)
    t.run(0x49584,2,3,4,8,0)
    for task in (0,RAM+P):
        t.defaults[0x3b828]=task
        t.run(0x49560,12)
    t.run(0x4970c,void=True)
    t.run(0x497c6,hook,void=True)
    for i,offset in product((0,6,8,9,16,255,256,265,510,512),(-9,-1,0,2,5,15)):
        t.run(0x496b2,RAM+F+i,offset&0xffffffff)
    for active in range(4):
        t.half(F+6,active&1)
        t.half(F+260,170,active>>1)
        t.run(0x4968a)
    for n,k in product((0,2,4,16),repeat=2):
        seed()
        t.run(0x49716,RAM+P,RAM+D)
        t.run(0x4975c,RAM+P,n,RAM+D,k)
        t.run(0x4975c,RAM+P,n,RAM+P,k)
        t.run(0x4975c,RAM+D,n,RAM+P,k)
    for handle,n in product((4,0xfffe),(0,22,23,250,251,252)):
        t.defaults[0x3b96e]=n
        t.run(0x49860,handle,n)
        t.run(0x4989c,handle)
    for tag,n,invalid in product((1,0x42,0x83,0xc4),(0,1,2,12,13,14,31),(0,1)):
        seed()
        m[P]=tag
        t.half(D+6,n)
        t.store(D+8,RAM+P)
        t.defaults[0x3cb0e]=invalid
        t.run(0x497cc,RAM+D,RAM+F)
    for entry,n in product([0x49aaa,0x49ae6,0x49b62,0x49c1c,0x49cb8,0x49d06,0x49d60,
                            0x49df4,0x49e3e,0x49eb0],list(range(10))+[19,20,21,36]):
        seed()
        t.run(entry,2,1,RAM+P,n,RAM+D)
    for entry in [0x496e6,0x499cc,0x499e2,0x49a06,0x49a12,0x49a2e,0x49a34,0x49a3a,
                  0x49a40,0x49a5c,0x49a8c]:
        for i in range(16):
            seed()
            m[P+2]=i
            t.run(entry,RAM+D,RAM+P)
    for entry,kind,scenario in product([0x499ba,0x49ac6,0x49b10,0x49bda,0x49c76,
                 0x49cd4,0x49d30,0x49d7a,0x49db2,0x49e32,0x49e80,0x49ec4,0x49ed0,0x49f02],
                 (0,1,2,3),range(5)):
        seed()
        t.half(P,(0,2,22,23)[kind],kind)
        t.store(P+4,0 if scenario==0 else RAM+F+32,RAM+F+64)
        if scenario==1:t.defaults[0x3a1f4]=0
        if scenario==2:t.defaults[0x3b306]=4
        if scenario==3:t.store(0x3394,0)
        t.run(entry,2,RAM+P)
    for entry,tag,packer,prealloc,scenario in product((0x498ba,0x49972),(1,19,0xd2),
              (0,0x496e6),(0,RAM+F+32),range(5)):
        seed()
        if scenario==1:t.defaults[0x3a1f4]=0
        if scenario==2:t.defaults[0x3b306]=6
        if scenario==3:t.defaults[0x3ba4e]=1
        if scenario==4:t.defaults[0x3c820]=9
        t.run(entry,1,packer,tag,RAM+P,prealloc)
    print('PASS ATT packet service',sum(t.counts.values()),'cases',len(t.counts),'entries')
