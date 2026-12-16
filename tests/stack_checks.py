"""Offline analog calibration and Bluetooth controller tests. CPU-only, no RF."""
from collections import Counter
from random import Random
from struct import pack,unpack
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from port import check
from emulate import RAM

def stack_diff(before,after,init,invoke):
    cpus = [init(before),init(after)]
    rng = Random(0x43f4c)
    io = 0x40001000
    timer = io+0x200
    calls = Counter()
    attempts = Counter()
    trace = {cpu:[] for cpu in cpus}
    polls = Counter()

    def word(cpu,addr):
        return unpack('<I',cpu.mem_read(addr,4))[0]

    def io_access(cpu,op,addr,size,value,_):
        if op==UC_MEM_READ:
            if addr==timer+100:
                polls[cpu]+=1
                if polls[cpu]>3: cpu.mem_write(addr,bytes(4))
            value=word(cpu,addr)
        elif addr==timer+100:
            polls[cpu]=0
            if value==6000:
                channel=(word(cpu,io+0x38)>>8)&0x1ff
                cpu.mem_write(io+0x90,samples[channel])
        trace[cpu].append((addr-io,op,size,value))

    for cpu in cpus:
        cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,io_access,begin=io,end=io+0x3ff)

    def write(addr,data):
        for cpu in cpus:cpu.mem_write(addr,data)

    def compare(addr,*args,status=False):
        results=[]
        for cpu in cpus:
            trace[cpu].clear()
            attempts[cpu]=0
            results.append(invoke(cpu,addr,args,budget=150000))
        x,y=cpus
        if trace[x]!=trace[y]:
            spot=next((i for i,(a,b) in enumerate(zip(trace[x],trace[y])) if a!=b),
                      min(len(trace[x]),len(trace[y])))
            raise ValueError((hex(addr),trial,spot,trace[x][spot:spot+3],trace[y][spot:spot+3]))
        if status:check(results[0]==results[1],f'Status {addr:x} case {trial}')
        for base,n in ((io,1024),(RAM+0x2418,0x7000-0x2418)):
            a,b=x.mem_read(base,n),y.mem_read(base,n)
            if a!=b:
                raise ValueError((f'State {addr:x} case {trial}',[(hex(base+i),v,w)
                                  for i,(v,w) in enumerate(zip(a,b)) if v!=w][:12]))
        calls[addr]+=1
        return results[1]

    for trial in range(256):
        write(io,rng.randbytes(1024))
        reuse=trial%2
        cached=bytearray(rng.randbytes(6))
        if trial%8 in (0,1,2,3):cached[0]=cached[1]
        if trial%8 in (0,1,4,5):cached[2]=cached[1]
        write(RAM+0x32fc,pack('<III',timer,0x12345678 if reuse else 0,io)+bytes(cached))
        samples={}
        for i,ch in enumerate([0xbf,0xd3,0xe7]):
            ready=[0,1,2,3][(trial//8+i)%4]
            samples[ch]=pack('<II',(ready<<25)|(cached[i]&63),cached[i+3]<<10)
        for addr in [0x43ce8,0x43d18,0x43e8a,0x43f16,0x43f4c]:
            compare(addr)


    # External collaborators share the same contracts in both CPUs.
    # Hardware mailbox, task callbacks, decoder and pool are deterministic.
    # Internal exchanges, retries, timer loops and memory routines actually run.
    link,session = RAM+0x6de4,RAM+0x6e20
    modem=io+0x100
    tx,rx,frame=RAM+0x4900,RAM+0x4b00,RAM+0x4d00
    notify,error=RAM+0x8000+128,RAM+0x8000+132
    nargs={0x4272e:4,0x42ac2:2,0x423d2:3,0x42284:2,0x425d6:0,0x4264c:1,
           0x42b80:0,0x42a00:0,0x42ede:4,0x20000c5e:0,0x20000d36:3,
           0x200013d6:2,0x2000149c:1,0x3211a:2,0x3228e:3,0x324a6:2,
           0x327a8:1,0x32684:2,0x32ac6:0,notify:3,error:2}

    def service(cpu,addr,size,_):
        a=tuple(cpu.reg_read(X0+i) for i in range(10,18))
        result=0
        if addr==0x20000c98:
            check(cpu.mem_read(a[2],1)==bytes(1),'Decode output not cleared')
            cpu.mem_write(a[2],bytes([level]))
            result=decode
            args=(a[0],a[1],a[3],bytes(cpu.mem_read(a[0],48)))
        elif addr==0x45ff8:
            sp=cpu.reg_read(X0+2)
            stacked=unpack('<10I',cpu.mem_read(sp,40))
            args=a+stacked[:9]
            check(args==adv_args,'Extended advertising ABI')
            cpu.mem_write(stacked[-1],bytes([selected]))
            result=trial%20
        elif addr==0x46d8c:
            args=(a[0],a[1],bytes(cpu.mem_read(a[2],a[1])))
            check(args==(0x2036,2,bytes([trial%20,selected])),'Extended advertising event')
        else:
            args=a[:nargs[addr]]
            if addr==0x200013d6:
                result=frame if allocate else 0
            elif addr==0x327a8:
                result=trial&31
            elif addr==0x42ede:
                attempts[cpu]+=1
                cpu.mem_write(link+2,bytes([int(attempts[cpu]>initial_wait)]))
                cpu.mem_write(link+3,bytes([int(attempts[cpu]>=reply_at)]))
            elif addr==notify and a[2]:
                args+= (bytes(cpu.mem_read(a[2],48)),)
            elif addr==0x4272e:
                args+= (bytes(cpu.mem_read(tx,a[2]+2)),)
        trace[cpu].append((hex(addr),*args,result))
        cpu.reg_write(X0+10,result)
        cpu.reg_write(PC,cpu.reg_read(X0+1))

    for cpu in cpus:
        cpu.mem_map(RAM+0x8000,4096)
        cpu.mem_write(notify,bytes.fromhex('6780000067800000'))
        for addr in (*nargs,0x20000c98,0x45ff8,0x46d8c):
            cpu.hook_add(UC_HOOK_CODE,service,begin=addr,end=addr)

    write(RAM+0x32f0,pack('<I',modem))
    write(link+20,pack('<II',tx,rx))
    for trial in range(448):
        seed=[0,1,0xffff,0x8000,rng.randrange(65536)][trial%5]
        write(RAM+0x6eb2,pack('<HH',seed,seed))
        for addr in (0x45192,0x451e4):compare(addr,status=True)
        step,pattern=divmod(trial,10)
        length=[0,1,2,8,20,63,255][(trial//10+trial)%7]
        compare(0x4523e,step,length,pattern,trial%5,status=True)
        selected=rng.randrange(256)
        extra=list(rng.randbytes(9))
        if extra[1]>=128:extra[1]|=0xffffff00
        write(RAM+0x8000,pack('<9I',*extra))
        adv_args=(trial%5,trial&63,0x20,0x4000,7,trial%4,trial%2,rx,*extra)
        compare(0x45132,*adv_args[:8],status=True)

    def setup(trial):
        write(io,rng.randbytes(1024))
        write(RAM+0x6c10,pack('<I',trial%2))
        write(RAM+0x6c18,pack('<I',error if trial%3 else 0))
        write(RAM+0x6c6c,pack('<I',65536))
        write(RAM+0x6f4c,pack('<I',int(trial%13==0)))
        write(link,rng.randbytes(96))
        write(link+20,pack('<II',tx,rx))
        write(link+44,pack('<I',notify))
        write(link+7,bytes([6+trial%5,8 if trial%3 else 7,trial%2]))
        write(session+4,pack('<I',frame))
        write(link+16,pack('<I',[0,3,4,15,100,65535][trial%6]))
        write(session+8,pack('<I',rng.choice([0,1,12,64,65534])))
        write(link+57,b'\x40')
        write(tx,rng.randbytes(512))
        write(rx,rng.randbytes(512))
        write(frame,rng.randbytes(512))
        write(frame+1,bytes([trial%32]))
        write(link+28,bytes([(rng.randrange(256)&0xf6)|(trial&1)]))
        write(link+32,pack('<I',rng.choice([0,63999,64000,0xffffffff,1519021])))
        write(link+36,pack('<I',0 if trial%17==0 else 0x8e89bed6))
        write(session+12,bytes([rng.choice([0,2,4,6,0x82,0x84,0x86])]))
        write(rx,bytes([rng.choice([0,0x23,0xff]),20]))
        write(rx+20,bytes([rng.choice([0x80,0,7]),rng.randrange(32)]))
        write(session+3,bytes([rng.choice([0,0x23,0xff])]))
        write(link,bytes([int(trial%7!=0),int(trial%5!=0)]))
    for trial in range(336):
        initial_wait=trial%3
        reply_at=initial_wait+[1,2,6,8,10][trial%5]
        allocate=trial%3!=0
        level=rng.randrange(256)
        decode=rng.choice([0,0,0,1,2,4,0xff])
        setup(trial)
        compare(0x4339c)
        setup(trial)
        if trial%2:write(session+4,bytes(4))
        compare(0x43196,rx if trial%4 else 0,trial%32,trial%256,0x88,status=True)
        compare(0x43910,status=True)
        setup(trial)
        compare(0x43b8e,trial%8,[0,1,2,4,8,16,32,31,30,28,24,48][trial%12],status=True)
        compare(0x43a3c)
        compare(0x439ac)
        compare(0x43c9a,status=True)

    return {hex(k):v for k,v in calls.items()}
