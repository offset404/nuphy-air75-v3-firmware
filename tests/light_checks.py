"""Air75 lighting cross-checks with the real firmware PWM and RNG routines."""
from random import Random
from struct import pack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_A0 as A0

RAM = 0x20000000

def light_diff(before, after, init, invoke):
    cpus = (init(before), init(after))
    rng = Random(75236)
    total = 0
    traces = ([], [])
    pages = (bytearray(256),bytearray(256))

    def observe(cpu, address, size, trace):
        trace.append(tuple(cpu.reg_read_batch(range(A0, A0+4))))

    for cpu, trace in zip(cpus, traces):
        cpu.hook_add(UC_HOOK_CODE, observe, trace, 0x1589e, 0x1589e)

    def write(offset, data):
        for cpu in cpus:
            cpu.mem_write(RAM+offset, data)

    def compare(address, args, value=False):
        nonlocal total
        results = []
        for cpu, trace in zip(cpus, traces):
            trace.clear()
            results.append(invoke(cpu, address, args, budget=100000))
        where = (hex(address), total, args)
        if value and results[0] != results[1]:
            raise ValueError((where, 'return', [hex(v) for v in results]))
        if pages[0] != pages[1]:
            raise ValueError((where, 'persistent settings page'))
        if traces[0] != traces[1]:
            first = next(((a,b) for a,b in zip(*traces) if a != b), None)
            raise ValueError((where, 'PWM', first, list(map(len,traces))))
        left, right = [cpu.mem_read(RAM+0x2418, 0x7120-0x2418) for cpu in cpus]
        if left != right:
            raise ValueError((where, [(hex(0x2418+i),a,b) for i,(a,b) in enumerate(zip(left,right)) if a!=b][:8]))
        total += 1

    # Both converters, including the hue wrap and zero saturation.
    for hue in range(256):
        for sat in (0,1,127,255,rng.randrange(256)):
            hsv = hue | sat<<8 | rng.randrange(256)<<16
            compare(0x17cc0, (hsv,), True)
            compare(0x1c250, (hsv,), True)
    for flags in ((0,0),(1,0),(0,1),(1,1),(2,2)):
        write(0x537f, bytes(flags))
        for x in (-224,-57,-1,0,1,72,224):
            for y in (-128,-3,-1,0,1,5,127):
                for mask in (0xff00ff,0xffffff):
                    compare(0x1c108, (rng.getrandbits(24)&mask, x&0xffffffff, y&0xffffffff,
                                      rng.randrange(256), rng.randrange(256)), True)

    for i in range(104):
        rgb = tuple(rng.randbytes(3))
        for addr in (0x1589e,0x1589e,0x1d87e):
            write(0x2418+216, b'\0')
            write(0x2418+433, b'\0')
            compare(addr, (i,*rgb))
    for rgb in ((0,0,0),(255,255,255),(37,129,244)):
        compare(0x1d8b8, rgb)

    write(0x36d4, bytes([0])+rng.randbytes(40))
    for row in range(6):
        for col in range(16):
            for press in (1,0):
                compare(0x1d95c,(row,col,press))

    # Initialize newlib's per-thread PRNG state before calling the rain effect.
    write(0x2d84+0x38, pack('<I',RAM+0x7100))
    write(0x7110, pack('<Q', 1))
    write(0x3838, rng.randbytes(84*3))
    for addr in (0x1c258,0x1c3c2,0x1c4c2,0x1c672,0x1c92c,0x1ca6c,0x1cbac,0x1ccc4,0x1d146):
        for k in range(256):
            speed = (0,1,63,64,127,128,191,192,254,255,rng.randrange(256))[k%11]
            value = (0,1,2,5,64,179,180,255,rng.randrange(256))[k%9]
            hue = rng.randrange(256)
            sat = rng.randrange(256) if k%3 else 0
            params = bytes((k%4, (1,2,4,255,0,7,255)[k%7], int(k%17==0)))
            write(0x7000, params)
            write(0x2f99, bytes((hue,sat,value,speed)))
            write(0x2f94, rng.randbytes(2))
            write(0x5380, bytes([(k//4)%2]))
            write(0x5382, rng.randbytes(3))
            write(0x538d, bytes([k%9])+rng.randbytes(3)+bytes([k%6]))
            if addr==0x1d146:
                write(0x3674, rng.randbytes(96))
                write(0x2f92, bytes([(0,1,27,28,255)[k%5]]))
                write(0x2f90, bytes([255//max(1,value)-1 if k%2 else 0]))
            compare(addr, (RAM+0x7000,), True)
    # Run the scheduler across every mode. Substitute a stable clock, observe
    # driver init and flush, and emulate only the final storage transaction.
    from unicorn.riscv_const import UC_RISCV_REG_PC as PC, UC_RISCV_REG_RA as RA
    def boundary(cpu, address, size, trace):
        if address==RAM+0x2066:
            cpu.reg_write(A0, now)
        else:
            arity = {0x15b60:0,0x15e86:0,0x155ca:3,0x1dc5e:0,0x272fe:2}[address]
            trace.append((hex(address), *cpu.reg_read_batch(range(A0,A0+arity))))
            if address in (0x155ca,0x1dc5e,0x272fe):
                return
        cpu.reg_write(PC,cpu.reg_read(RA))

    def storage(cpu, address, size, context):
        page,trace=context
        op,offset,ptr,n=cpu.reg_read_batch(range(A0,A0+4))
        offset-=0x5000
        if not (0<=offset<offset+n<=256):
            raise ValueError(('unexpected settings access',op,offset,n))
        if op==11:
            cpu.mem_write(ptr,bytes(page[offset:offset+n]))
        elif op==9 and n==256:
            page[:]=b'\xff'*n
        elif op==10 and page[offset:offset+n]==b'\xff'*n:
            page[offset:offset+n]=cpu.mem_read(ptr,n)
        else:
            raise ValueError(('storage transaction',op,offset,n))
        trace.append((op,offset,n,bytes(page[offset:offset+n])))
        cpu.reg_write(A0,0)
        cpu.reg_write(PC,cpu.reg_read(RA))

    for cpu,trace,page in zip(cpus,traces,pages):
        for entry in (RAM+0x2066,0x15b60,0x15e86,0x155ca,0x1dc5e,0x272fe):
            cpu.hook_add(UC_HOOK_CODE,boundary,trace,entry,entry)
        cpu.hook_add(UC_HOOK_CODE,storage,(page,trace),RAM+0x14e,RAM+0x14e)
    for value in (0,1,2,3,4,5,93,255):
        initial=bytearray(rng.randbytes(256))
        initial[24]=value
        for page in pages:
            page[:]=initial
        compare(0x1fcac, ())
        expected=initial[:]
        if value<4:
            expected[24:30]=bytes([25,170,255,100,127,255])
        if pages[0]!=expected:
            raise ValueError(('lighting settings',value))
        # The default must persist across a second startup.
        compare(0x1fcac, ())

    for mode in (*range(23),63):
        for iteration in range(12):
            now = rng.getrandbits(32)
            enable = iteration%3+1
            write(0x2fa0, pack('<II',(now-(0,1,5,100,32768,70000)[iteration%6])&0xffffffff,0))
            write(0x2e00, bytes((0,255,0,0 if iteration%3 else mode,enable,0,0,0))+pack('<I',0))
            write(0x2f91, bytes([iteration%2]))
            write(0x2f98, bytes((mode*4+enable,rng.randrange(256),0 if iteration%3 else 255,
                                 (0,1,127,255,200)[iteration%5],(0,1,255,63,191,223,115)[iteration%7],
                                 255 if iteration%3 else 2)))
            write(0x537f,bytes((iteration//2%2,iteration%2)))
            count = (0,1,8,3)[iteration%4]
            history = bytearray([count])+bytearray(rng.randbytes(43))
            for i in range(count):
                led = rng.randrange(84)
                history[1+i],history[9+i] = cpus[0].mem_read(RAM+0x262c+2*led,2)
                history[17+i] = led
                history[25+2*i:27+2*i] = pack('<H',(0,127,255,512,65535)[i%5])
            write(0x36d4,bytes(history))
            for step in range(9):
                try:
                    compare(0x1dc66, ())
                except Exception as error:
                    raise ValueError((mode,iteration,step,now)) from error
                if step==7:
                    now=(now+16)&0xffffffff

    for k in range(128):
        rgb = rng.randbytes(3)
        for addr in (0x1fdb0,0x1fdee,0x1fe34,0x1fe80,0x1fed4,0x1ff20,0x1ff6c,0x1ffd2,0x20026,
                     0x2008a,0x20154,0x20198,0x201da):
            write(0x2f98,bytes((k*2+k%2,))+rng.randbytes(4))
            write(0x2f91,bytes([k]))
            write(0x2e08,pack('<I',3))
            write(0x7000,rgb+rng.randbytes(14))
            if addr==0x1fdb0:
                args=(k,)
            elif addr==0x1fe80:
                args=tuple(rgb)
            elif addr>=0x20154:
                args=(RAM+0x7000,RAM+0x7008)
            else:
                args=()
            compare(addr,args)
    # Continuous mode transitions, periodic keypresses and wraparound.
    # Retain all scheduler and device state across ticks. Check every page.
    now=0xffffff00
    write(0x2f98,bytes((1,145,234,192,225,255)))
    write(0x2fa4,bytes(4))
    for mode in (3,4,6,8,10,11,12,13,14,15,16,19,20,22):
        compare(0x1fdb0,(mode,))
        for step in range(256 if mode==15 else 64):
            if step%23==2:
                compare(0x1d95c,(step%6,step%16,1))
            compare(0x1dc66, ())
            now=(now+4)&0xffffffff
    return total
