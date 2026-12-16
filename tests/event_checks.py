"""Compare controller notification payloads and destinations on two RV32 images.

The allocator and send routine are observation points. A deterministic buffer
stands in for the heap. The firmware's own copy routine runs unmodified.
"""
from pcmap import code
from random import Random
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC

APP, RAM, END = 0x13000, 0x20000000, 0x5ae00
SOURCE, PACKET = RAM + 0x7000, RAM + 0x7200
ALLOC, SEND = 0x31d8c, 0x31e3a
# b and h are narrow unsigned values, p is a byte pointer, n a payload size.
SIGNATURES = {
    0x3efe4: 'bhhhh', 0x3f044: 'bhp', 0x3f0aa: 'hph',
    0x3f10e: 'hhhhh', 0x3f1b0: 'hhhhh', 0x3f338: 'bhbb',
    0x3f390: 'p', 0x3f4a6: 'bbhb', 0x3f4fe: 'bbp',
    0x3f5b2: 'bhb', 0x3f5fa: 'bhb', 0x3f64a: 'bhbhh',
    0x3f6a4: 'hnp', 0x3f706: 'bh', 0x3f78c: 'bh',
}

def event_diff(before, after):
    def machine(image):
        c = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        c.mem_map(APP, 0x48000)
        c.mem_write(APP, image)
        c.mem_map(RAM, 0x8000)
        c.mem_write(RAM, image[4:0x2418])
        c.mem_write(RAM + 0x6dd8, bytes((11, 0, 0, 17)))
        return c

    def run(cpu, addr, args, src, seed):
        cpu.mem_write(SOURCE, src)
        cpu.mem_write(PACKET - 8, seed)
        cpu.reg_write_batch([(X0 + 1, END), (X0 + 2, RAM + 0x8000),
                             (X0 + 3, RAM + 0x35e8)] +
                            [(X0 + 10 + i, v) for i, v in enumerate(args)])
        cpu.emu_start(code(cpu,addr), code(cpu,ALLOC), count=1000)
        if cpu.reg_read(PC) != code(cpu,ALLOC):
            raise ValueError(f'Expected allocation in {addr:#x}')
        calls = [('allocate', cpu.reg_read(X0 + 10))]
        cpu.reg_write(X0 + 10, PACKET if success else 0)
        stop = code(cpu,SEND) if success else END
        cpu.emu_start(cpu.reg_read(X0 + 1), stop, count=40000)
        if success:
            calls.append(('send', cpu.reg_read(X0 + 10), cpu.reg_read(X0 + 11)))
        if (cpu.reg_read(PC) != stop or cpu.reg_read(X0 + 1) != END
                or cpu.reg_read(X0 + 2) != RAM + 0x8000
                or cpu.reg_read(X0 + 3) != RAM + 0x35e8):
            raise ValueError(f'Controller notification {addr:#x} did not return cleanly')
        return tuple(calls), bytes(cpu.mem_read(PACKET - 8, len(seed)))

    ref, new = machine(before), machine(after)
    rng = Random(0x753)
    total = 0
    for addr, sig in SIGNATURES.items():
        for i in range(40):
            def value(t):
                if t == 'p':
                    return SOURCE
                bits = 16 if t == 'h' else 8
                if i < 4:
                    return (0, 1, (1 << bits) - 1, 1 << (bits - 1))[i]
                return rng.getrandbits(bits)
            args = [value(t) for t in sig]
            src = bytes(rng.getrandbits(8) for _ in range(256))
            seed = bytes(rng.getrandbits(8) for _ in range(288))
            for success in (False, True):
                a = run(ref, addr, args, src, seed)
                b = run(new, addr, args, src, seed)
                if a != b:
                    raise ValueError(f'Event mismatch at {addr:#x} case {i} allocation {success}, {a[0]} vs {b[0]}')
                total += 1
    return total
