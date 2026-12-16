"""Independent reset expectations and bounded buffer tests on RV32."""
from pcmap import code
import random
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0, UC_RISCV_REG_PC as PC
from emulate import APP, RAM
from port import check

def csr_writes(cpu):
    # Step arithmetic normally. Observe each write instead of assuming the
    # emulator implements the vendor CSRs, interrupt mode or privilege return.
    writes = []
    for _ in range(32):
        pc = cpu.reg_read(PC)
        insn = int.from_bytes(cpu.mem_read(pc, 4), 'little')
        if insn == 0x30200073:  # mret
            return writes
        if insn & 0x7fff == 0x1073:  # csrrw zero, csr, rs1
            writes.append((insn >> 20, cpu.reg_read(X0 + ((insn >> 15) & 31))))
            cpu.reg_write(PC, pc + 4)
        else:
            cpu.emu_start(pc, 0, count=1)
    raise ValueError('No mret in reset handler')

def boot_diff(before, after):
    rng = random.Random(13000)
    for seed in [bytes([0xa5]) * 32768, bytes([0xff]) * 32768,
                 rng.randbytes(32768), rng.randbytes(32768)]:
        for image in (before, after):
            cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
            cpu.mem_map(APP, 0x48000)
            cpu.mem_write(APP, image)
            cpu.mem_map(RAM, len(seed))
            cpu.mem_write(RAM, seed)
            cpu.emu_start(APP, 0x15496, count=80000)
            check(cpu.reg_read(PC) == 0x15496, 'Reset stalled')
            expected = bytearray(seed)
            expected[:0x2414] = image[4:0x2418]
            expected[0x2418:0x2ee0] = image[0x46774:0x4723c]
            expected[0x2ee0:0x6fd4] = bytes(0x40f4)
            check(cpu.mem_read(RAM, len(seed)) == expected, 'Unexpected reset RAM')
            check(cpu.reg_read(X0+2) == RAM+0x8000 and cpu.reg_read(X0+3) == RAM+0x35e8, 'SP or GP')
            check(csr_writes(cpu) == [(0xbc0,31), (0x804,3), (0x300,0x1888),
                                      (0x305,RAM+3), (0x341,code(cpu,0x20fc2))], 'CSR sequence')
    print('PASS reset: 4 RAM patterns per image, all 32768 bytes, SP, GP and 5 CSR operands through mret', flush=True)

def fill_diff(before, after, init, invoke):
    pair = (init(before), init(after))
    rng = random.Random(154)
    count = 0
    base = RAM + 0x4000
    for low in range(16):
        for length in [*range(35), 47, 48, 49, 63, 64, 65, 255, 256, 257, 1025, 4096]:
            for value in [0, 255, 0x100, 0x12345678, 0xffffffff]:
                start = 16 + low
                seed = rng.randbytes(length + 48)
                expected = bytearray(seed)
                expected[start:start+length] = bytes([value & 255]) * length
                for cpu in pair:
                    cpu.mem_write(base, seed)
                    check(invoke(cpu, 0x154ce, (base+start, value, length)) == base+start, 'memset return')
                    check(cpu.mem_read(base, len(seed)) == expected, 'memset bytes or guards')
                count += 1
    print('PASS memset:', count, 'cases, including 16 alignments and guards', flush=True)
