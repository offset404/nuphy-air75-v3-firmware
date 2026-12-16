"""RV32 formatter checks against the reference CPU, including callbacks and ABI."""
from pcmap import code
from collections import Counter
from random import Random
from struct import pack, unpack
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_X0 as X0

RAM = 0x20000000
FMT, BUFFER, TEXT, ARGS = (RAM + x for x in (0x5000, 0x5400, 0x6000, 0x6800))
PUT, IGNORE, CONSOLE, SINK = 0x2b290, 0x2b29c, 0x2b57e, RAM + 0x1f50
VFORMAT, PRINT, SPRINT, VSNPRINT = 0x2be52, 0x2c82c, 0x2c85e, 0x2c88e
MASK = 0xffffffff

def pack_args(values, first):
    """An explicit bytes object denotes a 64-bit argument in the ILP32 ABI."""
    buf = bytearray()
    for value in values:
        if isinstance(value, (bytes, float)):
            if (first + len(buf)) & 7:
                buf.extend(b'\xcd' * 4)
            buf.extend(pack('<d', value) if isinstance(value, float) else value)
        else:
            buf.extend(pack('<I', value & MASK))
    return bytes(buf)

def format_diff(before, after, init, invoke):
    cores = [init(b) for b in (before, after)]
    counts = Counter()
    traces = {c: [] for c in cores}

    def record(cpu, addr, size, _):
        ch, dest, index, limit = cpu.reg_read_batch([X0 + i for i in range(10, 14)])
        # Console scratch is frame-relative, unlike an explicit user destination.
        traces[cpu].append((addr, ch, dest if dest <= BUFFER else 'stack', index, limit))

    for cpu in cores:
        for address in (PUT, IGNORE, CONSOLE, SINK):
            cpu.hook_add(UC_HOOK_CODE, record, begin=address, end=address)

    def compare(category, fmt, values=(), limit=256, addr=VFORMAT, discard=False, shift=0):
        dest = 0 if discard else BUFFER
        first = 4 if addr == PRINT else 8 if addr == SPRINT else ARGS + shift
        raw = pack_args(values, first)
        if addr in (PRINT, SPRINT):
            limit = MASK
            args = [FMT] if addr == PRINT else [dest, FMT]
            args += [int.from_bytes(raw[i:i+4], 'little') for i in range(0, len(raw), 4)]
            if len(args) > 8: raise ValueError('Invalid variadic register fixture')
        else:
            args = [dest, limit, FMT, first]
            if addr == VFORMAT: args.insert(0, PUT)
        results = []
        for c in cores:
            traces[c].clear()
            c.mem_write(FMT, fmt.encode() + b'\0\0')
            c.mem_write(TEXT, b'NuPhy \x81\xf0\x9f\x9a\x80\0')
            c.mem_write(BUFFER-4, b'\xa5' * 520)
            if addr not in (PRINT, SPRINT) and raw: c.mem_write(first, raw)
            n = invoke(c, addr, [code(c,PUT),*args[1:]] if addr==VFORMAT else args, budget=2000000)
            results.append((n, bytes(c.mem_read(BUFFER-4, 520)), tuple(traces[c])))
        if results[0] != results[1]:
            raise ValueError((category, fmt, values, limit, hex(addr),
                              [(n, text[4:4+min(128, n+1)], trace[:4]) for n,text,trace in results]))
        n, data, trace = results[0]
        if data[:4] != b'\xa5' * 4 or data[-4:] != b'\xa5' * 4:
            raise ValueError('Destination guard modified')
        if addr != PRINT:
            if len(trace) != n + 1 or trace[-1][1:] != (0,dest,min(n,limit-1)&MASK,limit):
                raise ValueError(('Invalid final callback', fmt, n, limit, trace[-2:]))
        counts[category] += 1

    for limit in (0,1,2,7,8,9,15,16,31,255):
        for addr in (VFORMAT, VSNPRINT):
            compare('truncate', '%#08x:%s:%d', (0xabc,TEXT,-120), limit, addr)
        compare('count_only','%+d|%*.*s',(-1,-15,5,TEXT),limit,discard=True)
    for fmt, args in [('',()), ('abc%% foo %q',()), ('%4c|%-5c|%c',(0,0xff,0x8a)),
                      ('%s %-16.5s %15.0s %.s',(TEXT,TEXT,TEXT,TEXT)),
                      ('%04x:%s:%02x',(0x7e,TEXT,0x15)),
                      ('%d/%llu/%d',(-42,pack('<Q',2**63+54),10)),
                      ('%g:%.1F',(1.5,-0.375))]:
        for addr in (PRINT,SPRINT): compare('wrappers',fmt,args,addr=addr)
    for word in (0,1,-1,127,-128,256,-32768,0x80000000,0x7fffffff,0xcafe0155):
        for fmt in ('%i %d %+d % d','%u %#x %#o %#b','%hhd %hd %hi %hhu',
                    '%ld %zi %td %lu','%p %#p %+p %.0p',
                    '%#.0X %#08x %03.2d %-8.5d'):
            compare('words',fmt,(word,)*4)
    for value in (0,1,2**31,2**32,2**63-1,2**63,2**64-1,0x123456789abcdeff):
        for shift in (0,4):
            compare('wide','%+lld %llu %jx %#llb %jo',(pack('<Q',value),)*5,shift=shift)
    rng = Random(0x2be52)
    for _ in range(160):
        flags = ''.join(f for f in '0-+ #' if rng.getrandbits(1))
        spec = rng.choice('diouxXbpcs')
        fmt = '%' + flags + '*.*' + spec
        val = TEXT if spec == 's' else rng.getrandbits(32)
        compare('stars',fmt,(rng.randint(-40,40), rng.randint(-4,39),val), rng.randint(0,40))
    for value in (0.0,-0.0,0.125,0.5,1.5,-2.5,2.625,-9.9999,0.0001,0.00009999,
                  1.5e-12,999999.5,1e6,1e9,1e9+1,1.23e99,-3.88e100,1e-102,5e-324,
                  1.7976931348623157e308,float('inf'),float('-inf'),float('nan')):
        for fmt in ('%f','%+.0F','%016.3f','%-12.0e','%E','%g','%.4G','%.14f','%.40f'):
            compare('floating',fmt,(value,))
    # Alternate arbitrary IEEE-754 patterns with values around decimal
    # exponent boundaries. Reuse the seeded generator from the integer tests.
    for i in range(1200):
        flags = ''.join(f for f in '0-+ #' if rng.getrandbits(1))
        spec = rng.choice('efgEFG')
        if i % 2:
            value = unpack('<d',pack('<Q',rng.getrandbits(64)))[0]
        else:
            value = rng.random() * (10**rng.randint(-10,10))
        width, precision = rng.randint(-40,40), rng.randint(0,40)
        compare('floats_random','%'+flags+'*.*'+spec,(width,precision,value),rng.randint(0,64))
    for value in (-float('nan'), float('nan'),-0.,1e-300):
        for fmt in ('%g','%f','%E','%010.3F','%#.40f'):
            compare('float_special_extra',fmt,(value,))
    return dict(counts)
