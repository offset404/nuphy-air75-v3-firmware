"""Differential tests for connection data structures in RAM. No radio emulation."""
from pcmap import code as mapped_pc
from collections import Counter
from random import Random
from struct import pack, pack_into
from port import check

RAM = 0x20000000
LINK = RAM + 0x4000
SLOTS = LINK + 0x300
SOURCE = LINK + 0x500
OUTPUT = LINK + 0x800
DEADLINES = LINK + 0xb00

def link_diff(before, after, init, invoke):
    cpus = [init(before), init(after)]
    rng = Random(751574)
    counts = Counter()
    def put(addr, data):
        for cpu in cpus:
            cpu.mem_write(addr, data)
    def compare(addr, params=(LINK,), result=True):
        returned = [invoke(cpu, addr, params, budget=80000) for cpu in cpus]
        if result: check(returned[0]==returned[1], f'link return {addr:x} {counts[addr]}')
        left, right = [cpu.mem_read(RAM+0x2418,0x7000-0x2418) for cpu in cpus]
        if left != right:
            diff = [(hex(i+RAM+0x2418),a,b) for i,(a,b) in enumerate(zip(left,right)) if a!=b]
            raise ValueError((hex(addr),counts[addr],diff[:8]))
        counts[addr] += 1
        return returned[0]

    # Random maps, single and dual enabled channels, full and empty maps.
    # Also check a separately computed rank among enabled channels.
    for i in range(3200):
        record = bytearray(rng.randbytes(0x200))
        bits = [0,(1<<37)-1,1<<(i%37),1|(1<<36),rng.getrandbits(37)][i%5]
        channels = [j for j in range(37) if bits & (1<<j)]
        pack_into('<Q',record,0x138,bits)
        record[0x12d] = len(channels)
        if i%4: record[0x137],record[0x35] = rng.randrange(37),rng.randrange(5,17)
        put(LINK,bytes(record))
        compare(0x2000184e,result=False)
        candidate = (record[0x137]+record[0x35]) & 255
        if candidate >= 37: candidate -= 37
        expected = candidate
        if candidate < 37:
            if channels and candidate not in channels: expected = channels[candidate % len(channels)]
            check(cpus[1].mem_read(LINK+0x136,2)==bytes((expected,candidate)), 'hop rank')
        compare(0x200018f4,result=False)
        if channels: check(cpus[1].mem_read(LINK+0x136,1)[0] in channels, 'event channel disabled')

    for i in range(2400):
        record = bytearray(rng.randbytes(0x200))
        record[0x4e] = cap = rng.randrange(256)
        record[0x36] = rng.randrange(8)
        pack_into('<I',record,0x110,OUTPUT)
        pack_into('<I',record,0x118,SLOTS if i%19 else 0)
        put(LINK,bytes(record))
        remaining = [0,cap,max(0,cap-1),cap+1,rng.randrange(500),0xffff][i%6]
        put(SLOTS,pack('<IIBBHHH',SLOTS+16 if i&2 else 0,SOURCE,i%3,
                       rng.randrange(128) | ((i&1)<<7),0x100,remaining,0xbeef))
        put(SOURCE,rng.randbytes(0x500))
        put(RAM+0x6bfa,bytes([rng.randrange(9)]))
        check(compare(0x20001574)==int(i%19==0), 'fragment status')
        if cap and cap < remaining < 500 and i%19 and i%7==0:
            while remaining > cap:
                remaining -= cap
                compare(0x20001574)

    for i in range(1800):
        record = bytearray(rng.randbytes(0x200))
        record[0x16] = [0,1,29,30,31,32,95,254,255,rng.randrange(256)][i%10]
        head = SLOTS+0x100 if i&1 else 0
        pack_into('<II',record,0x120,head,head)
        put(LINK,bytes(record))
        put(SOURCE,rng.randbytes(0x500))
        put(RAM+0x6dfc,pack('<I',SOURCE))
        put(RAM+0x339c,pack('<I',int(i%11==0)))
        put(RAM+0x6f50,pack('<I',SLOTS))
        put(RAM+0x6bf7,bytes([rng.randrange(8)]))
        put(RAM+0x6eb0,pack('<H',0xffff if i%3==0 else 0))
        slots = bytearray(rng.randbytes(0x180))
        for j in range(8):
            pack_into('<I',slots,j*16+4,OUTPUT)
            pack_into('<H',slots,j*16+10,[0xff52,0xffff,23,42,0x110][rng.randrange(5)])
        put(SLOTS,bytes(slots))
        compare(0x4e91a,([23,42,0xff52,0xffff,255][i%5],))
        compare(0x200016a0)

    # Clock callback goes to the actual RAM double-sample routine.
    for c in cpus:c.mem_write(RAM+0x3224,pack('<I',mapped_pc(c,RAM+0x8f6)))
    put(RAM+0x6f40,pack('<I',DEADLINES))
    verdicts = Counter()
    for i in range(3200):
        record = bytearray(rng.randbytes(0x200))
        record[0x18] = i%3
        record[0x19] = int(i%31==0)
        record[0x12] = i&1
        record[0x36] = rng.randrange(6)
        if i%17==0:
            pack_into('<H',record,0x1c6,0)
            pack_into('<H',record,0x1ca,0)
        put(LINK,bytes(record))
        put(RAM+0x6bfb,bytes([rng.randrange(8)]))
        put(RAM+0x6c01,bytes([rng.randrange(256)]))
        put(RAM+0x6c70,pack('<H',[0,32768,65535,rng.randrange(65536)][i%4]))
        now = rng.getrandbits(32)
        put(0x40001038,pack('<I',now))
        for j in range(3):
            slot = DEADLINES + j*0x100
            put(slot,pack('<I',slot+0x100 if j<2 else 0))
            put(slot+0x90,pack('<I',(now+rng.randint(-250,12000)) & 0xffffffff))
        verdicts[compare(0x2000177c)] += 1
    check(set(verdicts)=={0,1}, 'Need both event scheduling outcomes')
    print('PASS link', {hex(k):n for k,n in counts.items()}, 'schedule',dict(verdicts),flush=True)
