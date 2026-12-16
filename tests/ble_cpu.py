"""Exercise BLE table *read* callbacks on the factory reference.
Requires Unicorn 2.1.4, the same optional package as tests/cpu_tests.py.
Only the emulated CPU, RAM and flash mapping are used, no Bluetooth.
"""
from struct import unpack, pack
from emulate import (cpu_init, stock, run, require, RAM, END,
                     UC_RISCV_REG_RA, UC_RISCV_REG_GP, UC_RISCV_REG_SP)
from emulate import UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2
UC_RISCV_REG_A3, UC_RISCV_REG_A4, UC_RISCV_REG_A5 = [UC_RISCV_REG_A0+i for i in (3,4,5)]

ARGS = (UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2,
        UC_RISCV_REG_A3, UC_RISCV_REG_A4, UC_RISCV_REG_A5)
OUT = RAM + 0x7200
LENGTH = OUT - 4
FILL = 0xa5


def test():
    image = stock()
    c = cpu_init(image)
    sp = c.reg_read(UC_RISCV_REG_SP)
    gp = c.reg_read(UC_RISCV_REG_GP)
    require(getattr(c,'raw_read',c.mem_read)(RAM+0x2418,0xac8)==image[0x46774:], 'Initializers moved')
    print('Confirmed startup copied all 2760 bytes, including BLE attribute tables')

    def check(base, count, row, offset, limit, expected, rc=0):
        attr = base + row*16
        reader, = unpack('<I', c.mem_read(base + count*16, 4))
        args = (0, attr, OUT, LENGTH, offset, limit)
        c.mem_write(LENGTH, bytes([FILL])*264)
        for reg, arg in zip(ARGS,args):
            c.reg_write(reg,arg)
        c.reg_write(UC_RISCV_REG_RA,END)
        run(c,reader,END)
        require(c.reg_read(UC_RISCV_REG_SP)==sp and c.reg_read(UC_RISCV_REG_GP)==gp,
                'ABI register changed')
        require(c.reg_read(UC_RISCV_REG_A0)==rc, f'Status: {reader:x}/{row}/{offset}')
        if not rc:
            size, = unpack('<H',c.mem_read(LENGTH,2))
            require(size==len(expected),f'Length: {reader:x}/{row}/{offset}')
        require(c.mem_read(OUT,260)==expected+bytes([FILL])*(260-len(expected)),
                f'Value: {reader:x}/{row}/{offset}')

    battery = RAM+0x27a4
    check(battery,5,2,0,8,bytes([100]))
    check(battery,5,4,0,8,bytes([9,1]))
    check(battery,5,2,1,8,b'',11)
    print('Battery level, report reference and invalid offset passed')

    info = RAM+0x2800
    values = [bytes(8), b'Model Number', b'Serial Number', b'Firmware Revision',
              b'Hardware Revision', b'Software Revision', b'Nuphy',
              b'\xfe\x00experimental', b'\x01\xd7\x07\x00\x00\x10\x01']
    total = 0
    for row, value in enumerate(values, start=1):
        for offset in range(len(value)+1):
            for limit in (1,5,24):
                check(info,19,2*row,offset,limit,value[offset:offset+limit],
                      7 if offset==len(value) else 0)
                total += 1
    print(total,'Device Information reads passed, including offset and truncation checks')

    hid = RAM+0x2974
    direct = {3:b'\x11\x01\x00\x01', 7:b'\x01', 10:b'\x19\x2a',
              14:b'\x06\x01', 17:b'\x06\x02', 25:b'\x0b\x03', 29:b'\x01\x01',
              33:b'\x04\x01', 37:b'\x03\x01', 41:b'\x02\x01'}
    for row,value in direct.items():
        check(hid,42,row,0,10,value)
    print(len(direct),'HID metadata and report-reference reads passed')
    expected = image[0x45378:0x45378+249]
    total = 0
    for offset in range(len(expected)+1):
        for limit in (1,20,64,249):
            check(hid,42,9,offset,limit,expected[offset:offset+limit],
                  7 if offset==len(expected) else 0)
            total += 1
    print(total,'BLE HID Report Map reads passed, all 249 offsets plus end offset')


if __name__=='__main__':
    test()
