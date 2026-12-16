"""Read-only NuPhy Air75 V3 ANSI 1.0.23.6 offline USB control-transfer model.
Unicorn 2.1.4. No device, wireless, bootloader, flash or bus timing access.
Only accepts the hash-checked stock application.
"""
from pcmap import code
from pathlib import Path
import hashlib
BASE="d2b39152a6bd02804044e9fef2bc400b9cfa7b7b7156bae048f76bf6c4fd4a66"
def sha(data):return hashlib.sha256(data).hexdigest()
def require(ok,why):
 if not ok:raise ValueError(why)
def stock():return (Path(__file__).resolve().parents[1]/"build/reference.bin").read_bytes()
from struct import pack,unpack
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32
from unicorn.riscv_const import UC_RISCV_REG_RA,UC_RISCV_REG_SP,UC_RISCV_REG_GP,UC_RISCV_REG_PC,UC_RISCV_REG_A0,UC_RISCV_REG_A1,UC_RISCV_REG_A2
APP,RAM,USB=0x13000,0x20000000,0x40008000
END=APP+0x47e00
BUF=RAM+0x53ac
CFG=0x44ae8
def run(c,start,end):
 try:
  c.emu_start(code(c,start),code(c,end),timeout=1000000,count=80000)
 except Exception:
  print('PC at error',hex(c.reg_read(UC_RISCV_REG_PC)));raise
 require(c.reg_read(UC_RISCV_REG_PC)==code(c,end),'Unexpected emulation stop')
def cpu_init(image):
 require(sha(image)==BASE,'unexpected image')
 c=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
 c.mem_map(APP,0x48000);c.mem_write(APP,image)
 c.mem_map(RAM,0x8000);c.mem_map(USB,0x1000);c.mem_map(0x40001000,0x1000)
 run(c,APP,APP+0x2496)
 gp=c.reg_read(UC_RISCV_REG_GP)
 require(gp==RAM+0x35e8 and c.reg_read(UC_RISCV_REG_SP)==RAM+0x8000,'startup')
 require(c.mem_read(RAM,0x2414)==image[4:0x2418],'RAM code')
 run(c,APP+0x16776,APP+0x167aa)
 bufptr=unpack('<4I',c.mem_read(gp-0x634,16))
 require(bufptr==(BUF, RAM+0x546c, RAM+0x54ec, RAM+0x556c),'DMA buffers')
 require([int.from_bytes(c.mem_read(USB+p,2),'little') for p in (0x10,0x14,0x18,0x1c)]==[v-RAM for v in bufptr],'DMA regs')
 return c
def interrupt(c,token):
 c.mem_write(USB+6,bytes([2,token]))
 c.reg_write(UC_RISCV_REG_RA,END)
 run(c,APP+0x16cbc,END)
def transfer(c,typ,idx,length):
 setup=pack('<BBHHH',0x81 if typ in (0x21,0x22) else 0x80,6,typ<<8,idx,length)
 c.mem_write(BUF,setup+bytes(56))
 out=b'';sizes=[]
 for token in (0xb0,0x20,0x20,0x20):
  interrupt(c,token)
  size=c.mem_read(USB+0x20,1)[0]
  require(size<=64 and c.mem_read(USB+0x22,1)[0]&3==0,'EP0 not ready')
  out+=bytes(c.mem_read(BUF,size));sizes.append(size)
  if len(out)>=length or size<64:break
 return out,sizes
def test(image):
 c=cpu_init(image)
 tests=[(1,0,0x44b64,18),(2,0,CFG,123),
  (34,0,0x44a6c,62),(34,1,0x44aac,57),(34,2,0x449f0,123),(34,3,0x44ba0,34),
  (33,0,CFG+18,9),(33,1,CFG+43,9),(33,2,CFG+75,9),(33,3,CFG+100,9)]
 count=0
 for typ,idx,offset,n in tests:
  for length in sorted({1,8,9,18,32,63,64,65,100,122,123,128,255,n}):
   out,packets=transfer(c,typ,idx,length)
   expected=image[offset:offset+min(length,n)]
   require(out==expected,f'GET_DESCRIPTOR {typ} index {idx} length {length}, {packets} {out.hex()} vs {expected.hex()}')
   count+=1
   if length==n:print('Descriptor',hex(typ),'index',idx,hex(offset),packets)
 print('GET_DESCRIPTOR model:',count,'tests passed')
 return c
