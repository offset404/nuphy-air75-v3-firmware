"""Additional read-only simulation of standard USB requests and class state."""
from emulate import *
def setup(c,bm,req,val,idx,length):
 c.mem_write(BUF,pack('<BBHHH',bm,req,val,idx,length)+bytes(56))
 interrupt(c,0xb0)
 n=c.mem_read(USB+0x20,1)[0]
 require(n<=64 and (c.mem_read(USB+0x22,1)[0]&3)==0,'control reply')
 reply=bytes(c.mem_read(BUF,n))
 if not bm&0x80:
  interrupt(c,0x20)
 return reply
def sequence(image):
 c=cpu_init(image)
 # Entire USB setup including the stock string preparation and IRQ-vector enable.
 c.mem_map(0xe000e000,0x1000)
 c.reg_write(UC_RISCV_REG_RA,END)
 run(c,APP+0x166dc,END)
 c.mem_write(USB+6,b'\x01\x00')
 c.reg_write(UC_RISCV_REG_RA,END)
 run(c,APP+0x16cbc,END)
 require(setup(c,0,5,17,0,0)==b'' and c.mem_read(USB+3,1)[0]==17,'SET_ADDRESS')
 print('address transfer OK')
 for i in range(4):
  s=setup(c,0x80,6,0x300+i,0x409 if i else 0,255)
  require(len(s)==s[0] and s[1]==3,'string descriptor')
  print('String',i,s[2:].decode('utf-16le') if i else s.hex())
 require(setup(c,0x80,8,0,0,1)==b'\0','initial GET_CONFIGURATION')
 require(setup(c,0,9,1,0,0)==b'','SET_CONFIGURATION')
 require(setup(c,0x80,8,0,0,1)==b'\1','GET_CONFIGURATION')
 print('configuration read + write in model OK')
 for ix in range(4):
  rate=ix+1
  require(setup(c,0x21,10,rate<<8,ix,0)==b'','SET_IDLE')
  require(setup(c,0xa1,2,0,ix,1)==bytes([rate]),'GET_IDLE')
 print('idle set + read in model OK')
 for p in (1,0,1):
  require(setup(c,0x21,11,p,0,0)==b'','SET_PROTOCOL')
  require(setup(c,0xa1,3,0,0,1)==bytes([p]),'GET_PROTOCOL')
 print('protocol set + read in model OK')
 # EP0 keyboard LED output report (simulated wired mode, no hardware LED).
 gp=c.reg_read(UC_RISCV_REG_GP)
 c.mem_write(gp-0x7cc,bytes([4]))
 for led in (2,1,4,0):
  c.mem_write(BUF,pack('<BBHHH',0x21,9,0x200,0,1))
  interrupt(c,0xb0)
  c.mem_write(BUF,bytes([led]));c.mem_write(USB+8,bytes([1]))
  interrupt(c,0x40)
  require(c.mem_read(gp-0x4e4,1)==bytes([led]),'SET_REPORT cache')
  interrupt(c,0x20)
 print('IF0 LED cache in model OK (wired mode byte supplied)')
if __name__=='__main__':sequence(stock())
