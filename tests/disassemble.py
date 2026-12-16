"""Decode the factory reference for independent verification only."""
from pathlib import Path
import re
import subprocess
import tempfile

dest=Path(__file__).resolve().parents[1]/'build'

def disassemble(prefix):
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        obj=Path(tmp)/'rv32.o'
        # The assembler records rv32 attributes, otherwise binutils may decode RV64.
        subprocess.run([prefix+'gcc','-march=rv32imc_zicsr_zifencei','-mabi=ilp32','-c','-x','assembler','-','-o',obj],input=b'.text\n.incbin "reference.bin"\n',cwd=dest,check=True)
        return disasm(prefix,obj)
def disasm(prefix,obj):
    result={}
    for start,end,base in [(0,4,0x13000),(0x94,0x2416,0x1ffffffc),(0x2418,0x42172,0x13000)]:
        text=subprocess.check_output([prefix+'objdump','-D','-j','.text','-M','no-aliases,numeric','-z','--adjust-vma='+hex(base),'--start-address='+hex(start+base),'--stop-address='+hex(end+base),obj],cwd=dest,text=True)
        cursor=start+base
        for line in text.splitlines():
            m=re.match(r'^\s*([0-9a-f]+):\s+([0-9a-f]+)\s+([.\w]+)\s*([^<#]*)',line)
            if not m:continue
            a=int(m[1],16);n=len(m[2])//2
            if a!=cursor:raise ValueError('Skipped address 0x%x'%cursor)
            op,args=m[3],m[4].strip()
            # GNU binary mode can render direct targets as 0x... .
            if op in ('jal','c.j','c.jal','beq','bne','blt','bge','bltu','bgeu','c.bnez','c.beqz'):
                words=args.split(',');words[-1]=format(int(words[-1],16),'x');args=','.join(words)
            result[a]=(n,op,args)
            cursor+=n
        if cursor!=base+end:raise ValueError('Incomplete disassembly')
    return result
