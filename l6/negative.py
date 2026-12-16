"""Fail closed on mixed products, numeric lookalikes and interior PCs."""
from pathlib import Path
import tempfile,shutil
import mapped
from build import check
from pcmap import code
from struct import pack
def reject(f,expected):
    try:f()
    except ValueError as e:
        if expected not in str(e):raise
        print('PASS rejected',e)
    else:raise AssertionError('accepted '+expected)
def main():
    build=mapped.root/'build'
    with tempfile.TemporaryDirectory(dir=build) as temp:
        temp=Path(temp)
        for k,expected in [('lab-image.bin','stale link'),('firmware.elf','stale link'),
                           ('symbols.tsv','stale symbol'),('pointers.tsv','wrong callback')]:
            for f in ('lab-image.bin','firmware.elf','symbols.tsv','pointers.tsv','status.json'):
                shutil.copy2(build/('growth' if k==f else 'develop')/f,temp/f)
            reject(lambda:mapped.install(temp),expected)
    a,b=mapped.install()
    c=mapped.lab.init(b)
    reject(lambda:code(c,0x20000910),'unmapped code identity')
    # Same number outside any declared pointer and at a different callback
    # slot must survive intact. The actual pointer is untouched in CPU RAM.
    value=pack('<I',code(c,0x20e46))
    for a in (0x20005000,0x20006c0c,0x20006c08):
        c.mem_write(a,value)
        check(c.raw_read(a,4)==value,'real memory mutated')
        check(c.mem_read(a,4)==(pack('<I',0x20e46) if a==0x20006c08 else value),'numeric collision')
    print('PASS payload / wrong field / correct field')
if __name__=='__main__':main()
