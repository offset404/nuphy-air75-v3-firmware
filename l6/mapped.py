"""Adapter for the historical harness. The PC arguments of single-address
hooks are stock identities. Resumes and instruction scans use raw PCs."""
import sys,json,csv,subprocess
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root/'readable'),str(root/'tests'),str(root)]
import lab_checks as lab,port,build
from unicorn import Uc,UC_HOOK_CODE
from pcmap import code,Runtime
from build import check,sha

def install(name='develop',record_run=False):
    import pcmap,struct
    from unicorn.riscv_const import UC_RISCV_REG_X0 as X0
    pcmap.separate=True
    d=root/'build'/name
    image=(d/'lab-image.bin').read_bytes()
    status=json.loads((d/'status.json').read_text())
    check(status['complete'] and sha(image)==status['result'] and sha((d/'firmware.elf').read_bytes())==status['elf_sha256'],'stale link')
    sym={}
    for line in subprocess.check_output([build.toolchain()+'readelf','-Ws',d/'firmware.elf'],text=True).splitlines():
        f=line.split()
        if len(f)==8 and f[3:5]==['FUNC','GLOBAL']:sym[f[7]]=(int(f[1],16),int(f[2]))
    ids=json.loads((root/'readable/entries.json').read_text())
    link={int(v,16):sym[k][0] for k,v in ids.items()}
    extent={int(v,16):sym[k][1] for k,v in ids.items()}
    reverse={v:k for k,v in link.items()}
    check(len(reverse)==len(ids)==1643,'invalid function identities')
    with (d/'symbols.tsv').open() as f:
        rows=list(csv.DictReader(f,delimiter='\t'))
        check(len(rows)==len(ids) and {r['symbol'] for r in rows}==set(ids),'symbol list')
        for r in rows:
            k=r['symbol'];a=int(r['stock'],16)
            check(int(ids[k],16)==a and sym[k]==(int(r['runtime'],16),int(r['size'])),'stale symbol '+k)
    slots=set()
    with (d/'pointers.tsv').open() as f:
        for r in csv.DictReader(f,delimiter='\t'):
            i=int(r['offset'],16)
            v=link[int(r['stock'],16)]
            check(i not in slots and int(ids[r['symbol']],16)==int(r['stock'],16)
                  and int(r['runtime'],16)==v==int.from_bytes(image[i:i+4],'little'),'wrong callback '+r['symbol'])
            slots.add(i)
    check(len(slots)==176,'incomplete pointers')
    # Only normalize a typed field or argument with a listed function identity.
    fields={};abi={}
    with (root/'l6/callback-fields.tsv').open() as f:
        for r in csv.DictReader(f,delimiter='\t'):
            a,k,b=int(r['field_or_api'],16),int(r['argument']),int(ids[r['symbol']],16)
            target=fields if k==-1 else abi.setdefault(a,{})
            target.setdefault(a if k==-1 else k,{})[link[b]]=b
    ordered=sorted(fields)
    from bisect import bisect_left
    seen=set()
    import atexit
    def record():
        (d/'canonical.tsv').write_text('field_or_api\targument\tsymbol\n'+''.join(f'{a:08x}\t{k}\t{labels[b]}\n' for a,k,b in sorted(seen)))
    labels={int(v,16):k for k,v in ids.items()}
    if record_run:atexit.register(record)
    mr,rr=Uc.mem_read,Uc.reg_read
    def read(self,a,n):
        raw=mr(self,a,n)
        if not hasattr(self,'linked') or n<4 or a>ordered[-1] or a+n<=ordered[0] or (a==0x20000000 and n==32768):return raw
        for k in range(bisect_left(ordered,a),bisect_left(ordered,a+n-3)):
            addr=ordered[k]
            v=struct.unpack_from('<I',raw,addr-a)[0]
            if v in fields[addr]:
                seen.add((addr,-1,reverse[v]))
                struct.pack_into('<I',raw,addr-a,reverse[v])
        return raw
    # Only callback parameters of these APIs are code addresses.
    def reg(self,r):
        v=rr(self,r)
        if v in getattr(self,'pointer_args',{}).get(r-X0-10,{}):
            seen.add((self.api,r-X0-10,reverse[v]))
            return reverse[v]
        return v
    rb=Uc.reg_read_batch
    def regs(self,ids):
        if getattr(self,'pointer_args',()):return tuple(reg(self,r) for r in ids)
        return rb(self,ids)
    Uc.mem_read,Uc.reg_read,Uc.reg_read_batch=read,reg,regs
    Uc.raw_read=mr
    mw,hook=Uc.mem_write,Uc.hook_add
    def mem(self,a,b):
        if a==0x13000 and len(b)==build.SIZE:
            # Valid compressed RETs allow Unicorn to dispatch a pre-instruction
            # callback even when the surrounding fixture page contains zeros.
            mw(self,0x5ab00,b'\x82\x80'*64)
            if b==image:self.linked,self.original,self.extent=link,reverse,extent
            else:check(sha(b)==build.DIGEST,'unmatched image')
        return mw(self,a,b)
    def install_hook(self,htype,callback,user_data=None,begin=1,end=0,*args):
        if htype==UC_HOOK_CODE and hasattr(self,'linked'):
            check(begin==end and begin>0,'unexpected code hook range')
            loc=code(self,begin)
            def wrapped(c,pc,n,data):
                check(pc==loc,f'hook at {pc:#x} expected {loc:#x}')
                c.api=begin
                c.pointer_args=abi.get(begin,{})
                try:return callback(c,begin,n,data)
                finally:c.pointer_args={}
            return hook(self,htype,wrapped,user_data,loc,loc,*args)
        return hook(self,htype,callback,user_data,begin,end,*args)
    Uc.mem_write,Uc.hook_add=mem,install_hook
    port.load=lambda:image
    return lab.em.stock(),image
if __name__=='__main__':
    install(sys.argv[1] if len(sys.argv)>1 else 'develop')
    lab.main()
