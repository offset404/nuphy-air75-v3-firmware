"""Paired RV32 coverage, using the actual function extent of each ELF."""
import csv,sys,subprocess,ctypes as C,json,collections,os
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root/'readable'),str(root/'tests'),str(root)]
import lab_checks as lab,port,build,fixed
from unicorn import Uc,UC_HOOK_CODE
from unicorn.unicorn_py3.unicorn import uclib
from unicorn.riscv_const import UC_RISCV_REG_PC as PC
check=build.check
out=root/'build'
class Cell(C.Structure):
    _fields_=[(n,C.c_uint64) for n in ('steps','fall','jump','skipped','uncertain')]+[('width',C.c_uint32),('target',C.c_uint32)]
class Trace(C.Structure):
    _fields_=[('cells',C.POINTER(Cell)),('pending',C.c_uint32),('error',C.c_uint32)]
def idx(pc):
    return (pc-0x13000)//2 if pc<0x20000000 else 0x24000+(pc-0x20000000)//2
def sx(x,n): return x-(1<<n) if x>>(n-1) else x
def target(pc,w,v):
    if w==4 and v&127==99:
        return pc+sx(((v>>31)<<12)|((v>>7&1)<<11)|((v>>25&63)<<5)|(v>>7&30),13)
    if w==2 and v&0xc003==0xc001:
        return pc+sx(((v>>12&1)<<8)|((v>>5&3)<<6)|((v>>2&1)<<5)|((v>>10&3)<<3)|((v>>2)&6),9)
    return 0
def tsv(path,header,rows):
    with path.open('w',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n')
        w.writerow(header.split()); w.writerows(rows)
def functions(folder):
    if not folder:
        for i,n,s,m,k in fixed.inventory(port.HERE):
            if k=='NEW':yield fixed.region(i,n)[1],n,s
    else:
        symbols=subprocess.check_output([build.toolchain()+'readelf','-Ws',folder/'firmware.elf'],text=True)
        for line in symbols.splitlines():
            f=line.split()
            if len(f)==8 and f[3]=='FUNC' and int(f[2]):yield int(f[1],16),int(f[2]),f[7]
class Image:
    def __init__(self,label,folder):
        self.label=label
        self.raw=(folder/'lab-image.bin' if folder else out/'reference.bin').read_bytes()
        self.sha=build.sha(self.raw)
        self.cells=(Cell*0x28000)()
        self.owners={}
        self.entry={}
        self.calls=collections.Counter()
        self.spans=sorted(functions(folder))
        for a,n,s in self.spans:
            self.entry[a]=s
            pc=a
            while pc<a+n:
                i=port.offset(pc); w=4 if self.raw[i]&3==3 else 2
                v=int.from_bytes(self.raw[i:i+w],'little')
                c=self.cells[idx(pc)]
                check(not c.width and v!=0,f'{s} bad opcode or overlap {pc:x}')
                c.width=w;c.target=target(pc,w,v)
                self.owners[pc]=(s,v)
                pc+=w
            check(pc==a+n,s)
        for pc in self.owners:
            c=self.cells[idx(pc)]
            if c.target:check(c.target in self.owners and c.target!=pc+c.width,hex(pc))
        if not folder:check(len(self.owners)==89841 and self.sha==build.DIGEST,'stock inventory')
    def report(self,d):
        rows=[];branches=[];func=[];skips=[]
        for a,n,s in self.spans:
            pc=a;hit=total=b=both=0
            while pc<a+n:
                c=self.cells[idx(pc)]
                rows.append((f'{pc:08x}',s,c.width,f'{self.owners[pc][1]:0{c.width*2}x}',c.steps,c.skipped,c.uncertain))
                total+=1;hit+=bool(c.steps)
                if c.target:
                    b+=1;both+=bool(c.fall and c.jump)
                    check(c.jump+c.fall==c.steps,'branch counts')
                    missing='both' if not c.steps else 'taken' if not c.jump else 'fall' if not c.fall else ''
                    branches.append((f'{pc:08x}',s,f'{c.target:08x}',f'{pc+c.width:08x}',c.jump,c.fall,missing))
                pc+=c.width
            e=self.cells[idx(a)]
            func.append((f'{a:08x}',s,self.calls[a],e.steps,e.skipped,hit,total,both,b))
        for i,c in enumerate(self.cells):
            if c.skipped or c.uncertain:
                pc=0x13000+2*i if i<0x24000 else 0x20000000+2*(i-0x24000)
                skips.append((f'{pc:08x}',self.entry.get(pc,'-'),c.skipped,c.steps,c.uncertain))
        def write(name,header,items):tsv(d/(self.label+'-'+name+'.tsv'),header,items)
        write('instructions','pc owner bytes encoding executed intercepted incomplete',rows)
        write('functions','pc symbol start_requests first_executed first_intercepted hit instructions both branches',func)
        write('intercepts','pc entry intercepted executed incomplete',skips)
        head='pc owner target next taken fall missing'
        write('branches',head,branches);write('missing',head,[r for r in branches if r[-1]])
        return dict(sha256=self.sha,instructions=len(rows),covered=sum(bool(r[4]) for r in rows),
            events=sum(r[4] for r in rows),branches=len(branches),both=sum(not r[-1] for r in branches),
            one=sum(r[-1] in ('fall','taken') for r in branches),neither=sum(r[-1]=='both' for r in branches),
            entries=len(func),entered=sum(bool(r[3]) for r in func),intercepted=sum(r[2] for r in skips),incomplete=sum(r[4] for r in skips))
def install(images):
    lib=out/('probe-%d.dylib'%os.getpid())
    subprocess.run(['cc','-std=c11','-O3','-shared',root/'l6/observe.c','-o',lib],check=True)
    native=C.CDLL(str(lib));lib.unlink()
    native.sample.restype=native.successor.restype=native.cancel.restype=native.incomplete.restype=None
    bysha={im.sha:im for im in images}
    mw,run,wr,batch,stop=Uc.mem_write,Uc.emu_start,Uc.reg_write,Uc.reg_write_batch,Uc.emu_stop
    def mem(self,a,data):
        # boot_checks seeds all of uninitialized SRAM before executing reset.
        if a==0x20000000 and len(data)==32768 and not hasattr(self,'started'):
            self.seeded=True
        elif hasattr(self,'ledger') and len(data):
            for lo,hi in ((0x13000,0x13004),(0x15418,0x55172),(0x20000090,0x20002412)):
                x,y=max(lo,a),min(hi,a+len(data))
                if x<y:
                    i=port.offset(x)
                    check(data[x-a:y-a]==self.ledger.raw[i:i+y-x],f'fixture changed code {a:#x}, length {len(data)}')
        if a==0x13000 and len(data)==build.SIZE:
            im=bysha[build.sha(data)]
            self.ledger=im
            self.trace=Trace(im.cells,0,0)
            h=C.c_size_t()
            check(not uclib.uc_hook_add(self._uch,C.byref(h),UC_HOOK_CODE,native.sample,C.byref(self.trace),1,0),'trace install')
        return mw(self,a,data)
    def emulate(self,begin,until,timeout=0,count=0):
        if getattr(self,'seeded',False):
            check((begin,until)==(0x13000,0x15496),'reset seed used as code')
            self.seeded=False
        self.started=True
        self.ledger.calls[begin]+=1
        t=self.trace
        check(not t.pending,'pending pc')
        try:run(self,begin,until,timeout,count)
        except BaseException:
            native.incomplete(C.byref(t))
            check(not t.error,f"bad PC before exception {t.error:#x}")
            raise
        if t.pending:
            pc=self.reg_read(PC)
            if pc==until or count==1:native.successor(C.byref(t),pc)
            else:native.incomplete(C.byref(t))
        if t.error:raise ValueError(f'{self.ledger.label}: unexpected executed PC / edge at {t.error:#x}')
    def write(self,r,v):
        if r==PC:native.cancel(C.byref(self.trace))
        return wr(self,r,v)
    def many(self,pairs):
        pairs=list(pairs)
        if any(r==PC for r,v in pairs):native.cancel(C.byref(self.trace))
        return batch(self,pairs)
    def halt(self):
        native.cancel(C.byref(self.trace));return stop(self)
    Uc.mem_write,Uc.emu_start,Uc.reg_write,Uc.reg_write_batch,Uc.emu_stop=mem,emulate,write,many,halt
def main():
    name=sys.argv[1] if len(sys.argv)>1 else 'readable'
    d=out/('coverage-'+name);d.mkdir(exist_ok=True)
    folder=out/('standalone' if name=='readable' else name)
    stock=Image('stock',None);new=Image(name,folder)
    print('inventory',len(stock.owners),len(new.owners),flush=True)
    check(json.loads((folder/'status.json').read_text())['result']==new.sha,'wrong target')
    install([stock,new])
    if name!='readable':
        import mapped
        mapped.install(name,record_run=True)
    lab.main()
    def save(stage):
        folder=d/stage;folder.mkdir(exist_ok=True)
        result={im.label:im.report(folder) for im in (stock,new)}
        (folder/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
        print(stage,result,flush=True)
    save('existing')
    if name in ('readable','develop','growth'):
        import extra
        extra.run(stock.raw,new.raw,d)
        save('extended')
        extra.alternate(stock.raw,new.raw,d)
        save('alternate')
if __name__=='__main__':main()
