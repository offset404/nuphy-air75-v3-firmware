"""Bounded paired probes. Every fixture is named. No device interfaces."""
import csv,json,sys,random,itertools
from pathlib import Path
from struct import pack,unpack,pack_into
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root/'readable'),str(root/'tests'),str(root)]
from lab_checks import init,invoke,em,port,RAM,X0,PC,check
from pcmap import code
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ
D=RAM+0x5000
def table(d,name,headers,rows):
    with (d/(name+'.tsv')).open('w',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n')
        w.writerow(headers.split());w.writerows(rows)
    print('PASS',name,len(rows),flush=True)
def hook(c,p,f):c.hook_add(UC_HOOK_CODE,f,begin=p,end=p)
def ret(c,v):
    c.reg_write(X0+10,v)
    c.reg_write(PC,c.reg_read(X0+1))
def args(c,n):return tuple(c.reg_read(X0+10+i) for i in range(n))
def hid(pair,d):
    rows=[]
    def copy(c,pc,n,user):
        target,src,size=args(c,3)
        if src==D:
            lengths.append(size)
            # Stop at the real copy interface when it would cross saved RA.
            if size>16:ret(c,0)
    def submit(c,pc,n,user):
        tag,kind,length,ptr=args(c,4)
        outgoing.append((tag,kind,length,bytes(c.mem_read(ptr,length)).hex()))
        ret(c,7)
    for c in pair:
        hook(c,0x200004b8,copy);hook(c,0x2db56,submit)
    for tag,size in itertools.product([1,2,6,255],range(256)):
        payload=bytes([tag])+bytes(range(1,256))
        runs=[]
        for c in pair:
            c.mem_write(D,payload)
            c.mem_write(RAM+0x7f00,b'\xa5'*256)
            lengths=[];outgoing=[]
            rc=invoke(c,0x2e90a,(2,D,size))
            check(rc==7 and len(outgoing)==1,'submit status')
            runs.append((lengths,outgoing[0]))
        (a,x),(b,y)=runs
        if tag==2:
            check(not a and not b and x==y==(2,1,(size-1)&255,payload[1:1+((size-1)&255)].hex()),'long report')
        else:
            check(a==[size] and b==[min(size,3)],('copy size',tag,size,a,b))
            data=payload[:min(size,3)].ljust(3,b'\0')
            check(y==(data[0],1,2,data[1:].hex()),'C short report')
            if size<=16:check(x==y,'report mismatch')
        rows.append((tag,size,a[0] if a else '-',b[0] if b else '-',x if not a or size<=16 else 'copy intercepted',y))
    table(d,'hid-bounds','id size factory_copy C_copy factory_submit C_submit',rows)
def precision(pair,d):
    rows=[]
    # Stock power table starts at 0x57f10. Check the address of both load words.
    def probe(c,op,a,n,v,_):reads.append(a)
    pair[0].hook_add(UC_HOOK_MEM_READ,probe,begin=0x57f10,end=0x58500)
    for prec,v in itertools.product([0,8,9,10,30,31,32,39,40,41,42,43,44,50,64,127,190],[0.,1.25,-2.5,123456.75]):
        reads=[];res=[]
        for c in pair:
            c.mem_write(D-1,bytes([0xdb])*82)
            n=invoke(c,0x2b996,(code(c,0x2b290),D,0,80,*unpack('<II',pack('<d',v)),prec,0),stack_words=(1024,),budget=200000)
            check(n<=32 and c.mem_read(D-1,1)==c.mem_read(D+n,1)==b'\xdb','digits bound')
            res.append(bytes(c.mem_read(D,n)).decode('ascii'))
        addr=0x57f10+8*max(9,prec-32)
        if prec>=42:check(addr in reads and addr+4 in reads,('over-read',prec,reads))
        check(res[0]==res[1],(prec,v,res))
        rows.append((prec,v,hex(addr) if prec>41 else '-',*res))
    table(d,'precision','digits input factory_outside_table factory C',rows)
def identities(pair,d):
    rows=[]
    def observe(c,pc,n,_):
        p=c.reg_read(X0+10)
        seen.append(bytes(c.mem_read(p+4,16)))
    for c in pair:
        hook(c,0x50294,observe)
        # Allocator denial distinguishes the non-duplicate path without RF work.
        hook(c,0x200013d6,lambda c,*_:ret(c,0))
    for prior,fill in itertools.product([0,0x55,0xa5,255],repeat=2):
        results=[]
        for i,c in enumerate(pair):
            c.mem_write(RAM+0x6ea8,bytes(0x128))
            c.mem_write(RAM+0x6f6c,bytes([1,4]))
            c.mem_write(RAM+0x6f80,pack('<I',64))
            c.mem_write(RAM+0x6f70,pack('<I',D))
            address=bytes(range(6))
            c.mem_write(D,bytes(3)+b'\1'+address+bytes([prior])*10+bytes(44))
            c.mem_write(RAM+0x7e00,bytes([fill])*512)
            seen=[]
            status=invoke(c,0x45d8a,(1,D+4,D+26,D+42))
            tail=0 if i else fill
            check(seen==[address+bytes([tail])*10] and status==(18 if prior==tail else 7),(prior,fill,status,seen))
            results.extend([seen[0][6:].hex(),status])
        rows.append((prior,fill,*results))
    table(d,'identity','existing_tail stack_byte stock_tail stock_status C_tail C_status',rows)
def constant(pair,d):
    rows=[]
    for a in (0,1,0xff,0x80000000,0xffffffff):
        for i,c in enumerate(pair):
            pc=code(c,0x2000090e)
            original=bytes(c.mem_read(pc,6))
            rc=invoke(c,0x2000090e,(a,),budget=4)
            check(rc==255 and original==bytes.fromhex('1305f00f8280'),'constant body')
            rows.append((i,hex(pc),original.hex(),a,rc))
    table(d,'constant','image_index runtime machine_bytes initial_a0 return',rows)
def run(before,after,d):
    for test in (constant,precision,identities,hid):
        test([init(before),init(after)],d)
if __name__=='__main__':
    if len(sys.argv)>1:
        import mapped
        a,b=mapped.install()
    else:a,b=em.stock(),(root/'build/readable/lab-image.bin').read_bytes()
    dest=root/'build'/('probe-dev' if len(sys.argv)>1 else 'probe-fixed')
    dest.mkdir(exist_ok=True);run(a,b,dest)
