"""Real ATT table walk and response packing. Only the allocation and
downstream queue/transport boundaries are supplied by the harness."""
from edges import *
from unicorn import UcError,UC_HOOK_MEM_WRITE_UNMAPPED,UC_ERR_WRITE_UNMAPPED

def denial(images,d):
    rows=[]
    for count in (1,2,3,10,255):
        for index,image in enumerate(images):
            c=init(image)
            calls=[];fault=[]
            def deny(c,pc,n,user):
                calls.append(args(c,2));ret(c,0)
            def unmapped(c,op,address,n,v,user):
                fault.append((hex(c.reg_read(PC)),address,n,v&((1<<(8*n))-1)))
                return False
            hook(c,0x200013d6,deny)
            c.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED,unmapped)
            c.mem_write(RAM+0x6de1,bytes([count]))
            try:rc=invoke(c,0x3979e)
            except UcError as e:
                if index or e.errno!=UC_ERR_WRITE_UNMAPPED:raise
                rc='unmapped'
            check(calls==[(194*count+6,0x4701)],('request',count,calls))
            check((not index and rc=='unmapped' and len(fault)==1 and fault[0][1:]==(0,2,65535)) or
                  (index and rc==19 and not fault),('denied',count,index,rc,fault))
            rows.append((count,index,calls[0][0],rc,*(fault[0] if fault else ('-','-','-','-'))))
    table(d,'gatt-denial','connections image_index requested result fault_pc address width value',rows)

def information(images,d):
    pair=[init(i) for i in images]
    def service(c,pc,n,_):
        if pc==0x375c6:
            conn,op,want,cap,why=args(c,5)
            check((conn,op,want,why)==(9,5,65535,0x22),'ATT arguments')
            trace.append(('allocate',capacity))
            c.mem_write(cap,pack('<H',capacity))
            ret(c,D+256 if capacity else 0)
        elif pc==0x49b10 or pc==0x37510:
            conn,key,op,rsp=args(c,4)
            if pc==0x49b10:rsp=key
            else:check((key,op)==(22,5),'pending')
            count,fmt,buf=unpack('<HBxI',c.mem_read(rsp,8))
            check(conn==9 and buf==D+256 and fmt in (1,2),'ATT buffer')
            trace.append((hex(pc),count,fmt,bytes(c.mem_read(buf,count*(4 if fmt==1 else 18))).hex()))
            ret(c,send if pc==0x49b10 else post)
        else:
            check(args(c,1)==(D+256,),'free pointer')
            trace.append(('release',));ret(c,0)
    for c in pair:
        for pc in (0x375c6,0x49b10,0x37510,0x2000149c):hook(c,pc,service)
    rows=[]
    for types,(lo,hi),capacity,(send,post) in itertools.product(
        [(),(2,2,2),(16,16,16),(2,16),(16,2)],
        [(0,1),(3,2),(1,1),(1,2),(1,6),(2,6),(5,6),(65535,65535)],
        [0,1,4,8,17,18,36,72],[(0,0),(1,0),(1,1)]):
        res=[]
        for c in pair:
            trace=[]
            c.mem_write(RAM+0x32a8,pack('<I',D+32))
            c.mem_write(D,pack('<HH',lo,hi))
            c.mem_write(D+32,pack('<IHxxI',0,len(types),D+64))
            for i,t in enumerate(types):
                c.mem_write(D+64+16*i,pack('<BxxxIxxHxxxx',t,D+128+i*16,65535 if lo==65535 else (1,3,6)[i]))
                c.mem_write(D+128+i*16,bytes(range(i+1,i+17)))
            # A 96-byte canary buffer lets us observe requests smaller than a record.
            c.mem_write(D+255,b'\xaa'*98)
            rc=invoke(c,0x38644,(9,D))
            raw=bytes(c.mem_read(D+255,98))
            check(raw[0]==raw[-1]==170,'ATT canary')
            res.append((rc,trace,raw))
        check(res[0]==res[1],('information',types,lo,hi,capacity,send,post,res))
        used=len(raw[1:-1].rstrip(b'\xaa'))
        rows.append((types,lo,hi,capacity,send,post,rc,used,int(used>capacity),trace))
    table(d,'gatt-information','widths first last capacity send post status written beyond_capacity trace',rows)
def run(a,b,d):
    denial((a,b),d);information((a,b),d)
if __name__=='__main__':
    import mapped
    a,b=mapped.install()
    run(a,b,root/'build/probe-dev')
