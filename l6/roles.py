"""Task events with downstream service failures and nullable state handlers."""
from edges import *
def roles(pair):
    handler=0x5ab90
    def service(c,pc,n,_):
        if pc==0x3bafc:ret(c,0);return
        trace.append((hex(pc),args(c,2 if pc==handler else 1)))
        ret(c,failed)
    for c in pair:
        c.mem_write(handler,b'\x82\x80')
        for pc in (0x36028,0x3631a,0x3634c,0x3bafc,handler):hook(c,pc,service)
    for trial,(event,enabled,failed,slot,initial) in enumerate(itertools.product(
            [1,2,4,3,6,7,8],[0,1,2,3],[0,1],[0,1,2],[0,0xffffabcd])):
        res=[]
        for c in pair:
            state=bytearray(44)
            pack_into('<I',state,0,D if slot else 0)
            pack_into('<I',state,40,initial)
            state[15]=state[18]=state[26]=enabled
            state[27]=7
            c.mem_write(D,pack('<I',handler if slot==2 else 0))
            c.mem_write(RAM+0x3358,bytes(state))
            c.mem_write(RAM+0x6bff,b'\x01')
            trace=[]
            rc=invoke(c,0x48d8e,(7,event))
            res.append((rc,trace,c.mem_read(RAM+0x3358,44)))
        check(res[0]==res[1],('roles',trial,res))
    return trial+1
if __name__=='__main__':
    import mapped
    print('PASS roles',roles(list(map(init,mapped.install()))))
