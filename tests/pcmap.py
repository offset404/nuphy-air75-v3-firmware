"""Only translate values at typed code-pointer boundaries, never payload data."""
class Runtime(int):
    """An actual PC obtained from a CPU or an opcode scan."""
def code(cpu,pc):
    if isinstance(pc,Runtime):return pc
    addresses=getattr(cpu,'linked',None)
    if addresses is not None:
        if pc in addresses:return Runtime(addresses[pc])
        if 0x154ce<=pc<0x55172 or 0x20000090<=pc<0x20002412:
            raise ValueError(f'unmapped code identity {pc:#x}')
    return Runtime(pc)
def original(cpu,pc):
    return getattr(cpu,'original',{}).get(pc,pc)
def body(cpu,pc,size):
    return code(cpu,pc),getattr(cpu,'extent',{}).get(pc,size)
def opcode(cpu,pc,n,instruction):
    a,n=body(cpu,pc,n)
    found=[Runtime(i) for i in range(a,a+n,2) if cpu.mem_read(i,len(instruction))==instruction]
    if len(found)!=1:raise ValueError((hex(pc),found))
    return found[0]

# Dedicated executable addresses in the fixture page, never valid image PCs.
# Historical fixed-layout tracing retains the original identities.
separate=False
def fixture(pc):
    if not separate:return pc
    if 0x2f58c<=pc<=0x2f59a:return 0x5ab00+pc-0x2f58c
    return 0x5ab40+4*(0x27100,0x27140,0x264a2,0x264ae,0x2000090e,0x20001f50,0x2d510,0x2d512,0x2d61e,0x1688a,0x1688c,0x1688e,0x16890,0x2685a,0x2d9a6).index(pc)

def ptr_words(cpu,raw,offsets,to_link=False):
    from struct import pack_into,unpack_from
    result=bytearray(raw)
    for i in offsets:
        v=unpack_from('<I',raw,i)[0]
        pack_into('<I',result,i,code(cpu,v) if to_link else original(cpu,v))
    return bytes(result)
