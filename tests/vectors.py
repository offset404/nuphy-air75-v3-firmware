"""Fixed boundary cases and deterministic random inputs for arithmetic routines."""
import random,itertools
def cases(name,count=384):
    rng=random.Random('Air75.'+name)
    values=[]
    if name.startswith('f64'):
        v=[0,1,2,0x000fffffffffffff,0x0010000000000000,0x3ca0000000000000,
           0x3fefffffffffffff,0x3ff0000000000000,0x3ff0000000000001,0x4000000000000000,
           0x4008000000000000,0x41e0000000000000,0x41f0000000000000,
           0x7fefffffffffffff,0x7ff0000000000000,0x7ff0000000000001,0x7ff8000000000000]
        width=64
    elif name.startswith('f32'):
        v=[0,1,2,0x007fffff,0x00800000,0x33800000,0x3f7fffff,0x3f800000,0x3f800001,
           0x40000000,0x40400000,0x4f000000,0x4f800000,0x7f7fffff,0x7f800000,0x7f800001,0x7fc00000]
        width=32
    else:
        width=64 if name.startswith('u64') else 32
        v=[0,1,2,3,5,7,255,256,65535,65536,0x00ffffff,0x01000001,
           0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
        if width==64:v += [1<<32,(1<<32)+1,0xfffffffe00000000,0xffffffffffffffff]
    v=sorted(set(v + [x | (1<<(width-1)) for x in v]))
    unary='_to_' in name or name=='leading_zero_count'
    pairs=[(x,0) for x in v] if unary else list(itertools.product(v,v))
    pairs.extend((rng.getrandbits(width),0 if unary else rng.getrandbits(width))for _ in range(count))
    for a,b in pairs:
        if width==64:args=(a&0xffffffff,a>>32,b&0xffffffff,b>>32)
        else:args=(a,b)
        yield a,b,args
def bits_out(name):
    return 64 if name.startswith('u64') or name.endswith('to_f64') or name in ('f64_add','f64_sub','f64_mul','f64_div') else 32
def is_math(n):return n.startswith(('f64_','f32_','i32_','u32_','u64_')) or n=='leading_zero_count'
