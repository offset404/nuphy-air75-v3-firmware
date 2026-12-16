"""Offline AES-128 peripheral model for synthetic host-stack tests only.
The simulated peripheral accepts and returns a single 16-byte AES block.
No key material is sourced from hardware or persistent storage."""
from functools import lru_cache

def xtime(x):
    return (x<<1) ^ (0x11b if x&128 else 0)

def mul(x,y):
    value=0
    while y:
        if y&1: value^=x
        x=xtime(x)
        y>>=1
    return value

def substitution(x):
    # Multiplicative inverse (zero maps to zero), then the AES affine map.
    p=1
    for i in range(8):
        if (254>>i)&1: p=mul(p,x)
        x=mul(x,x)
    value=p^0x63
    for i in range(1,5):
        value^=((p<<i)|(p>>(8-i)))&255
    return value

SBOX=bytes(map(substitution,range(256)))

@lru_cache(maxsize=24)
def round_keys(key):
    schedule=bytearray(key)
    constant=1
    for _ in range(10):
        word=bytearray(schedule[-3:]+schedule[-4:-3]).translate(SBOX)
        word[0]^=constant
        constant=xtime(constant)
        for _ in range(4):
            word=bytearray(x^y for x,y in zip(schedule[-16:-12],word))
            schedule.extend(word)
    return tuple(schedule[i:i+16] for i in range(0,176,16))

def aes128(key,block):
    if len(key)!=16 or len(block)!=16: raise ValueError('AES block size')
    keys=round_keys(bytes(key))
    state=bytearray(x^y for x,y in zip(block,keys[0]))
    for n in range(1,11):
        state=bytearray(SBOX[state[(i+4*(i%4))%16]] for i in range(16))
        if n!=10:
            for col in range(0,16,4):
                v=state[col:col+4]
                total=v[0]^v[1]^v[2]^v[3]
                for i in range(4):
                    state[col+i]^=total^xtime(v[i]^v[(i+1)%4])
        for i,k in enumerate(keys[n]): state[i]^=k
    return bytes(state)
