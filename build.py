#!/usr/bin/env python3
"""Offline source build. Input firmware is not needed. Writes only to build/."""
import sys,importlib.util,os,hashlib,subprocess,json,shutil,tempfile,struct
from pathlib import Path

ROOT=Path(__file__).resolve().parent
SRC=ROOT/'src'
SIZE=291388
DIGEST='d2b39152a6bd02804044e9fef2bc400b9cfa7b7b7156bae048f76bf6c4fd4a66'
def sha(b):
    return hashlib.sha256(b).hexdigest()
def check(value,message):
    if not value:raise ValueError(message)
def toolchain():
    if not os.environ.get('CROSS_COMPILE'):
        default='riscv32-esp-elf-'
        choices=sorted((Path.home()/'.espressif/tools/riscv32-esp-elf').glob('esp-15.2.0_*/riscv32-esp-elf/bin/riscv32-esp-elf-gcc'))
        if choices: default=str(choices[-1])[:-3]
        os.environ['CROSS_COMPILE']=default
    p=os.environ['CROSS_COMPILE']
    for tool in ['gcc','objcopy','objdump','ld','nm']:
        check(shutil.which(p+tool), 'Set CROSS_COMPILE to a RISC-V GCC prefix (including the final dash). Missing '+tool)
    print(subprocess.check_output([p+'gcc','--version'],text=True).splitlines()[0],flush=True)
    return p
