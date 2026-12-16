"""Place complete C functions, startup, and compiled data in the application ABI."""
import csv,json

import build
import data_build
from build import check

FLASH_BASE = 0x13000
RAM_BASE = 0x20000000
DATA_BASE = 0x20002418
LIMIT = 0x4723c
# Each tuple identifies a physical image interval and its independent run address.
REGIONS = (
    ('entry', 0, 4, FLASH_BASE, 'ax'),
    ('vectors', 4, 0x94, RAM_BASE, 'a'),
    ('ramcode', 0x94, 0x2418, RAM_BASE+0x90, 'ax'),
    ('flash', 0x2418, 0x42174, 0x15418, 'ax'),
    ('rodata', 0x42174, 0x46774, 0x55174, 'a'),
    ('data', 0x46774, LIMIT, DATA_BASE, 'aw'),
)

def region(start, size):
    for name,lo,hi,base,flags in REGIONS:
        if lo <= start and start + size <= hi:
            return name, base + start - lo, flags
    raise ValueError(f'Crossed memory boundary at {start:#x}+{size:#x}')

def inventory(folder):
    """Read the application linker plan. Every byte has exactly one owner."""
    plan=[]
    cursor=0
    with (folder/'memory.tsv').open() as f:
        for row in csv.DictReader(f,delimiter='\t'):
            start=int(row['offset'],16)
            size=int(row['size'])
            kind=row['kind']
            check(start==cursor and size>0 and kind in ('NEW','DATA','C_TABLE'),
                  'Unexpected segment '+row['offset'])
            region(start,size)
            plan.append((start,size,row['symbol'],row['module'],kind))
            cursor+=size
    check(cursor==LIMIT,'Incomplete linker plan')
    return plan

def code_slots(folder,plan):
    addresses=json.loads((folder/'entries.json').read_text())
    spans={}
    for i,size,symbol,module,kind in plan:
        if module!='readable':continue
        address=region(i,size)[1]
        check(kind=='NEW' and int(addresses.pop(symbol),16)==address,'ABI mismatch '+symbol)
        spans[symbol]=(address,size)
    check(not addresses,'Missing code sections')
    return spans

def prepare(temp, plan, tool):
    """Assemble the data inventory separately from the application code."""
    entries = {region(start,size)[1] for start,size,_,_,kind in plan if kind=='NEW'}
    parts = [item for item in plan if item[4]!='NEW']
    return data_build.prepare(temp,parts,entries,tool)

def script(plan, locs, bindings, sections):
    """GNU ld VMA controls execution, AT supplies the independent flash LMA."""
    ld = ['OUTPUT_ARCH(riscv)','ENTRY(image_entry)',
          '__global_pointer$ = 0x200035e8;', '__stack_top = 0x20008000;',
          '__ram_load = 0x13004;', '__ram_vectors = 0x20000000;', '__ram_limit = 0x20002414;',
          '__data_load = 0x59774;', '__data_start = 0x20002418;',
          '__bss_start = 0x20002ee0;', '__bss_limit = 0x20006fd4;']
    if locs is not None:check(locs['app_main'][0][0]==0x20fc2,'Application entry missing')
    # Place small-data aliases at their actual VMAs. Each address
    # represents existing startup data or BSS and allocates no new bytes.
    # ld can then relax ordinary C loads and stores against the ABI base.
    small = {}
    for sym,vma in sorted(bindings.items()):
        if -2048 <= vma - 0x200035e8 <= 2047:
            small.setdefault(vma,[]).append(sym)
        else:
            ld.append(f'{sym} = {vma:#x};')
    ld.append('SECTIONS {')
    for vma,names in sorted(small.items()):
        aliases = ' '.join(f'{name} = .;' for name in names)
        ld.append(f' .sram_{vma:x} {vma:#x} (NOLOAD) : {{ {aliases} }}')
    # Separate literal regions permit the linker to enforce the original sizes.
    for start,size,name,module,kind in plan:
        area,addr,flags=region(start,size)
        out=f'.segment_{start:05x}'
        ld.append(f' {out} {addr:#x} : AT({FLASH_BASE+start:#x}) {{')
        if kind!='NEW':
            ld.append(f'  KEEP(fixed.o({sections[start]}))')
        elif start==0:
            ld.append('  KEEP(start.o(.boot.entry))')
        elif start==0x2418:
            ld.extend(['  KEEP(start.o(.boot.reset))','  KEEP(startup.o(.text.initialize_ram))',
                       '  . = 0x7e;', '  KEEP(start.o(.boot.enter))'])
        else:
            for vma,obj,sec,used,alignment in locs[name]:
                ld.append(f'  . = {vma-addr}; KEEP({obj}({sec}))')
        ld.append(' }')
        condition='<=' if kind=='NEW' else '=='
        ld.append(f' ASSERT(SIZEOF({out}) {condition} {size}, "Out of bounds {start:05x}")')
    ld.extend([' .bss __bss_start (NOLOAD) : { . += 0x40f4; }',
               ' ASSERT(ADDR(.bss)+SIZEOF(.bss) == __bss_limit, "Invalid BSS range")',
               '}'])
    return '\n'.join(ld)+'\n'
