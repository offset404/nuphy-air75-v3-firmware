"""Compare both builds by original execution range and audit static callbacks.
The disassembler is used for evidence only, never to generate link input."""
import csv
import json
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'readable'))
import port
import build
import fixed
from disassemble import disassemble
from build import check, sha

OUT = ROOT/'build/standalone'
CODE = {'C_HAND','C_AUTO','C_PORT','BOOT','REG_C','ARCH'}

def save(name, header, rows):
    with (OUT/name).open('w',newline='') as f:
        writer=csv.writer(f,delimiter='\t',lineterminator='\n')
        writer.writerow(header.split())
        writer.writerows(rows)

def main():
    image = port.load()
    stock = (ROOT/'build/reference.bin').read_bytes()
    check(sha(stock) == build.DIGEST, 'Unexpected reference')
    status = json.loads((OUT/'status.json').read_text())
    insns = disassemble(build.toolchain())
    owners = {}
    regions = []
    stats = Counter()
    physical = 0
    with (OUT/'ownership.tsv').open() as f:
        ranges = list(csv.DictReader(f,delimiter='\t'))
    for r in ranges:
        i = int(r['offset'],16)
        size = int(r['bytes'])
        addr = int(r['runtime'],16)
        kind, label = r['kind'],r['source_or_symbol']
        check(i==physical and size and addr==fixed.region(i,size)[1], 'Layout continuity')
        after = image[i:i+size]
        check(r['sha256']==sha(after),'Ownership hash')
        original = stock[i:i+size]
        changed = sum(x!=y for x,y in zip(after,original))
        check(not changed or kind in ('C_PORT','BOOT','ARCH'),'Unexpected change')
        physical += size
        stats[kind] += size
        if kind in CODE:
            pc = addr
            while pc<addr+size:
                check(pc not in owners and pc in insns,'Instruction ownership')
                owners[pc] = addr,kind,label
                pc += insns[pc][0]
            check(pc==addr+size, 'Crossing instruction')
        if kind=='REG_C':
            raise ValueError('Unexpected register-level source in standalone layout')
        regions.append([r['offset'],r['runtime'],size,kind,label,changed,sha(original),sha(after)])
    check(stats['REG_C']==status['remaining_register_bytes'] and set(owners)==set(insns),'Code inventory')
    check(physical==len(image)==len(stock) and sum(r[5] for r in regions)==sum(x!=y for x,y in zip(stock,image)),'Delta inventory')
    check(sum(stats[k] for k in CODE)==270560 and stats['C_TABLE']==19351 and stats['DATA']==1477,'Coverage')
    save('ranges.tsv','offset runtime bytes kind label different_bytes reference_sha256 result_sha256',regions)

    # Maintain a strict distinction between confirmed callback arrays and
    # coincidental word matches (e.g. four signed quadrature increments).
    targets = []
    named = {'data_ble_hid_hooks','data_link_handlers','data_adjacent_handler_414ac',
             'data_event_handlers','data_att_request','data_lighting_callbacks',
             'data_wired_transport','data_stripped_transport','data_tagged_transport',
             'data_vectors','data_input_addresses'}
    for r in ranges:
        name = r['source_or_symbol']
        relative = name.startswith('data_switch_')
        if not (relative or name in named or name.startswith(('data_callbacks_', 'data_ble_hooks_'))): continue
        i = int(r['offset'],16)
        base = int(r['runtime'],16)
        for index,(number,) in enumerate(struct.iter_unpack('<i' if relative else '<I',stock[i:i+int(r['bytes'])])):
            if name=='data_vectors' and index==4:
                check(number==0xf5f9bda9,'Unexpected vector marker')
                continue
            if name=='data_input_addresses' and index<2:
                check(0x20002418<=number<0x20008000,'Input buffer')
                continue
            if not relative and number==0: continue
            target = base+number if relative else number
            check(target in owners,'Unrecognized original callback address')
            root,kind,label = owners[target]
            if not relative: check(root==target or kind not in ('C_PORT','BOOT','ARCH'), 'Moved callback')
            relation = 'original case inside rewritten function' if relative and kind=='C_PORT' else 'entry' if root==target else 'interior'
            targets.append(['relative' if relative else 'absolute',name,index,f'{i+4*index:05x}',f'{target:08x}',kind,label,relation])
    save('table-targets.tsv','form table index offset stock_target kind label relation',targets)
    forms = Counter(row[0] for row in targets)
    check(forms=={'absolute':176,'relative':800},'Changed callback inventory')

    # Conservative list of indirect jumps. Exclude returns and matched
    # AUIPC/JALR pairs only. A register jump can have many runtime targets.
    unresolved=[]
    for pc,(width,op,args) in insns.items():
        if op not in ('jalr','c.jalr','c.jr'): continue
        if (op=='c.jr' and args=='x1') or (op=='jalr' and args=='x0,0(x1)'): continue
        if op=='jalr' and pc-4 in insns and insns[pc-4][1]=='auipc':
            rd=insns[pc-4][2].split(',')[0]
            if args.endswith('('+rd+')'): continue
        addr,kind,name=owners[pc]
        unresolved.append([f'{pc:08x}',f'{addr:08x}',kind,name,op,args])
    save('register-jumps.tsv','stock_pc original_range kind label opcode operands',unresolved)
    print('PASS:',physical,'bytes,',len(regions),'ranges and',len(insns),'original instructions')
    print('Absolute callback entries:',forms['absolute'],'in C_PORT:',sum(r[0]=='absolute' and r[5]=='C_PORT' for r in targets))
    print('Original switch cases:',forms['relative'],'in C_PORT:',sum(r[0]=='relative' and r[5]=='C_PORT' for r in targets))
    print('Original non-return register jumps requiring target review:',len(unresolved))
    print('Including those in REG_C:', sum(r[2]=='REG_C' for r in unresolved))
    print('Unidentified constant function:',hex(0x2000090e),'(observed return value 255 only)')
if __name__=='__main__': main()
