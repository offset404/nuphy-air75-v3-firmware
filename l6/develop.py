"""Link independently from C. The stock PCs describe identities and bank
membership only. There are no per-function placement or size assertions."""
import csv,json,subprocess,sys,tempfile,struct
from pathlib import Path
root=Path(__file__).resolve().parents[1]
here=root/'readable'
sys.path[:0]=[str(here),str(root)]
import build,port,data_build,fixed
from build import check,sha
RAM=0x20000000

def read(name):return {k:int(v,16) for k,v in json.loads((here/name).read_text()).items()}
def emit_table(path,header,rows):
    with path.open('w',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(header.split());w.writerows(rows)
def resident(obj,section):
    # Private helpers for the resident code paths must not spill into flash.
    return (obj in ('ram_base.o','ram_services.o','storage.o','link_layer.o','radio_ram.o')
            or (obj,section) in {('rtc.o','.text.apply_rtc_deep_sleep'),('task_loop.o','.text.sample_counter')})
def tables(parts,resources,reverse):
    symbols={};slots={}
    for i,n,name,module,kind in parts:
        if name not in {'data_ble_hid_hooks','data_link_handlers','data_adjacent_handler_414ac',
                        'data_event_handlers','data_att_request','data_lighting_callbacks',
                        'data_input_addresses','data_vectors',*data_build.TRANSPORTS} and not name.startswith(('data_callbacks_','data_ble_hooks_')):continue
        words=symbols[i]=[]
        for k,(v,) in enumerate(struct.iter_unpack('<I',resources[i])):
            if not v or (name=='data_vectors' and k==4) or (name=='data_input_addresses' and k<2):
                words.append(hex(v))
            else:
                words.append(reverse[v]);slots[i+4*k]=(name,k,v,reverse[v])
    check(len(slots)==176,'unexpected pointer manifest')
    return symbols,slots

def main():
    prefix=build.toolchain()
    dest=root/'build/develop';dest.mkdir(parents=True,exist_ok=True)
    (dest/'status.json').write_text('{"complete":false}\n')
    plan=fixed.inventory(here)
    spans=fixed.code_slots(here,plan)
    reverse={a:s for s,(a,n) in spans.items()}
    bindings=read('bindings.json')
    aliases={k:reverse[v] for k,v in bindings.items() if v in reverse}
    data={k:v for k,v in bindings.items() if k not in aliases}
    for k,v in data.items():
        check(not (0x13000<=v<0x55174 or RAM+0x90<=v<RAM+0x2414),'code interior binding '+k)
    for k,v in read('abi.json').items():check(bindings.get(k,spans.get(k,(None,))[0])==v,'ABI '+k)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        tmp=Path(tmp)
        def tool(exe,*args):
            return subprocess.check_output([prefix+exe,*args],cwd=tmp,text=True)
        flags=['-march=rv32imc_zifencei','-mabi=ilp32','-mcmodel=medlow','-std=c11','-Os',
               '-ffreestanding','-nostdlib','-ffunction-sections','-fdata-sections','-fno-strict-aliasing',
               '-fno-ipa-icf','-fno-jump-tables','-fno-tree-switch-conversion','-Wall','-Wextra','-Werror','-mrelax']
        objects=[];banks={'ram':[],'flash':[],'const':[]}
        for src in sorted(here.glob('*.c')):
            if src.name=='startup.c':continue
            obj=src.stem+'.o';objects.append(obj)
            tool('gcc',*flags,'-c',src,'-o',obj)
            lines=tool('objdump','-h',obj).splitlines()
            for k,line in enumerate(lines[:-1]):
                r=line.split()
                if not r or not r[0].isdigit() or 'ALLOC' not in lines[k+1] or not int(r[2],16):continue
                sec=r[1];name=sec[6:]
                if sec.startswith('.text.'):
                    inram=spans[name][0]>=RAM if name in spans else resident(obj,sec)
                    bank='ram' if inram else 'flash'
                else:
                    check('READONLY' in lines[k+1] and sec.startswith(('.rodata','.srodata')),f'unmapped section {obj} {sec}')
                    bank='const'
                banks[bank].append(f'KEEP({obj}({sec}))')
        tool('gcc',*flags,'-mno-relax','-fno-tree-loop-distribute-patterns','-c',here/'startup.c','-o','startup.o')
        tool('gcc','-march=rv32imc_zicsr','-mabi=ilp32','-mno-relax','-c',here/'start.S','-o','start.o')
        parts=[row for row in plan if row[-1]!='NEW']
        sections,hashes=fixed.prepare(tmp,plan,tool)
        raw={s:b for s,b in data_build.objects(tmp,tool).values()}
        resource={i:raw[sec] for i,sec in sections.items()}
        words,slots=tables(parts,resource,reverse)
        # Reuse only the startup and SRAM definitions. No fixed function placement.
        boot=[x for x in plan if x[3]=='startup']
        ld=[fixed.script(boot,None,data,{}).split(' .bss __bss_start')[0]]
        for k,v in aliases.items():ld.append(f' {k} = {v};')
        for bank,addr,load,limit in [('ram',RAM+0x90,0x13094,RAM+0x2412),('flash',0x154ce,0x154ce,0x55172)]:
            ld.extend([f' .packed_{bank} {addr:#x} : AT({load:#x}) {{',*banks[bank]])
            if bank=='flash':ld+=banks['const']
            ld.extend([f' __{bank}_end = .; }}',f' ASSERT(__{bank}_end <= {limit:#x}, "{bank} overflow")'])
        for i,n,s,m,k in parts:
            a=fixed.region(i,n)[1];sec=sections[i]
            content=' '.join('LONG('+word+')' for word in words[i]) if i in words else f'KEEP(fixed.o({sec}))'
            ld.extend([f' .res_{i:x} {a:#x} : AT({0x13000+i:#x}) {{ {content} }}',f' ASSERT(SIZEOF(.res_{i:x}) == {n}, "resource {s}")'])
        ld.append('/DISCARD/ : { '+' '.join(f'fixed.o({sections[i]})' for i in words)+' }')
        ld+=[' .bss __bss_start (NOLOAD) : { . += 0x40f4; }',' ASSERT(ADDR(.bss)+SIZEOF(.bss)==__bss_limit,"BSS")','}']
        (tmp/'firmware.ld').write_text('\n'.join(ld)+'\n')
        tool('gcc',*flags,'-Wl,--build-id=none,--relax,-T,firmware.ld,-Map,firmware.map',
             *objects,'start.o','startup.o','fixed.o','-o','firmware.elf')
        tool('objcopy','-O','binary','--gap-fill','0','firmware.elf','lab-image.bin')
        image=(tmp/'lab-image.bin').read_bytes()
        check(len(image)==build.SIZE,'length')
        syms={};sizes={}
        for row in tool('readelf','-Ws','firmware.elf').splitlines():
            f=row.split()
            if len(f)==8 and f[0][:-1].isdigit() and f[4]=='GLOBAL':
                syms[f[7]]=int(f[1],16)
                if f[3]=='FUNC':sizes[f[7]]=int(f[2])
        for k,v in data.items():check(syms[k]==v,'data '+k)
        for k,v in aliases.items():check(syms[k]==syms[v],'alias '+k)
        check(len({syms[s] for s in spans})==len(spans),'overlapping entry')
        rows=[]
        for s,(a,n) in sorted(spans.items()):
            x=syms[s]
            check((a>=RAM)==(x>=RAM) and x%2==0 and sizes[s]>0,s)
            rows.append((s,f'{a:08x}',f'{x:08x}',n,sizes[s]))
        pointers=[]
        for i,n,s,m,k in parts:
            expect=bytearray(resource[i])
            if i in words:
                for j in range(i,i+n,4):
                    if j in slots:
                        label,k,old,sym=slots[j]
                        struct.pack_into('<I',expect,j-i,syms[sym])
                        pointers.append((label,k,f'{j:05x}',sym,f'{old:08x}',f'{syms[sym]:08x}'))
            check(image[i:i+n]==expect,'resource '+s)
        emit_table(tmp/'symbols.tsv','symbol stock runtime stock_size size',rows)
        emit_table(tmp/'pointers.tsv','table index offset symbol stock runtime',pointers)
        emit_table(tmp/'aliases.tsv','alias target stock runtime',[(k,v,f'{bindings[k]:08x}',f'{syms[k]:08x}') for k,v in sorted(aliases.items())])
        result=dict(complete=True,result=sha(image),bytes=len(image),elf_sha256=sha((tmp/'firmware.elf').read_bytes()),
          moved=sum(a!=b for s,a,b,n,m in rows),exceed_original=sum(m>n for s,a,b,n,m in rows),
          ram_free=RAM+0x2412-syms['__ram_end'],flash_free=0x55172-syms['__flash_end'],
          entries=len(spans),callbacks=len(pointers),aliases=len(aliases),fixed_data=len(data))
        (tmp/'status.json').write_text(json.dumps(result,indent=2)+'\n')
        for f in ('symbols.tsv','pointers.tsv','aliases.tsv','firmware.ld','firmware.elf','firmware.map','lab-image.bin','status.json'):(tmp/f).replace(dest/f)
        print(json.dumps(result,indent=2))
if __name__=='__main__':main()
