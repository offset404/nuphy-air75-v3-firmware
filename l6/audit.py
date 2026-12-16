"""Independent GNU disassembly, ABI evidence, and concrete placement checks."""
import csv,collections,sys,subprocess,json,re,struct
from pathlib import Path
import develop as dev
from build import check,sha
from clean import rows
from disassemble import disassemble
root=dev.root
base=root/'build'
dest=base/'audit'
FF=0x2000090e
conditional={'beq','bne','blt','bge','bltu','bgeu','c.bnez','c.beqz'}
def emit(name,header,items):
    dev.emit_table(dest/(name+'.tsv'),header,items)
def resolve(code,pc):
    n,op,args=code[pc]
    if op in conditional|{'c.j','c.jal','jal'}:return int(args.split(',')[-1],16)
    if op=='jalr' and code.get(pc-4,(0,''))[1]=='auipc':
        rd,hi=code[pc-4][2].split(',')
        low,reg=args.split(',')[-1].rstrip(')').split('(')
        if rd==reg:return (pc-4+(int(hi,0)<<12)+int(low,0))&0xfffffffe
def stock_audit(prefix):
    stock=(base/'reference.bin').read_bytes()
    import build
    check(sha(stock)==build.DIGEST and stock[0x912:0x918].hex()=='1305f00f8280','factory identity')
    check(sha((base/'standalone/lab-image.bin').read_bytes())=='cd151c464ee83de0bfbf00d9eba0934b2e2efe8044f9582997d95774683ba6a1','fixed baseline')
    plan=dev.fixed.inventory(dev.here);code=disassemble(prefix)
    owners={};entries={}
    for i,n,s,m,k in plan:
        if k!='NEW':continue
        a=dev.fixed.region(i,n)[1];entries[a]=s
        for pc in range(a,a+n,2):owners[pc]=s
    edges=[];pairs=[];transfer=collections.Counter()
    for pc,(w,op,args) in sorted(code.items()):
        dst=resolve(code,pc)
        if dst is not None and owners[pc]!=owners.get(dst):
            check(dst in entries,f'internal target {pc:#x} -> {dst:#x}')
            check(dst!=FF,'new direct FF reference')
            edges.append((f'{pc:08x}',owners[pc],op,f'{dst:08x}',owners[dst]))
            transfer[op]+=1
        if op in ('lui','auipc','c.lui'):
            r,hi=args.split(',')
            high=(int(hi,0)<<12)+(pc if op=='auipc' else 0)
            if pc+w not in code:continue
            _,nextop,operands=code[pc+w]
            parts=operands.split(',')
            if (nextop=='addi' and len(parts)==3 and parts[1]==r) or (nextop=='c.addi' and parts[0]==r):
                if (high+int(parts[-1],0))&0xffffffff==FF:pairs.append(pc)
    literals=[m.start() for m in re.finditer(re.escape(struct.pack('<I',FF)),stock)]
    check(not pairs and not literals,('FF xref candidates',pairs,literals))
    emit('direct','pc source instruction destination target',edges)
    emit('by-function','entry name incoming_transfer_sites outgoing_transfer_sites',
         [(f'{pc:08x}',s,a,b) for s,pc,a,b in counts(edges,entries)])
    check(len(code)==89841 and len(entries)==1645,'stock instruction count')
    placement=rows(base/'standalone/placements.tsv')
    check(len(placement)==1643 and sum(r['free']=='0' for r in placement)==535,'slot count')
    return code,dict(direct_sites=len(edges),by_opcode=transfer,ff_literal_offsets=literals,ff_adjacent_pairs=pairs,
                     ff_direct_references=0,zero_margin=535)
def counts(edges,entries):
    incoming=collections.Counter(t for _,_,_,_,t in edges)
    outgoing=collections.Counter(s for _,s,_,_,_ in edges)
    for pc,s in sorted(entries.items()):yield s,pc,incoming[s],outgoing[s]
def aliases():
    bindings=dev.read('bindings.json')
    specs={
    'ble_config':{0:'heap radio_buffers',4:'heap_size ble_scan_buffer_size',8:'page active_page',
        12:'page_size ble_buffer_limits',14:'page_count bond_limit',15:'buffers descriptor_last',
        16:'packet_size bond_packet_size',18:'tx_packets_per_event max_tx_rounds',19:'rx_packets_per_event max_rx_rounds',
        20:'tx_power_code radio_drive',21:'wake_lead_ticks',22:'clock_select',
        23:'packed_links ble_peripheral_limit role_link_capacity',24:'rx_window_widening_us ll_clock_delay',
        25:'event_guard_ticks guard_ticks',26:'address',32:'clock',36:'sleep ll_short_guard',40:'adc radio_watchdog',
        44:'prepare_clock',48:'on_error pool_error',52:'read',56:'write'},
    'ble_runtime':{0:'current',1:'count task_slots',2:'capacity',3:'scan_task radio_scan_task',
        6:'available_bytes available_bytes',8:'sample',16:'idle_ticks',20:'elapsed',24:'last_time',
        28:'overflows rollover_count',32:'page_cache ble_page_cache',36:'page_cursor ble_page_cursor'},
    'task_clock':{0:'read',4:'wrap radio_period',8:'hz link_tick_hz',10:'ppm',12:'mode ll_schedule_disabled'}}
    sources=[(f.name,i,l.strip()) for f in sorted(dev.here.glob('*.[ch]')) for i,l in enumerate(f.read_text().splitlines(),1)]
    views=[];refs=[]
    check([bindings[b] for b in specs]==[0x20006be8,0x20006c24,0x20006c68],'radio bases')
    for base_name,layout in specs.items():
        for offset,names in layout.items():
            field,*aliases=names.split();addr=bindings[base_name]+offset
            for sym in aliases:check(bindings[sym]==addr,sym)
            views.append((base_name,offset,f'{addr:08x}',field,' '.join(aliases)))
            pattern=re.compile(r'\b(?:'+'|'.join(aliases+[base_name+r'\.'+field])+r')\b')
            for f,i,s in sources:
                if pattern.search(s):refs.append((base_name,offset,field,f,i,s))
    emit('abi','base offset address field aliases',views)
    emit('abi-uses','base offset field file line expression',refs)
    emit('bindings','address kind names',[(f'{a:08x}','function' if a in set(dev.read('entries.json').values()) else 'data',
        ' '.join(sorted(k for k,v in bindings.items() if v==a))) for a in sorted(set(bindings.values()))])
    return dict(views=len(views),alias_checks=sum(len(v.split())-1 for d in specs.values() for v in d.values()))
def disasm(prefix,d):
    result={}
    lines=subprocess.check_output([prefix+'objdump','-d','-z','-M','no-aliases,numeric',d/'firmware.elf'],text=True)
    for line in lines.splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\s+([0-9a-f]+)\s+([.\w]+)\s*([^<#]*)',line)
        if m:result[int(m[1],16)]=(len(m[2])//2,m[3],m[4].strip())
    return result
def verify_code(prefix,name,decoded):
    folder=base/('coverage-'+('readable' if name=='stock' else name))/'alternate'
    count=0;branches={};special=collections.Counter();jump=[]
    inventory=rows(folder/(name+'-instructions.tsv'))
    pcs={int(r['pc'],16) for r in inventory}
    for r in inventory:
        pc=int(r['pc'],16);w,op,args=decoded[pc]
        check(w==int(r['bytes']),f'width {name} {pc:x}')
        count+=1
        if op in conditional:branches[pc]=resolve(decoded,pc)
        if op in ('mret','wfi','ebreak','c.ebreak','fence.i','c.nop','nop'):special[op]+=1
        if name in ('develop','growth'):
            target=resolve(decoded,pc)
            if target is not None:
                check(target in pcs,f'bad target {pc:x}')
                if (pc>=dev.RAM)!=(target>=dev.RAM):
                    jump.append((f'{pc:08x}',r['owner'],op,f'{target:08x}'))
    observed={int(r['pc'],16):int(r['target'],16) for r in rows(folder/(name+'-branches.tsv'))}
    check(observed==branches,(name,'GNU branch disagreement',list(set(observed.items())^set(branches.items()))[:4]))
    if jump:
        entry={r['pc']:r['symbol'] for r in rows(folder/(name+'-functions.tsv'))}
        emit(name+'-cross-bank','pc owner instruction destination symbol',[(*row,entry.get(row[-1],'-')) for row in jump])
    return dict(instructions=count,branches=len(branches),special=special,transfers_between_banks=len(jump) if jump else None)
def placement(name):
    d=base/name
    ptr={r['offset']:(r['table'],r['index'],r['stock']) for r in rows(d/'pointers.tsv')}
    stock=rows(base/'standalone/table-targets.tsv')
    absolute={r['offset']:(r['table'],r['index'],r['stock_target']) for r in stock if r['form']=='absolute'}
    check(ptr==absolute and len(ptr)==176 and len(stock)==976,'callback tables')
    check(len(rows(d/'aliases.tsv'))==125,'alias inventory')
    tables=[(dev.fixed.region(i,n)[1],n,s) for i,n,s,m,k in dev.fixed.inventory(dev.here) if s.startswith('data_switch_')]
    conflicts=[(s,k) for a,n,s in tables for k,v in dev.read('bindings.json').items() if a<=v<a+n]
    check(not conflicts,conflicts)
    return dict(absolute=len(ptr),vector_slots=sum(v[0]=='data_vectors' for v in ptr.values()),old_relative_cases=len(stock)-len(ptr),
                switch_regions=len(tables),switch_bindings=conflicts)
def main():
    dest.mkdir(exist_ok=True)
    prefix=dev.build.toolchain()
    code,result=stock_audit(prefix)
    result.update(aliases())
    for name in ('stock','readable','develop','growth'):
        if name!='stock':code=disasm(prefix,base/('standalone' if name=='readable' else name))
        result[name]=verify_code(prefix,name,code)
        if name in ('develop','growth'):result[name].update(placement(name))
    (dest/'audit.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS independent disassembly and ABI',result)
if __name__=='__main__':main()
