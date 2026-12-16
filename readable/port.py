"""Compile the readable branch to RV32IMC. Place full C functions in their
original slots and distribute internal helpers among the remaining free space.
No copying from the reference firmware. Unused bytes in replaced slots are zero.
"""
import csv,hashlib,json,os,sys,subprocess,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT))
import build
import architecture
from build import check,sha
OUT=ROOT/'build'
def offset(a):return a-0x20000000+4 if a>=0x20000000 else a-0x13000
def input_hash():
    index=[ROOT/'analysis'/f for f in ('functions.tsv','bodies.tsv') if (ROOT/'analysis'/f).exists()]
    return sha(b''.join(f.name.encode()+b'\0'+f.read_bytes() for f in index+sorted(HERE.glob('*')) if f.suffix in ('.c','.h','.json','.py','.S','.tsv')))
def module_hash():
    # Keep the reference branch out of the standalone dependency graph.
    h=hashlib.sha256()
    from data_build import SOURCES
    for name in sorted(SOURCES):
        h.update(name.encode()+b'\0'+hashlib.sha256((build.SRC/name).read_bytes()).digest())
    return h.hexdigest()
def main():
    import fixed
    p=build.toolchain()
    sources=input_hash()
    fixed_hash=module_hash()
    plan=fixed.inventory(HERE)
    spans=fixed.code_slots(HERE,plan)
    target=OUT/'standalone'
    target.mkdir(parents=True,exist_ok=True)
    (target/'status.json').write_text('{"complete":false}\n')
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        tmp=Path(tmp)
        def tool(exe,*args):
            return subprocess.check_output([p+exe,*args],cwd=tmp,text=True)
        flags=['-march=rv32imc','-mabi=ilp32','-mcmodel=medany','-std=c11','-Os','-ffreestanding',
               '-nostdlib','-ffunction-sections','-fdata-sections','-fno-strict-aliasing','-fno-ipa-icf',
               '-fno-jump-tables','-fno-tree-switch-conversion','-Wall','-Wextra','-Werror','-mno-relax']
        def alloc(file):
            rows=tool('objdump','-h',file).splitlines()
            for i,line in enumerate(rows[:-1]):
                cols=line.split()
                if not cols or not cols[0].isdigit() or 'ALLOC' not in rows[i+1]:continue
                size,addr,pos=(int(cols[k],16) for k in (2,3,5))
                if not size or cols[1]=='.bss':continue
                if 'CONTENTS' not in rows[i+1]:
                    raise ValueError('Unexpected storage '+cols[1])
                yield cols[1],size,addr,pos,2**int(cols[6].split('**')[1])
        entries={};extra=[];objects=[]
        for f in sorted(HERE.glob('*.c')):
            if f.name=='startup.c':continue
            o=f.stem+'.o'
            objects.append(o)
            local=['-mrelax'] if f.name not in ('rf_control.c','gatt.c','usb_control.c','number.c','pool.c','matrix.c') else []
            if f.name in ('task_loop.c','radio_ram.c','ll_schedule.c','ll_exchange.c'):local.append('-march=rv32imc_zifencei')
            if f.name in ('ram_base.c','board_services.c','board_settings.c','key_controls.c','key_devices.c','key_hooks.c','pin_drivers.c','profile_hooks.c','profile_io.c','report_dispatch.c','transport_hooks.c','usb_output.c','l2cap_data.c','l2cap_signal.c','ll_exchange.c','ll_schedule.c','smp_blocks.c','smp_messages.c','smp_pairing.c','smp_session.c','smp_task.c','gatt_server.c','adv_packets.c', 'adv_task.c', 'att_core.c', 'att_packets.c', 'gap_advertising.c', 'gap_service.c', 'gatt_database.c', 'gatt_read.c', 'll_aux.c', 'll_clock.c', 'll_events.c', 'll_periodic.c', 'll_sessions.c','l2cap.c','hci_receive.c','peer.c','ble_advertiser.c','gap_observer.c','ll_transmit.c','bond.c','gap_links.c','ble_host.c','ll_parameters.c','identity.c','ram_services.c','link_control.c','radio_ram.c','radio_path.c','stack_items.c','gap_settings.c','libc.c','messages.c','task_timers.c','task_clock.c','task_loop.c'):local.append('-mcmodel=medlow')
            if f.name=='battery_service.c':local.append('-fno-partial-inlining')
            if f.name in ('power.c','bond_slots.c','rtc.c','keyboard_task.c','battery_service.c','hid_task.c','ble_peripheral.c','hid_profile.c'):local.append('-mcmodel=medlow')
            tool('gcc',*flags,*local,'-c',f,'-o',o)
            for sec,size,a,pos,align in alloc(o):
                item=(o,sec,size,align)
                if sec.startswith('.text.') and sec[6:] in spans:
                    name=sec[6:]
                    check(name not in entries,'Duplicate '+name)
                    entries[name]=item
                else:extra.append(item)
        check(set(entries)==set(spans),'Missing exported functions: '+str(set(spans)-set(entries)))
        locs={};overflow=[]
        for name,(a,n) in spans.items():
            obj,sec,size,align=entries[name]
            if (size>n and obj in ('gatt.o','usb_control.o','number.o','pool.o','matrix.o')) or a%align:overflow.append((name,n,size,align))
            locs[name]=[(a,obj,sec,size,align)]
        check(not overflow,'Functions exceed their original slots: '+str(overflow))
        # All helper code is private to this branch. RAM helpers stay in RAM.
        # Place private helpers with restricted hosts first. The L2CAP
        # functions can use spare flash in any ported function.
        flexible=('hid_task.o','power.o','bond_slots.o','bond.o','hci_commands.o','hci_host.o','link_services.o','board_services.o','board_settings.o','key_controls.o','key_devices.o','key_hooks.o','pin_drivers.o','profile_hooks.o','profile_io.o','report_dispatch.o','transport_hooks.o','usb_output.o','l2cap_data.o','l2cap_signal.o','ll_exchange.o','ll_schedule.o','smp_blocks.o','smp_messages.o','smp_pairing.o','smp_session.o','smp_task.o','gatt_server.o','adv_packets.o', 'adv_task.o', 'att_core.o', 'att_packets.o', 'gap_advertising.o', 'gap_service.o', 'gatt_database.o', 'gatt_read.o', 'll_aux.o', 'll_clock.o', 'll_events.o', 'll_periodic.o', 'll_sessions.o', 'l2cap.o')
        for obj,sec,size,align in sorted(extra,key=lambda t:(t[0] in flexible or t[0] in ('ram_base.o','ram_services.o'),-t[2])):
            candidates=[]
            for name,(a,n) in spans.items():
                if obj.startswith('vendor_') or obj in ('priority.o','platform.o'):
                    if name!='vendor_key':continue
                elif obj=='storage.o':
                    if a<0x20000000 or entries[name][0] not in (obj,'link_layer.o','radio_ram.o','task_loop.o'):continue
                elif obj=='libc.o':
                    if entries[name][0] not in (obj,'number.o','format.o'):continue
                elif obj in ('messages.o','task_timers.o','task_clock.o'):
                    if entries[name][0] not in ('messages.o','task_timers.o','task_clock.o','radio_stack.o','stack.o','startup_modes.o'):continue
                elif obj=='rtc.o':
                    in_ram = sec=='.text.apply_rtc_deep_sleep'
                    if (a>=0x20000000)!=in_ram:continue
                elif obj in ('ram_base.o','ram_services.o'):
                    if a<0x20000000:continue
                elif obj in flexible:
                    if not 0x154ce<=a<0x55000:continue
                elif obj in ('hci_receive.o','peer.o','ble_advertiser.o','ll_transmit.o','bond.o','ll_parameters.o','link_control.o','ble_host.o'):
                    if entries[name][0] not in (obj,'stack.o','stack_items.o','ble_host.o','link_control.o','ll_parameters.o','rf_control.o','gatt.o'):continue
                elif obj in ('hid_profile.o','ble_peripheral.o','gap_links.o','gap_observer.o'):
                    if entries[name][0] not in (obj,'stack.o'):continue
                elif obj=='battery_service.o':
                    if entries[name][0] not in (obj,'stack.o','gatt.o'):continue
                elif obj=='keyboard_task.o':
                    if entries[name][0] not in (obj,'options.o','pwm.o','profile_defaults.o'):continue
                elif obj in ('init_hooks.o','encoder.o'):
                    if entries[name][0] not in (obj,'actions.o','matrix.o','input.o','keymap.o'):continue
                elif entries[name][0]!=obj or obj=='events.o':continue
                if obj=='link_layer.o' and a<0x20000000:continue
                last=locs[name][-1]
                start=(last[0]+last[3]+align-1)&-align
                free=a+n-start-size
                if free>=0:candidates.append((free+(0 if obj==entries[name][0] else 1000000),name,start))
            check(candidates,'Not enough room in module for '+str((obj,sec,size)))
            _,name,start=min(candidates)
            locs[name].append((start,obj,sec,size,align))
        tool('gcc',*flags,'-mcmodel=medlow','-fno-tree-loop-distribute-patterns','-c',HERE/'startup.c','-o','startup.o')
        tool('gcc','-march=rv32imc_zicsr','-mabi=ilp32','-mno-relax','-c',HERE/'start.S','-o','start.o')
        sections,hashes=fixed.prepare(tmp,plan,tool)
        bindings={k:int(v,16) for k,v in json.loads((HERE/'bindings.json').read_text()).items()}
        check(not (bindings.keys() & entries.keys()),'Conflicting symbols')
        # When a C implementation takes over a previous absolute import, all
        # old callers must still name the same address (including data).
        abi=json.loads((HERE/'abi.json').read_text())
        current=dict(bindings)
        current.update({name:slot[0] for name,slot in spans.items()})
        for symbol,old in abi.items():
            check(current.get(symbol)==int(old,16),'Changed ABI for '+symbol)

        (tmp/'firmware.ld').write_text(fixed.script(plan,locs,bindings,sections))
        tool('gcc',*flags,'-Wl,--build-id=none,--relax,-T,firmware.ld,-Map,firmware.map',
             *objects,'start.o','startup.o','fixed.o','-o','firmware.elf')
        tool('objcopy','-O','binary','--gap-fill','0','firmware.elf','lab-image.bin')
        after=(tmp/'lab-image.bin').read_bytes()
        check(len(after)==build.SIZE,'Wrong flash image length')
        elf=(tmp/'firmware.elf').read_bytes()
        linked={parts[3]:(int(parts[0],16),int(parts[1],16)) for line in tool('nm','-S','firmware.elf').splitlines()
                if len(parts:=line.split())==4 and parts[2]=='T'}
        rows=[];seen=set()
        emitted={f'.segment_{i:05x}':(i,size,name,module,kind) for i,size,name,module,kind in plan}
        ownership=['offset\truntime\tbytes\tkind\tmodule\tsource_or_symbol\tsha256']
        for sec,n,addr,pos,align in alloc('firmware.elf'):
            check(sec in emitted,'Unplaced storage '+sec)
            i,size,name,module,kind=emitted.pop(sec)
            area,vma,flags=fixed.region(i,size)
            check(n<=size and addr==vma,'Section placement '+sec)
            data=after[i:i+size]
            check(elf[pos:pos+n].ljust(size,b'\x00')==data,'Flash placement '+sec)
            if i in hashes:check(sha(data)==hashes[i],'C module changed at link')
            if kind=='NEW':
                check(name in linked and linked[name][0]==addr,'Entry moved '+name)
                if module=='startup':
                    check(i==0 or linked['enter_application'][0]==0x15496,'Entry moved')
                    kind='ARCH' if i==0 else 'BOOT'
                else:
                    seen.add(name)
                    kind='C_PORT'
                    module=entries[name][0][:-2]+'.c'
                    rows.append([f'{addr:08x}',f'{i:05x}',name,module,size,linked[name][1],n,size-n,
                                 '',','.join(v[1]+'/'+v[2] for v in locs[name][1:])])
            ownership.append(f'{i:05x}\t{addr:08x}\t{size}\t{kind}\t{module}\t{name}\t{sha(data)}')
        check(not emitted and seen==set(spans),'Missing section')
        (tmp/'ownership.tsv').write_text('\n'.join(ownership)+'\n')
        digest=sha(after)
        check(module_hash()==fixed_hash,'Fixed inputs changed during build')
        check(input_hash()==sources,'Editable sources changed while compiling')
        with (tmp/'placements.tsv').open('w',newline='') as f:
            writer=csv.writer(f,delimiter='\t',lineterminator='\n')
            writer.writerow(['address','offset','symbol','source','original','entry','with_helpers','free','changed','helpers'])
            writer.writerows(sorted(rows))
        code=sum(n for _,n,_,_,kind in plan if kind=='NEW')
        check(code==270560,'Code coverage mismatch')
        regular=0
        special=sum(architecture.SPECIAL_BYTES.values())
        check(set(architecture.SPECIAL_BYTES)<=set(spans),'Special instruction owner unavailable')
        coverage=regular+sum(r[4] for r in rows)+110-special
        automatic=sum(n for _,n,_,_,kind in plan if kind=='C_AUTO')
        record={'complete':True,'previous_symbols_checked':len(abi),'incoming_direct_edges':None,
                'original_code_bytes':code,'exact_c_bytes':regular,'combined_original_code_bytes':coverage,
                'combined_percent_of_code':round(coverage*100/code,4),'inputs':sources,'exact_source':fixed_hash,'original_sha256':None,
                'result':digest,'elf_sha256':sha(elf),'application_bytes':len(after),'functions':len(rows),
                'original_bytes_covered':sum(r[4] for r in rows),'new_bytes_including_helpers':sum(r[6] for r in rows),
                "boot_c_original_bytes":110,"boot_arch_original_bytes":76,
                "inline_arch_original_bytes":special,"unreviewed_auto_bytes":automatic,
                "remaining_register_bytes":code-coverage-76-special,"boot_differences":None,
                'different_bytes':None,'hardware_validation':False}
        (tmp/'status.json').write_text(json.dumps(record,indent=2)+'\n')

        for f in ('placements.tsv','ownership.tsv','firmware.elf','firmware.ld','firmware.map','lab-image.bin','status.json'):(tmp/f).replace(target/f)
        print(json.dumps(record,indent=2))
def load(t=None):
    if t is None:t=OUT/'standalone'
    status=json.loads((t/'status.json').read_text())
    b=(t/'lab-image.bin').read_bytes()
    check(status.get('complete') and status['inputs']==input_hash() and status['exact_source']==module_hash()
          and status['result']==sha(b) and sha((t/'firmware.elf').read_bytes())==status['elf_sha256'],'Stale lab image')
    return b
if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--standalone',action='store_true',help='Build and link without a reference image')
    parser.parse_args()
    main()
