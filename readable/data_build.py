"""Build and audit the non-executable application sections directly from C.

Each object contributes only named, initialized data. The resource ELF is
relocatable and supplied directly to the final linker. No application image,
instruction translator, executable module or archived object is an input.
"""
from pathlib import Path
from struct import iter_unpack, unpack
import build
from build import check, sha

HERE = Path(__file__).resolve().parent
UNITS = (
    'core/vectors.c', 'strings/messages.c', 'usb/descriptors.c', 'usb/requests.c',
    'tables/battery.c', 'tables/dispatch.c', 'tables/effects.c',
    'tables/layout.c', 'tables/lighting.c',
    'datanext/application.c', 'datanext/gatt.c', 'datanext/numerics.c',
    'datanext/startup.c', 'datanext/switches.c', 'datanext/wireless.c',
)
SOURCES = UNITS + ('tables/factory_tables.h','datanext/resource.h','usb/transport.h')
TRANSPORTS = ('data_wired_transport','data_stripped_transport','data_tagged_transport')

def compile_resources(temp, parts, tool):
    """Compile ordinary C resources, including padding at the recorded boundaries."""
    # A zero-filled C object for each gap keeps the linker assertions and the
    # ownership inventory independent of legacy padding files.
    declarations = ['#include "report_tables.h"']
    for start, size, _, _, kind in parts:
        if kind == 'DATA':
            declarations.append(f'const unsigned char data_pad_{start:05x}[{size}] '
                                '__attribute__((aligned(1))) = {0};')
    generated = temp/'resources.c'
    generated.write_text('\n'.join(declarations)+'\n')
    flags = ['-march=rv32imc', '-mabi=ilp32', '-std=gnu11', '-Os',
             '-ffreestanding', '-fno-merge-constants', '-fdata-sections',
             '-fvisibility=hidden', '-Wall', '-Wextra', '-Werror']
    objects = []
    for unit in [build.SRC/name for name in UNITS]+[generated]:
        obj = 'data_'+unit.stem+'.o'
        check(obj not in objects,'Duplicate resource source '+unit.stem)
        tool('gcc',*flags,'-I',HERE,'-c',unit,'-o',obj)
        objects.append(obj)
    # Two consumers share one source definition at different addresses.
    tool('objcopy','-j','.air75.consumer',
         '--rename-section','.air75.consumer=.air75.secondary',
         '--redefine-sym','data_consumer_usages=data_consumer_usages_325a',
         'data_layout.o','duplicate.o')
    tool('ld','-r','-m','elf32lriscv',*objects,'duplicate.o','-o','resources.o')
    # The final image supplies its own public ABI aliases for resource data.
    tool('objcopy','--localize-hidden','resources.o','fixed.o')

def objects(temp,tool):
    """Require one named object covering every non-empty allocated section."""
    check('RELOCATION RECORDS FOR' not in tool('objdump','-r','fixed.o'),
          'Unexpected resource relocation')
    raw = (temp/'fixed.o').read_bytes()
    headers = tool('objdump','-h','fixed.o').splitlines()
    data = {}
    for i,line in enumerate(headers[:-1]):
        cols = line.split()
        if not cols or not cols[0].isdigit() or 'ALLOC' not in headers[i+1]:continue
        name = cols[1]
        n,offset = int(cols[2],16),int(cols[5],16)
        if not n:continue
        flags = headers[i+1]
        check('CONTENTS' in flags and 'DATA' in flags and 'CODE' not in flags and
              name not in data and offset+n<=len(raw),'Invalid data section '+name)
        data[name] = raw[offset:offset+n]
    result = {}
    for line in tool('objdump','-t','fixed.o').splitlines():
        cols = line.split()
        if len(cols)<6 or cols[2]!='O':continue
        section,name = cols[3],cols[-1]
        content = data.pop(section)
        check(name not in result and int(cols[0],16)==0 and int(cols[4],16)==len(content),
              'Unexpected object layout '+name)
        result[name] = (section,content)
    check(not data,'Anonymous data section '+str(list(data)))
    return result

def check_tables(data,entries):
    """Validate the editable physical layout and callback pointers."""
    check(data['data_consumer_usages']==data['data_consumer_usages_325a'],'Consumer map copy')
    check(data['data_rf_groups_rom']==data['data_rf_groups_ram'],'Radio channel groups')
    # Validate known callback tables without guessing pointers from numerical
    # coincidences. Slot 4 in the vector table contains the device signature.
    # The first two input addresses are mutable HID buffers in RAM.
    callbacks = {'data_ble_hid_hooks', 'data_link_handlers', 'data_adjacent_handler_414ac',
                 'data_event_handlers', 'data_att_request', 'data_lighting_callbacks',
                 'data_input_addresses', 'data_vectors', *TRANSPORTS}
    for name,raw in data.items():
        if name not in callbacks and not name.startswith(('data_callbacks_','data_ble_hooks_')):
            continue
        for index,(pc,) in enumerate(iter_unpack('<I',raw)):
            if name=='data_vectors' and index==4:
                check(pc==0xf5f9bda9,'Vector signature')
                continue
            if name=='data_input_addresses' and index<2:
                check(0x20002418<=pc<0x20008000,'Input report buffer')
                continue
            if not pc and name not in TRANSPORTS:continue
            check(pc in entries,f'{name}[{index}] is not an application entry: {pc:#x}')
    matrix = data['data_led_geometry'][:96]
    check(sorted(i for i in matrix if i!=255)==list(range(84)),'Matrix LED assignments')
    check(sorted(data['data_strip_pairs'])==list(range(84,104)),'Strip LED assignments')
    used = set()
    for bank,r,g,b in iter_unpack('4B',data['data_led_routes']):
        for channel in (r,g,b):
            check(bank<=1 and channel<216 and (bank,channel) not in used,'LED channel')
            used.add((bank,channel))
    for pattern,n in enumerate(data['data_shape_counts']):
        check(n<=25,'Shape too long')
        start = 50*pattern
        for row,col in iter_unpack('2B',data['data_light_shapes'][start:start+2*n]):
            check(row<6 and col<16 and matrix[16*row+col]!=255,'Shape outside LED matrix')
    mv = unpack('<101H',data['data_charge_mv'])
    check(mv[0]==3000 and all(a<b for a,b in zip(mv,mv[1:])),'Battery curve')

def prepare(temp,parts,entries,tool):
    """Return input section names and hashes to verify final placement."""
    compile_resources(temp,parts,tool)
    compiled = objects(temp,tool)
    sections,hashes,data = {},{},{}
    for start,size,label,module,kind in parts:
        check(kind in ('DATA','C_TABLE'),'Untranslated code '+label)
        symbol = label
        if kind=='DATA':
            symbol = f'data_pad_{start:05x}'
        elif label=='data_vectors':
            symbol = 'vector_table'
        elif module in ('strings','usb') and label not in TRANSPORTS:
            symbol = label.removeprefix('data_')
        section,content = compiled.pop(symbol)
        check(len(content)==size,'Fixed resource size '+symbol)
        if kind=='DATA':
            check(not any(content),'Nonzero padding '+symbol)
        elif module=='datanext':
            check(section==f'.air.{start:05x}','Misplaced data '+symbol)
        elif module=='strings':
            check(section==f'.msg_{start:05x}','Misplaced message '+symbol)
        if label.startswith('data_switch_'):
            for delta, in iter_unpack('<i',content):
                pc = 0x13000+start+delta
                check(pc%2==0 and 0x15418<=pc<0x55172,'Switch table target '+label)
        if label.startswith('data_attrs_'):
            for n,uuid,flags,handle,value in iter_unpack('<IIHHI',content):
                check(n==2 and uuid%4==0 and 0x596ac<=uuid<=0x59770 and not handle,
                      'GATT attribute '+label)
        sections[start] = section
        hashes[start] = sha(content)
        data[label] = content
    check(not compiled,'Unassigned resources '+str(list(compiled)))
    check_tables(data,entries)
    return sections, hashes
