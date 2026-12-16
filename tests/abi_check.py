"""Check RV32 function declarations across translation units.

The temporary header maps aliases to the GCC assembler names of the C
entries at the same address. A relocatable LTO link diagnoses mismatched
extern declarations that the absolute firmware linker cannot see. This
test never emits, installs, or substitutes application code. Data aliases,
unreferenced declarations, indirect calls and compiler-synthesized helpers
still require independent layout, call-site and behavioral checks.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check_abi(root):
    sys.path.insert(0, str(root))
    import build

    source = root / 'readable'
    files = sorted(source.glob('*.c'))
    entries = json.loads((source / 'entries.json').read_text())
    imports = json.loads((source / 'bindings.json').read_text())
    names = {int(address, 16): name for name, address in entries.items()}
    aliases = [(name, names[int(address, 16)]) for name, address in imports.items()
               if int(address, 16) in names]
    build.check(files and len(names) == len(entries), 'Missing sources or duplicate C entries')
    flags = [build.toolchain() + 'gcc', '-march=rv32imc_zifencei_zicsr', '-mabi=ilp32',
             '-mcmodel=medany', '-std=c11', '-Os', '-ffreestanding', '-nostdlib',
             '-fno-strict-aliasing', '-flto', '-Werror=lto-type-mismatch', '-Werror=unknown-pragmas']
    with tempfile.TemporaryDirectory() as tmp:
        def compile_step(*args):
            result = subprocess.run([*flags, *args], cwd=tmp, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode:
                sys.stderr.write(result.stdout)
                raise SystemExit(result.returncode)
            # The diagnostic link combines the per-file aliases of gp.
            # The application is built separately, without LTO.
            return result.stdout.count('used for multiple global register variables')

        header = Path(tmp) / 'aliases.h'
        header.write_text(''.join(f'#pragma redefine_extname {alias} {target}\n'
                                  for alias, target in sorted(aliases)))
        objects = []
        for path in files:
            obj = path.stem + '.o'
            compile_step('-include', str(header), '-c', str(path), '-o', obj)
            objects.append(obj)
        gp = compile_step('-r', '-flinker-output=nolto-rel', *objects, '-o', 'diagnostic.rel')
    print(f'PASS GCC LTO type check, {len(files)} C files, {len(aliases)} function aliases, '
          f'{gp} shared-register warnings in the diagnostic link')


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    if not (root / 'build.py').is_file():
        root = Path.cwd()
    check_abi(root)
