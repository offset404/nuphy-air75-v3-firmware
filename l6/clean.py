"""Produce a source-only project and test layout changes in fresh trees."""
import csv,sys,subprocess,json,shutil,tempfile,difflib
from pathlib import Path
import develop
from build import check,sha
root=develop.root
sys.path.insert(0,str(root/'tests'))
build=root/'build'

def source(dest):
    # Copy only the files required by the two source builds.
    paths = [Path('build.py'), Path('Makefile'), Path('l6/develop.py')]
    paths.extend(f.relative_to(root) for f in (root/'readable').iterdir()
                 if f.suffix in {'.c', '.h', '.py', '.json', '.S', '.tsv'})
    paths.extend(Path('src')/name for name in develop.data_build.SOURCES)
    for relative in paths:
        target = dest/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root/relative, target)
    check(len(list(dest.rglob('*.c')))==134 and len(list(dest.rglob('*.h')))==35,'source inventory')

def edit(project):
    changes=[]
    def replace(file,before,after):
        f=project/file
        old=f.read_text()
        check(old.count(before)==1,'growth precondition '+file)
        new=old.replace(before,after)
        changes.extend(difflib.unified_diff(old.splitlines(True),new.splitlines(True),'a/'+file,'b/'+file))
        f.write_text(new)
    replace('readable/ram_base.c','    if (out && in) while (n--) *out++=*in++;','''    if (!out || !in) return;
    /* Four explicit forward copies, also preserving overlap behavior. */
    while (n >= 4) {
        out[0]=in[0];
        out[1]=in[1];
        out[2]=in[2];
        out[3]=in[3];
        out+=4;
        in+=4;
        n-=4;
    }
    while (n--) *out++=*in++;''')
    replace('readable/profile_io.c','''uint16_t read_item_u16(unsigned offset)
{
    uint16_t value=0;
    read_nv(&value,offset,sizeof value);
    return value;
}''','''static __attribute__((noinline)) uint16_t decode_le_option(uint8_t lo,uint8_t hi)
{
    return (uint16_t)(lo + ((uint16_t)hi << 8));
}
uint16_t read_item_u16(unsigned offset)
{
    _Alignas(2) uint8_t octets[2]={0,0};
    read_nv(octets,offset,sizeof octets);
    return decode_le_option(octets[0],octets[1]);
}''')
    return ''.join(changes)
def rows(path):
    with path.open() as f:return list(csv.DictReader(f,delimiter='\t'))
def compile_project(project):
    check(not (project/'build').exists() and not list(project.rglob('*.bin')),'not clean')
    subprocess.run(['make','PYTHON='+sys.executable],cwd=project,check=True)
    return project/'build/develop'
def verify():
    normal=build/'develop';grown=build/'growth'
    with tempfile.TemporaryDirectory(dir=build) as tmp:
        isolated=Path(tmp)
        clean=isolated/'baseline';changed=isolated/'growth'
        source(clean);source(changed)
        patch=edit(changed)
        baseline=compile_project(clean)
        keys=['lab-image.bin','firmware.elf','symbols.tsv','pointers.tsv','aliases.tsv','firmware.ld']
        for k in keys:check((normal/k).read_bytes()==(baseline/k).read_bytes(),'clean mismatch '+k)
        print('PASS independent clean link',keys,flush=True)
        modified=compile_project(changed)
        original={r['symbol']:r for r in rows(normal/'symbols.tsv')}
        after={r['symbol']:r for r in rows(modified/'symbols.tsv')}
        fixed={r['symbol']:r for r in rows(build/'standalone/placements.tsv')}
        check(after.keys()==original.keys(),'symbol loss')
        delta=[(s,original[s]['runtime'],r['runtime'],original[s]['size'],r['size']) for s,r in after.items()]
        slots={s:dict(before=int(original[s]['size']),after=int(after[s]['size']),stock=int(after[s]['stock_size']),
                      fixed_free=int(fixed[s]['free'])) for s in ('copy_bytes','read_item_u16')}
        check(all(s['fixed_free']==0 and s['after']>s['stock'] for s in slots.values()),str(slots))
        check('decode_le_option' in (modified/'firmware.map').read_text(),'new helper absent')
        moved=sum(a!=b for s,a,b,n,m in delta)
        callbacks=sum(a['runtime']!=b['runtime'] for a,b in zip(rows(normal/'pointers.tsv'),rows(modified/'pointers.tsv')))
        check(moved and callbacks,'no address changes')
        grown.mkdir(exist_ok=True)
        for f in modified.iterdir():
            if f.is_file():shutil.copy2(f,grown/f.name)
        (grown/'growth.patch').write_text(patch)
        develop.emit_table(grown/'delta.tsv','symbol previous next before_size after_size',delta)
        result=dict(compared=keys,baseline=sha((baseline/'lab-image.bin').read_bytes()),
                    growth=sha((grown/'lab-image.bin').read_bytes()),moved_vs_develop=moved,
                    changed_callbacks=callbacks,edits=slots)
        (grown/'proof.json').write_text(json.dumps(result,indent=2)+'\n')
        print('PASS growth',result)
if __name__=='__main__':verify()
