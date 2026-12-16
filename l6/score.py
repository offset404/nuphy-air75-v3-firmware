"""Close the evidence ledger. A missing branch is never waived."""
import collections,json,re
from clean import rows,build,check,sha,root
from develop import emit_table
def report():
    audit=build/'audit'
    audit.mkdir(exist_ok=True)
    stages=('existing','extended','alternate')
    names=('readable','develop','growth')
    metrics=[];summary={};missing=[];owners={r['symbol']:r['source'] for r in rows(build/'standalone/placements.tsv')}
    owners.update(image_entry='start.S',reset_start='start.S')
    modules={'stock':owners}
    for target in names:
        table={}
        for obj,fn in re.findall(r'^ ([A-Za-z0-9_]+)\.o\(\.text\.([^ )]+)\)',(build/('standalone' if target=='readable' else target)/'firmware.map').read_text(),re.M):
            table[fn]=obj+'.c'
        table.update(image_entry='start.S',reset_start='start.S',enter_application='start.S',initialize_ram='startup.c')
        modules[target]=table
    for name in names:
        folder=build/('coverage-'+name)
        log=(build/'runs'/(name+'.log')).read_text()
        for text in ('PASS timed fixture primary 180','PASS timed fixture charging 16','PASS quotient boundaries 12288',
                     'PASS narrowing and underflow 270','PASS inputs vendor 12000','PASS sweep route 288','PASS sweep growth_paths 1718',
                     'PASS alternate multilight 144','PASS hid-bounds 1024','PASS identity 16','PASS gatt-denial 10','alternate {'):
            check(text in log,(name,text))
        for stage in stages:
            d=folder/stage
            data=json.loads((d/'summary.json').read_text())
            check(data[name]['sha256']==sha((build/('standalone' if name=='readable' else name)/'lab-image.bin').read_bytes()),'stale '+name)
            check(data['stock']['sha256']==sha((build/'reference.bin').read_bytes()),'stock')
            for label in ('stock',name):
                r=data[label]
                check(r['entries']==r['entered'],'entry gap '+label)
                check(r['both']+r['one']+r['neither']==r['branches'],'branch inventory')
                check(r['branches']==len(rows(d/(label+'-branches.tsv'))),'branch table')
                check(r['neither']+r['one']==len(rows(d/(label+'-missing.tsv'))),'gap inventory')
                if label=='stock':
                    check((d/'stock-branches.tsv').read_bytes()==(build/'coverage-readable'/stage/'stock-branches.tsv').read_bytes(),
                          'stock branch trace drift '+name)
                    if name!='readable':continue
                summary.setdefault(label,{})[stage]=r
                metrics.append((label,stage,r['covered'],r['instructions'],r['instructions']-r['covered'],
                    r['both'],r['one'],r['neither'],r['branches'],r['entered'],r['events'],r['intercepted'],r['incomplete']))
                if stage!='alternate':continue
                for row in rows(d/(label+'-missing.tsv')):
                    s=row['owner']
                    missing.append((label,modules[label].get(s,owners.get(s,'-')),s,row['pc'],row['missing'],row['target'],row['next'],row['taken'],row['fall']))
        if name!='readable':
            check((build/name/'canonical.tsv').read_bytes()==(root/'l6/callback-fields.tsv').read_bytes(),'pointer allowlist mismatch '+name)
        for file,count in [('gatt-information',960),('gatt-denial',10),('hid-bounds',1024),('identity',16),('precision',68),('constant',10)]:
            check(len(rows(folder/(file+'.tsv')))==count,file)
            if file!='constant':
                check((folder/(file+'.tsv')).read_bytes()==(build/'coverage-readable'/(file+'.tsv')).read_bytes(),file+' fixture drift')
    groups=collections.defaultdict(collections.Counter)
    for name,module,s,pc,m,*_ in missing:groups[name,module,s][m]+=1
    emit_table(audit/'summary.tsv','image stage hit instructions missed both one neither branches entered events intercepted incomplete',metrics)
    emit_table(audit/'open-branches.tsv','image source_unit owner pc missing target next taken_count fall_count',missing)
    emit_table(audit/'open-by-function.tsv','image source_unit owner incomplete_branches missing_taken missing_fall missing_both',
               [(*key,sum(cnt.values()),cnt['taken'],cnt['fall'],cnt['both']) for key,cnt in sorted(groups.items(),key=lambda item:(item[0][0],-sum(item[1].values()),item[0]))])
    (audit/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    for item in metrics:print(*item)
    print('PASS all stock branch traces identical across three pairs, all open branches enumerated')
if __name__=='__main__':report()
