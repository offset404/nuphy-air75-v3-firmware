"""Independent processes avoid sharing hooks. No external input or device."""
import os,subprocess,sys,json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
dst=root/'build'/'runs'
def main():
    dst.mkdir(parents=True,exist_ok=True)
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONHASHSEED='0')
    jobs={}
    for name in ('readable','develop','growth'):
        with (dst/(name+'.log')).open('w') as f:
            jobs[name]=subprocess.Popen([sys.executable,'-Bu','l6/measure.py',name],cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT)
    failed=[]
    for name,job in jobs.items():
        if job.wait()!=0:
            failed.append(name)
            print((dst/(name+'.log')).read_text()[-1500:])
        else:print('PASS full paired run',name,flush=True)
    if failed:raise RuntimeError(failed)
if __name__=='__main__':main()
