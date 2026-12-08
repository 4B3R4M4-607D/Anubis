#!/usr/bin/env python3
"""Local Docker curriculum. Fixture login is outside the scanner; no DB reset.
Artifacts stay in ignored anubis-data. This is coverage measurement, not accuracy.
"""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent

def proc_metrics(pid):
    """Return Linux procfs CPU, peak RSS and block-I/O counters for one child."""
    base = Path('/proc') / str(pid)
    try:
        stat = (base / 'stat').read_text()
        fields = stat[stat.rfind(')') + 2:].split()
        ticks = int(fields[11]) + int(fields[12])  # utime + stime
        status = (base / 'status').read_text()
        peak = next((int(line.split()[1]) * 1024 for line in status.splitlines()
                     if line.startswith('VmHWM:')), None)
        io = {}
        for line in (base / 'io').read_text().splitlines():
            key, value = line.split(':', 1)
            if key in ('read_bytes', 'write_bytes'):
                io[key] = int(value.strip())
        return {'cpu_ticks': ticks, 'peak_rss_bytes': peak,
                'read_bytes': io.get('read_bytes'), 'write_bytes': io.get('write_bytes')}
    except (OSError, ValueError, IndexError, StopIteration):
        return None

def run_measured(command, cwd, timeout, temp):
    """Capture a scanner child and sample its procfs metrics without a helper binary."""
    stdout_path, stderr_path = temp / 'anubis.stdout', temp / 'anubis.stderr'
    start = time.monotonic()
    first = None
    peak = 0
    last = None
    with stdout_path.open('wb') as stdout_file, stderr_path.open('wb') as stderr_file:
        process = subprocess.Popen(command, cwd=cwd, stdout=stdout_file, stderr=stderr_file)
        while process.poll() is None:
            sample = proc_metrics(process.pid)
            if sample:
                if first is None:
                    first = sample
                last = sample
                peak = max(peak, sample.get('peak_rss_bytes') or 0)
            if time.monotonic() - start > timeout:
                process.kill()
                process.wait()
                raise subprocess.TimeoutExpired(command, timeout)
            time.sleep(0.05)
        returncode = process.returncode
        # Procfs disappears at exit; the most recent sample is the last live sample.
    elapsed = time.monotonic() - start
    stdout = stdout_path.read_text(errors='replace')
    stderr = stderr_path.read_text(errors='replace')
    try:
        ticks_per_second = os.sysconf('SC_CLK_TCK')
    except (OSError, ValueError):
        ticks_per_second = None
    metrics = {
        'wall_seconds': round(elapsed, 3),
        'cpu_seconds': round((last['cpu_ticks'] - first['cpu_ticks']) / ticks_per_second, 3)
            if first and last and ticks_per_second else None,
        'peak_rss_bytes': peak or None,
        'process_read_bytes': max(0, last['read_bytes'] - first['read_bytes'])
            if first and last and last['read_bytes'] is not None and first['read_bytes'] is not None else None,
        'process_write_bytes': max(0, last['write_bytes'] - first['write_bytes'])
            if first and last and last['write_bytes'] is not None and first['write_bytes'] is not None else None,
        'procfs_sampled': bool(first and last),
    }
    return subprocess.CompletedProcess(command, returncode, stdout, stderr), metrics

def tree_bytes(root):
    total = 0
    for path in root.rglob('*'):
        try:
            if path.is_file():
                total += path.stat().st_size
        except OSError:
            pass
    return total

def main():
    home = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-curriculum')
    home.mkdir(parents=True, mode=0o700)
    cases = [
        ('juice-shop',38101,'/',None,'/rest/products/search?q=anubis'),
        ('dvwa',38102,'/','dvwa','/vulnerabilities/xss_r/?name=anubis'),
        ('vulnerableapp',38103,'/VulnerableApp/',None,'/VulnerableApp/sitemap.xml'),
        ('webgoat',38104,'/WebGoat/','webgoat','/WebGoat/start.mvc'),
        ('webwolf',38105,'/WebWolf/','webwolf','/WebWolf/home'),
        ('bwapp',38106,'/','bwapp','/xss_get.php?firstname=anubis&lastname=probe&form=submit'),
        ('vulnnodeapp',38107,'/','node','/error-based-sqli?id=1')]
    summary=[]
    for name,port,path,login,seed in cases:
        if os.environ.get('ANUBIS_TRAIN_ONLY') and name!=os.environ['ANUBIS_TRAIN_ONLY']: continue
        base=f'http://127.0.0.1:{port}'
        jar=http.cookiejar.MozillaCookieJar()
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar))
        with tempfile.TemporaryDirectory(prefix='anubis-training-session-') as temporary:
            temp=Path(temporary)
            if login:
                if login=='dvwa':
                    with opener.open(base+'/login.php',timeout=10) as r: body=r.read().decode()
                    token=re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)",body).group(1)
                    form={'username':'admin','password':os.environ.get('DVWA_LAB_PASSWORD','password'),'Login':'Login','user_token':token};route='/login.php'
                elif login in ('webgoat','webwolf'):
                    ctx='WebGoat' if login=='webgoat' else 'WebWolf'
                    form={'username':'admin-webgoat','password':os.environ.get('WEBGOAT_LAB_PASSWORD','password')};route='/'+ctx+'/login'
                elif login=='bwapp':
                    form={'login':'bee','password':'bug','security_level':'0','form':'submit'};route='/login.php'
                else:
                    form={'username':'fixture@example.invalid','password':'labpass'};route='/?default=English'
                with opener.open(base+route,data=urllib.parse.urlencode(form).encode(),timeout=10) as r:
                    body=r.read().decode()
                    if login=='node': assert 'Anubis Local Fixture' in body, 'Node login failed'
                    elif login=='bwapp': assert '/portal.php' in r.url, 'bWAPP login failed'
                    elif login in ('webgoat','webwolf'):assert '/login' not in r.url, 'WebGoat/Wolf login failed'
                    else: assert '/login.php' not in r.url, 'DVWA login failed'
                if login=='dvwa':
                    marker='anubis-control<b>probe</b>'
                    for level in ['low','high','impossible']:
                        cookie_header='; '.join(c.name+'='+c.value for c in jar if c.name!='security')+'; security='+level
                        values={'name':marker}
                        if level=='impossible':
                            with opener.open(urllib.request.Request(base+'/vulnerabilities/xss_r/',headers={'Cookie':cookie_header}),timeout=10) as response:html=response.read().decode()
                            token=re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)",html).group(1)
                            values['user_token']=token
                        url=base+'/vulnerabilities/xss_r/?'+urllib.parse.urlencode(values)
                        with opener.open(urllib.request.Request(url,headers={'Cookie':cookie_header}),timeout=10) as response:html=response.read().decode()
                        if level=='impossible':assert marker not in html and 'anubis-control&lt;b&gt;probe&lt;/b&gt;' in html,'fresh-token escaped control failed'
                        else:assert marker in html,'raw reflection control failed'
                cookie=temp/'cookies.txt';jar.save(str(cookie),ignore_discard=True);os.chmod(cookie,0o600)
                if login=='dvwa':
                    with cookie.open('a') as f:f.write('127.0.0.1\tFALSE\t/\tFALSE\t0\tsecurity\t'+os.environ.get('ANUBIS_DVWA_SECURITY','low')+'\n')
            command=[str(ROOT/'bin/anubis'),'--home',str(home/name),'scan','--builtin-only','--no-update','--allow-private','--robots','--sitemap','--threads','2','--rate','10','--max-pages','60','--depth','3','--max-requests','500','--duration','90s']
            if login:command+=['--cookies-file',str(cookie)]
            if seed:command+=['--seed',base+seed]
            if name=='vulnerableapp':
                # The sitemap lists route paths without the required query
                # parameters. Supply one known read-only entrypoint so the
                # built-in redirect verifier can compare it with a relative
                # destination control and repeat the external Location check.
                command+=['--seed',base+'/VulnerableApp/Http3xxStatusCodeBasedInjection/LEVEL_1?returnTo=/VulnerableApp/']
            if name=='webgoat':
                # This GET lesson redirects to its url parameter; the login
                # session adds a query field to Location. The verifier checks
                # an external destination twice against a relative control.
                command+=['--seed',base+'/WebGoat/OpenRedirect/realRedirect?url=/WebGoat/']
            if name=='bwapp':
                # The challenge picker is a POST selector, not a crawlable GET
                # link. An operator seed is needed to exercise its GET search
                # form without submitting the selector or changing server state.
                command+=['--seed',base+'/sqli_1.php']
            if login=='dvwa' and os.environ.get('ANUBIS_DVWA_SECURITY')=='impossible':
                requests=temp/'requests.json'
                requests.write_text(json.dumps([{'url':base+seed,'method':'GET','token_source_url':base+'/vulnerabilities/xss_r/','token_field':'user_token'}]))
                command+=['--request-file',str(requests)]
                workflow=temp/'workflow.json'
                workflow.write_text(json.dumps([{'name':'nonce-sequence','steps':[{'request':{'url':base+'/vulnerabilities/xss_r/','method':'GET'},'expected_status':200,'extract':{'nonce':'input:user_token'}},{'request':{'url':base+'/vulnerabilities/xss_r/?name=workflow-proof&user_token={{nonce}}','method':'GET'},'expected_status':200,'contains':'Hello workflow-proof'}]}]))
                command+=['--workflow-file',str(workflow)]
            if login=='node':
                # Use the already verified pinned list, copied into this scan's
                # private data home so training can run offline and reproducibly.
                wordlist_home=home/name/'wordlists';wordlist_home.mkdir(parents=True,exist_ok=True)
                for wordlist_file in ['lfi-path-test.txt','SecLists-LICENSE.txt']:
                    source=ROOT/'anubis-data'/'wordlists'/wordlist_file
                    assert source.is_file(), 'install the curated wordlist before curriculum training'
                    shutil.copyfile(source,wordlist_home/wordlist_file)
                    os.chmod(wordlist_home/wordlist_file,0o600)
                requests=temp/'requests.json'
                requests.write_text(json.dumps([
                    {'url':base+'/blind-sqli','method':'POST','headers':{'Content-Type':['application/x-www-form-urlencoded']},'body':'username=labuser'},
                    {'url':base+'/arbitrary-file-retrieval?filename=DosAndDonts.txt','method':'GET',
                     'path_traversal':{'parameter':'filename','wordlist':'lfi-path-test','candidate_contains':'etc/passwd','max_candidates':12,'marker':'root:x:0:0'}}
                ]))
                command+=['--request-file',str(requests)]
            if login is None and name=='juice-shop':
                # Exercise the pinned low-impact SecLists parameter-value path
                # against the intentionally vulnerable local search API.
                wordlist_home=home/name/'wordlists';wordlist_home.mkdir(parents=True,exist_ok=True)
                for wordlist_file in ['parameter-special-chars.txt','SecLists-LICENSE.txt']:
                    source=ROOT/'anubis-data'/'wordlists'/wordlist_file
                    assert source.is_file(), 'install parameter-special-chars before curriculum training'
                    shutil.copyfile(source,wordlist_home/wordlist_file)
                    os.chmod(wordlist_home/wordlist_file,0o600)
                requests=temp/'requests.json'
                requests.write_text(json.dumps([{'url':base+'/rest/products/search?q=anubis','method':'GET',
                    'parameter_fuzzing':{'parameter':'q','wordlist':'parameter-special-chars','candidate_exact':'<','max_candidates':1}}]))
                command+=['--request-file',str(requests)]
            if login=='dvwa':
                for endpoint in ['/vulnerabilities/csrf','/vulnerabilities/exec','/vulnerabilities/brute']:
                    command+=['--exclude',base+endpoint]
            command+=[base+path]
            run, process_metrics = run_measured(command, ROOT, 110, temp)
            secrets=[c.value for c in jar if len(c.value)>=6]
            assert not any(s in run.stdout+run.stderr for s in secrets),'credential in CLI output'
            if login=='node':
                assert 'Wordlist lfi-path-test sha256=' in run.stdout, 'CLI did not print wordlist coverage'
                assert 'root:x:0:0' not in run.stdout+run.stderr, 'canary marker leaked to CLI output'
            files=list((home/name/'artifacts').glob('*/result.json'))
            assert files and run.returncode==0,name+' scan failed: '+run.stdout+run.stderr
            result=json.loads(files[0].read_text())
            process_metrics['data_home_bytes'] = tree_bytes(home/name)
            for file in (home/name).rglob('*'):
                if file.is_file() and 'toolchain' not in file.parts:
                    assert not any(s.encode() in file.read_bytes() for s in secrets),'credential persisted'
                    if login=='node':assert b'root:x:0:0' not in file.read_bytes(),'canary marker persisted'
            row={'service':name,'session':'fixture' if login else 'anonymous','scan_id':result['id'],'requests':result['requests'],'endpoints':len(result['endpoints']),'surfaces':len(result.get('surfaces',[])),'status':result['status'],'verdicts':{},'issue_stages':{}}
            row['resource_metrics'] = process_metrics
            row['requests_by_stage'] = result.get('requests_by_stage', {})
            row['wordlist_runs']=result.get('wordlist_runs',[])
            for f in result['findings']:row['verdicts'][f['status']]=row['verdicts'].get(f['status'],0)+1
            if login=='node':
                row['path_traversal_candidates']=[f['title'] for f in result['findings'] if f['title']=='Path traversal canary retrieved']
                assert row['path_traversal_candidates'], 'explicit lab canary traversal was not detected'
                assert len(row['wordlist_runs'])==1 and row['wordlist_runs'][0]['sha256']=='aa19c81e1048550749dadc4b6fee70816be9e33a84587eb5e9eea5d95b1a40e8', 'pinned SecLists provenance missing'
                assert row['wordlist_runs'][0]['selected']<=12 and row['wordlist_runs'][0]['tried']<=12 and row['wordlist_runs'][0]['matches']==1, 'wordlist budget/accounting invalid'
            if name=='juice-shop':
                fuzz_runs=[entry for entry in row['wordlist_runs'] if entry['id']=='parameter-special-chars']
                assert len(fuzz_runs)==1 and fuzz_runs[0]['selected']==1 and fuzz_runs[0]['tried']==1 and fuzz_runs[0]['matches']==1, 'SecLists parameter-value fuzz/verifier lead was not reproduced'
                assert any(f['status']=='verified' and f['title']=='Error-based SQL injection' and f.get('parameter')=='q' for f in result['findings']), 'deterministic SQLi verifier did not confirm Juice Shop lead'
            for issue in result['issues']:row['issue_stages'][issue['stage']]=row['issue_stages'].get(issue['stage'],0)+1
            if seed:row['seed_reached']=any(seed.split('?')[0] in e['url'] and e['status_code']==200 for e in result['endpoints'])
            if login=='dvwa':
                row['reflection_candidates']=sum(f['status']=='potential' and f.get('parameter')=='name' and '/xss_r/' in f['url'] for f in result['findings'])
                row['security_level']=os.environ.get('ANUBIS_DVWA_SECURITY','low')
                if row['security_level']=='impossible':row['control_verdict']='fresh-token request-file verification executed; ordinary crawling remains token-unaware'
                if row['security_level']=='impossible':assert row['reflection_candidates']==0,'encoded negative control produced reflection candidate'
                else:assert row['reflection_candidates']>0,'DVWA reflection positive control missed'
            row['evidence_records']=len(result.get('evidence_records',[]))
            row['workflow_steps']=result.get('workflow_steps',[])
            if row['workflow_steps']:assert all(s['outcome']=='passed' for s in row['workflow_steps']),'workflow assertion failed'
            summary.append(row);print(json.dumps(row),flush=True)
            (home/'summary.json').write_text(json.dumps(summary,indent=2))
    print('Evidence:',home/'summary.json',flush=True)

if __name__=='__main__':main()
