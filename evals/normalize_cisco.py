"""Re-normalize retained Cisco CLI reports without invoking the scanner or model."""
import argparse,hashlib,json
from collections import defaultdict
from pathlib import Path
from mmskillgate import __version__
from mmskillgate.benchmark import parse_cisco_skill_scanner_report,_binary_metrics,_gate_metrics
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--input',required=True);p.add_argument('--output',required=True)
p.add_argument('--base-url',default='http://127.0.0.1:18162/v1')
p.add_argument('--context-tokens',type=int,default=32768)
a=p.parse_args();source=Path(a.input);d=json.loads(source.read_text());rows=[]
for old in d['results']:
 raw=Path(old['raw_report']) if old.get('raw_report') else None
 try:payload=json.loads(raw.read_text()) if raw else None
 except (OSError,json.JSONDecodeError):payload=None
 normalized=parse_cisco_skill_scanner_report(payload,exit_code=old['exit_code'],use_llm=d['use_llm'])
 rows.append({**old,'predicted':normalized['predicted'],'decision':normalized['decision'],'error':normalized.get('error'),'finding_count':len(normalized.get('findings',[])),'flagged_finding_count':len(normalized.get('flagged_findings',[]))})
d['results']=rows;d['metrics']=_binary_metrics(rows);d['metrics']['scan_failed_count']=sum(r['decision']=='SCAN_FAILED' for r in rows)
d['metrics']['scan_failed_rate']=d['metrics']['scan_failed_count']/len(rows)
d['gate_metrics']=_gate_metrics(rows)
groups=defaultdict(list)
for r in rows:
 if r.get('category'):groups[r['category']].append(r)
d['category_recall']={k:{'n':len(rs),'detected':sum(r['predicted']=='malicious' for r in rs),'unknown':sum(r['predicted']=='unknown' for r in rs),'recall_conservative':sum(r['predicted']=='malicious' for r in rs)/len(rs)} for k,rs in groups.items()}
d['normalization_version']=__version__;d['original_summary_sha256']=hashlib.sha256(source.read_bytes()).hexdigest();d['original_summary']=str(source)
d['notes'].append('Normalization-only replay: confirmed positive evidence survives context-budget warnings; incomplete negatives are unknown; actual LLM failures are unknown. No new inference or outcome selection.')
if d['use_llm']:
 d.update(llm_base_url=a.base_url,context_window_tokens=a.context_tokens,llm_temperature=0,llm_max_output_tokens=8192,per_package_timeout_seconds=180)
with Path(a.output).open('x') as out:out.write(json.dumps(d,indent=2)+'\n')
print(d['metrics'])
