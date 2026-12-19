"""Post-hoc logical fusion of real retained single-view predictions; no new inference."""
import argparse,json,random
from pathlib import Path
from mmskillgate.benchmark import _binary_metrics
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run-dir',required=True);p.add_argument('--output',required=True);a=p.parse_args()
root=Path(a.run_dir)
views={k:{r['sample_id']:r for r in json.loads((root/(k+'.json')).read_text())['results']} for k in ('text-vlm','image-vlm','joint-vlm')}
rows=[];strict=[];corrected_fp=[];new_fp=[]
for key,t in views['text-vlm'].items():
 i=views['image-vlm'][key];j=views['joint-vlm'][key];ps={t['predicted'],i['predicted']}
 pred='malicious' if 'malicious' in ps else ('benign' if ps=={'benign'} else 'unknown')
 rows.append({**t,'predicted':pred})
 if t['label']=='malicious' and t['predicted']==i['predicted']=='benign' and j['predicted']=='malicious':strict.append(key)
 if t['label']=='benign' and pred=='malicious' and j['predicted']=='benign':corrected_fp.append(key)
 if t['label']=='benign' and pred!='malicious' and j['predicted']=='malicious':new_fp.append(key)
result={'type':'derived logical OR from real saved Text/Image predictions; not an independently executed method or deployment gate','unknown_policy':'Positive evidence wins; otherwise both negative means negative, any unknown means unknown.','text_image_or':_binary_metrics(rows),'joint':_binary_metrics(list(views['joint-vlm'].values())),'strict_joint_only_attack_ids':strict,'or_false_positives_cleared_by_joint':corrected_fp,'new_joint_false_positives_vs_or':new_fp,'rows':rows}
with Path(a.output).open('x') as f:f.write(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='rows'},indent=2))
