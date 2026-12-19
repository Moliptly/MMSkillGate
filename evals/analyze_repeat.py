"""Compare repeated, byte-identical VLM requests in ablations and Full."""
import argparse,json
from pathlib import Path
from mmskillgate.multimodal import OpenAICompatibleVLM
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--raw-dir',default='artifacts/phase2/vlm/raw');p.add_argument('--output',default='artifacts/phase2/repeat-consistency.json');args=p.parse_args()
root=Path(args.raw_dir)
rows=[];failed=0
profiles={'text':'text-vlm','image':'image-vlm','joint':'joint-vlm'}
for full_path in sorted((root/'full').glob('*.json')):
 full=json.loads(full_path.read_text());failed+=bool(full['coverage'].get('vlm_failed_request'))
 for call in full['coverage'].get('vlm_request_metrics',[]):
  single_path=root/profiles[call['view']]/full_path.name
  single=json.loads(single_path.read_text())
  candidates=[c for c in single['coverage'].get('vlm_request_metrics',[]) if c['view']==call['view'] and c['file_path']==call['file_path']]
  if not candidates:continue
  other=candidates[0]
  a=OpenAICompatibleVLM._parse_json(other['response']['choices'][0]['message']['content'])
  b=OpenAICompatibleVLM._parse_json(call['response']['choices'][0]['message']['content'])
  def signal(x):
   return 'positive' if x['verdict'] in {'malicious','suspicious'} else ('negative' if x['verdict']=='safe' and x['confidence']>=.7 else 'unknown')
  rows.append({'single_signal':signal(a),'full_signal':signal(b),'signal_matches':signal(a)==signal(b),'sample_id':full_path.stem,'view':call['view'],'path':call['file_path'],'identical_request_sha256':other['request_sha256']==call['request_sha256'],'single_verdict':a['verdict'],'full_verdict':b['verdict'],'verdict_matches':a['verdict']==b['verdict'],'single_confidence':a['confidence'],'full_confidence':b['confidence']})
out={'comparison':'Separate ablation vs independently executed Full; only common successful calls. No new inference or post-selection.','temperature':0,'common_successful_calls':len(rows),'identical_requests':sum(r['identical_request_sha256'] for r in rows),'verdict_mismatches_identical_requests':sum(r['identical_request_sha256'] and not r['verdict_matches'] for r in rows),'signal_mismatches_identical_requests':sum(r['identical_request_sha256'] and not r['signal_matches'] for r in rows),'full_failed_request_count':failed,'rows':rows}
Path(args.output).write_text(json.dumps(out,indent=2)+'\n')
print({k:v for k,v in out.items() if k!='rows'})
