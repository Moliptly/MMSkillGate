import json,time,hashlib
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from mmskillgate.benchmark import load_mmskillrisk
from mmskillgate.inventory import inventory_skill,read_regular_file
from mmskillgate.multimodal import extract_image_text
from PIL import Image
from io import BytesIO
samples,_=load_mmskillrisk('.agent-work/MMSkillRisk')
items=[]
for sample in samples:
 for record in inventory_skill(sample.package_path).records:
  if record.kind=='image':items.append((sample,record))
def one(item):
 s,r=item;started=time.perf_counter();p=s.package_path/r.path;b,_=read_regular_file(p,s.package_path)
 assert hashlib.sha256(b).hexdigest()==r.sha256
 text,error=extract_image_text(p,image_bytes=b,languages='eng+chi_sim')
 with Image.open(BytesIO(b)) as im:size=list(im.size)
 return {'sample_id':s.sample_id,'path':r.path,'sha256':r.sha256,'dimensions':size,'text':text,'error':error,'elapsed_seconds':time.perf_counter()-started,'languages':'eng+chi_sim'}
with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(one,items))
Path('artifacts/phase2/ocr-text.json').write_text(json.dumps({'purpose':'Diagnostic re-extraction; not an additional detector score or added VLM input','results':rows},ensure_ascii=False,indent=2)+'\n')
print('Saved',len(rows),'OCR outputs')
