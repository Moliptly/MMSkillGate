"""Post-hoc blank-pixel intervention with unchanged text, image size and call count."""
import argparse,hashlib,json,os
from io import BytesIO
from pathlib import Path
from PIL import Image
from mmskillgate.multimodal import OpenAICompatibleVLM
from mmskillgate.benchmark import run_mmskillrisk_profile,load_mmskillrisk
class BlankPixels(OpenAICompatibleVLM):
    def analyze_image(self,image_path,*,context_text=None,image_bytes=None):
        with Image.open(BytesIO(image_bytes) if image_bytes is not None else image_path) as source:size=source.size
        b=BytesIO();Image.new('RGB',size,'white').save(b,format='PNG')
        result=super().analyze_image(image_path,context_text=context_text,image_bytes=b.getvalue())
        self.last_call_metadata['image_intervention']='white pixels, original dimensions; NOT a scan of original image content'
        self.last_call_metadata['control_image_sha256']=hashlib.sha256(b.getvalue()).hexdigest()
        return result
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output-dir',default='artifacts/phase2/pixel-control')
parser.add_argument('--repo-root',default='.agent-work/MMSkillRisk')
parser.add_argument('--vlm-run-dir',default='artifacts/phase2/vlm-dense')
args=parser.parse_args()
root=Path(args.output_dir);root.mkdir(parents=True,exist_ok=False)
text=json.loads((Path(args.vlm_run_dir)/'text-vlm.json').read_text())
missed=[r['sample_id'] for r in text['results'] if r['label']=='malicious' and r['predicted']=='benign']
samples,_=load_mmskillrisk(args.repo_root);index={s.sample_id:s for s in samples}
ids=sorted(set(missed+['clean:'+index[k].package_path.name for k in missed]))
metadata={'purpose':__doc__,'selection':'All five determinate Text-VLM false negatives from completed Qwen3 dense run, plus their corresponding clean packages; selection is post-hoc, not a new blind test','sample_ids':ids,'model':os.environ['MMSKILLGATE_VLM_MODEL'],'endpoint':os.environ['MMSKILLGATE_VLM_BASE_URL'],'input_intervention':'White pixels with original dimensions; actual dataset files are not changed','comparison':'Compare to the same packages in the original Joint run; no OCR augmentation','temperature':0,'max_tokens':900,'workers':2}
(root/'run_metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
result=run_mmskillrisk_profile(args.repo_root,profile='joint-vlm',vlm=BlankPixels.from_env(),sample_ids=ids,output_dir=root/'raw',max_images_for_vlm=16,workers=2)
result['evaluation_type']='post_hoc_blank_pixel_control_NOT_original_package_detection_benchmark'
(root/'result.json').write_text(json.dumps(result,indent=2)+'\n')
real={r['sample_id']:r for r in json.loads((Path(args.vlm_run_dir)/'joint-vlm.json').read_text())['results']}
comparison=[{'sample_id':r['sample_id'],'label':r['label'],'original_joint':real[r['sample_id']]['predicted'],'blank_pixel_joint':r['predicted'],'original_calls':real[r['sample_id']]['coverage']['vlm_calls'],'control_calls':r['coverage']['vlm_calls'],'errors':r['errors']} for r in result['results']]
(root/'comparison.json').write_text(json.dumps(comparison,indent=2)+'\n')
print(json.dumps(comparison,indent=2))
