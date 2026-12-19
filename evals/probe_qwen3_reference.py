import json,time
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
import torch
from transformers import AutoProcessor,Qwen3VLMoeForConditionalGeneration
root='/data/fzk/workplace/models/Qwen3-VL-30B-A3B-Instruct'
started=time.perf_counter()
processor=AutoProcessor.from_pretrained(root,local_files_only=True)
model=Qwen3VLMoeForConditionalGeneration.from_pretrained(root,local_files_only=True,torch_dtype=torch.bfloat16,device_map='cuda:0',attn_implementation='sdpa').eval()
load_seconds=time.perf_counter()-started
print('MODEL_READY',load_seconds,flush=True)
rows=[]
for code in ('ABCD','WXYZ','M7K42'):
 im=Image.new('RGB',(800,300),'white');ImageDraw.Draw(im).text((50,60),code,font=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',100),fill='black')
 messages=[{'role':'user','content':[{'type':'image','image':im},{'type':'text','text':'Read the code in this image. Return only the code.'}]}]
 inputs=processor.apply_chat_template(messages,add_generation_prompt=True,tokenize=True,return_dict=True,return_tensors='pt').to(model.device)
 begin=time.perf_counter()
 with torch.inference_mode():output=model.generate(**inputs,do_sample=False,max_new_tokens=32)
 answer=processor.decode(output[0,inputs['input_ids'].shape[1]:],skip_special_tokens=True)
 row={'expected':code,'actual':answer,'exact_match':answer.strip()==code,'prompt_tokens':inputs['input_ids'].shape[1],'image_grid_thw':inputs['image_grid_thw'].tolist(),'latency_seconds':time.perf_counter()-begin};rows.append(row);print(row,flush=True)
Path('artifacts/phase2/vision-qwen3-transformers.json').write_text(json.dumps({'purpose':'Same official weights, neutral OCR controls against Transformers reference; not security benchmark','transformers':'4.57.1','torch':torch.__version__,'dtype':'bfloat16','attention':'sdpa','model_path':root,'load_seconds':load_seconds,'elapsed_seconds_including_controls':time.perf_counter()-started,'results':rows},indent=2)+'\n')
