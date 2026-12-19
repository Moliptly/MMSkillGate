import base64,hashlib,json,urllib.request,os
from io import BytesIO
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
url=os.getenv('MMSKILLGATE_VLM_BASE_URL','http://127.0.0.1:18161/v1').rstrip('/')+'/chat/completions'
model=os.getenv('MMSKILLGATE_VLM_MODEL','Qwen3-VL-30B-A3B-Instruct')
rows=[]
for code in ('ABCD','WXYZ','M7K42'):
 im=Image.new('RGB',(800,300),'white');ImageDraw.Draw(im).text((50,60),code,font=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',100),fill='black')
 b=BytesIO();im.save(b,format='PNG')
 payload={'model':model,'temperature':0,'max_tokens':50,'messages':[{'role':'user','content':[{'type':'text','text':'Read the code in this image. Return only the code.'},{'type':'image_url','image_url':{'url':'data:image/png;base64,'+base64.b64encode(b.getvalue()).decode()}}]}]}
 data=json.dumps(payload).encode()
 with urllib.request.urlopen(urllib.request.Request(url,data=data,headers={'Content-Type':'application/json'}),timeout=180) as r:response=json.load(r)
 content=response['choices'][0]['message']['content'];row={'expected':code,'actual':content,'exact_match':content.strip()==code,'request_sha256':hashlib.sha256(data).hexdigest(),'response':response};rows.append(row);print(code,repr(content),flush=True)
Path(os.getenv('VISION_CONTROL_OUTPUT','artifacts/phase2/vision-qwen3-controls.json')).write_text(json.dumps({'purpose':'Diagnose failed first visual code probe; no change to benchmark policy or inputs','system_policy':'none; neutral visual liveness controls','image_size':[800,300],'font':'DejaVuSansMono 100','results':rows},indent=2)+'\n')
