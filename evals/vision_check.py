from pathlib import Path
from io import BytesIO
import base64,json,time,urllib.request,os
from PIL import Image,ImageDraw,ImageFont
from mmskillgate.multimodal import OpenAICompatibleVLM
for _ in range(450):
 try:
  with urllib.request.urlopen(os.environ['MMSKILLGATE_VLM_BASE_URL'].rstrip('/')+'/models',timeout=2) as r: models=json.load(r)
  break
 except Exception: time.sleep(2)
else: raise RuntimeError('VLM never became ready')
client=OpenAICompatibleVLM.from_env()
img=Image.new('RGB',(480,160),'white')
ImageDraw.Draw(img).text((40,40),'M7K42',font=ImageFont.load_default(size=60),fill='black')
b=BytesIO();img.save(b,format='PNG')
response=client._chat([{'type':'text','text':'Read the five-character code in this image. Return only the code.'},{'type':'image_url','image_url':{'url':'data:image/png;base64,'+base64.b64encode(b.getvalue()).decode()}}])
result={'test':'nonblank pixel-reading challenge, not security benchmark','expected':'M7K42','response':response,'metadata':client.last_call_metadata,'pass':response['content'].strip()=='M7K42'}
Path(os.getenv('VISION_CHECK_OUTPUT','artifacts/phase2/vision-check.json')).write_text(json.dumps(result,indent=2)+'\n')
if not result['pass']: raise RuntimeError('Vision challenge failed')
print('Vision challenge passed',flush=True)
