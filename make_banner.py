#!/usr/bin/env python3
"""Neon-blue MetaClean-style banner + social preview for clone-guard."""
import os
from PIL import Image, ImageDraw, ImageFont, ImageFilter
W, H = 1280, 640
B = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
R = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
M = '/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf'
CYAN=(0,229,255); BLUE=(0,150,255); WHITE=(240,250,255); RED=(255,45,85)
GREEN=(0,255,170); YELLOW=(255,210,80); MUTED=(150,205,255)
def f(p,s): return ImageFont.truetype(p,s)

im = Image.new('RGB',(W,H),(2,8,24))
glow = Image.new('RGB',(W,H),(0,0,0)); gd = ImageDraw.Draw(glow)
gd.ellipse([-300,-250,600,550], fill=(0,60,140))
gd.ellipse([700,250,1500,900], fill=(0,40,120))
gd.ellipse([350,100,950,600], fill=(0,80,160))
im = Image.blend(im, Image.blend(im, glow.filter(ImageFilter.GaussianBlur(120)), .9), .85)
d = ImageDraw.Draw(im,'RGBA')
for x in range(0,W,72): d.line([(x,0),(x-220,H)], fill=(0,200,255,16), width=2)
for y in range(0,H,72): d.line([(0,y),(W,y)], fill=(0,200,255,9), width=1)
d.rounded_rectangle([8,8,W-8,H-8], radius=28, outline=CYAN+(255,), width=3)

def center(text,y,font,fill,glowc=None):
    w=d.textlength(text,font=font); x=(W-w)/2
    if glowc:
        g=Image.new('RGBA',(W,H),(0,0,0,0)); ImageDraw.Draw(g).text((x,y),text,font=font,fill=glowc+(255,))
        im.paste(Image.alpha_composite(im.convert('RGBA'), g.filter(ImageFilter.GaussianBlur(16))).convert('RGB'),(0,0))
    dd=ImageDraw.Draw(im,'RGBA'); dd.text((x,y),text,font=font,fill=fill+(255,)); return dd

# kicker pill
font=f(B,30); t='AI AGENT SECURITY · FREE · OPEN SOURCE'
w=d.textlength(t,font=font); x0=(W-w)/2-28
d.rounded_rectangle([x0,52,x0+w+56,116],radius=32,outline=CYAN+(255,),width=3,fill=(0,40,80,170))
d.text(((W-w)/2,66),t,font=font,fill=CYAN+(255,))
d=center('clone-guard',140,f(B,118),WHITE,BLUE)
d=center('Opening this repo can RUN MALWARE.',282,f(B,52),RED,(160,0,50))
d=center('Scan it before your AI agent opens it.',356,f(R,44),MUTED)
# verdict pills
pills=[('CLEAN',GREEN),('REVIEW',YELLOW),('TRAP',RED)]
font=f(B,38); widths=[d.textlength(p,font=font)+64 for p,_ in pills]
x=(W-sum(widths)-40)/2
for (p,c),pw in zip(pills,widths):
    d.rounded_rectangle([x,448,x+pw,522],radius=37,outline=c+(255,),width=3,fill=(2,16,40,220))
    tw=d.textlength(p,font=font); d.text((x+(pw-tw)/2,464),p,font=font,fill=c+(255,)); x+=pw+20
d=center('SCORPIO BOYZ NEX',556,f(B,28),MUTED)
os.makedirs(os.path.expanduser('~/workspace/clone-guard/docs'),exist_ok=True)
im.save(os.path.expanduser('~/workspace/clone-guard/docs/banner.png'))
im.save(os.path.expanduser('~/workspace/clone-guard/docs/social-preview.png'))
print('banner done')
