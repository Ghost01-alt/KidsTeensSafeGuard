import random, math
from PIL import Image, ImageDraw, ImageFilter, ImageFont
random.seed(7)
W,H=1920,1200
img=Image.new("RGB",(W,H),(4,9,20))
# gradient base
px=img.load()
for y in range(H):
    for x in range(0,W,1):
        t=y/H; cx=(x-W*0.7)/W
        r=int(4+6*(1-t)); g=int(9+14*(1-t)+6*max(0,0.5-abs(cx))); b=int(20+26*(1-t)+10*max(0,0.5-abs(cx)))
        px[x,y]=(r,g,b)
# glow layer
glow=Image.new("RGB",(W,H),(0,0,0))
gd=ImageDraw.Draw(glow)
traces=Image.new("RGBA",(W,H),(0,0,0,0))
td=ImageDraw.Draw(traces)
def trace(color, width):
    x=random.randint(-100,W); y=random.randint(-100,H)
    pts=[(x,y)]
    d=random.choice([(1,0),(-1,0),(0,1),(0,-1)])
    for _ in range(random.randint(3,8)):
        L=random.randint(60,260)
        x+=d[0]*L; y+=d[1]*L
        pts.append((x,y))
        if random.random()<0.6:
            # 45 degree bend
            s=random.choice([1,-1]); L2=random.randint(30,120)
            if d[0]==0:
                x+=s*L2; y+=L2*d[1]
            else:
                x+=L2*d[0]; y+=s*L2
            pts.append((x,y))
        if d[0]==0: d=(random.choice([1,-1]),0)
        else: d=(0,random.choice([1,-1]))
    td.line(pts, fill=color, width=width, joint="curve")
    for p in (pts[0],pts[-1]):
        r=random.choice([4,5,7])
        td.ellipse([p[0]-r,p[1]-r,p[0]+r,p[1]+r], outline=color, width=2)
        gd.ellipse([p[0]-r,p[1]-r,p[0]+r,p[1]+r], fill=color[:3])
    gd.line(pts, fill=color[:3], width=width+1)
for i in range(70):
    c=random.choice([(0,200,255,70),(0,160,255,55),(40,230,200,50),(120,90,255,45)])
    trace(c, random.choice([1,2,2,3]))
# chips
for i in range(9):
    x=random.randint(40,W-200); y=random.randint(40,H-160)
    w=random.randint(70,150); h=random.randint(60,130)
    td.rectangle([x,y,x+w,y+h], outline=(0,210,255,80), width=2, fill=(6,20,40,120))
    for k in range(x+10,x+w-6,14):
        td.line([(k,y-10),(k,y)],fill=(0,210,255,70),width=2)
        td.line([(k,y+h),(k,y+h+10)],fill=(0,210,255,70),width=2)
    for k in range(y+10,y+h-6,14):
        td.line([(x-10,k),(x,k)],fill=(0,210,255,70),width=2)
        td.line([(x+w,k),(x+w+10,k)],fill=(0,210,255,70),width=2)
# faint code rain columns
try:
    font=ImageFont.truetype("/usr/share/fonts/truetype/sand-box/google/JetBrains Mono/JetBrainsMono-VariableFont_wght.ttf",18)
except Exception:
    font=ImageFont.load_default()
chars="01{}<>/=;$#[]()"
for col in range(0,W,46):
    if random.random()<0.55: continue
    y=random.randint(-200,H-200)
    n=random.randint(6,22)
    for k in range(n):
        a=int(18+40*(1-k/n))
        td.text((col,y+k*24), random.choice(chars), font=font, fill=(90,220,255,a))
# grid dots
for x in range(0,W,40):
    for y in range(0,H,40):
        td.point((x,y), fill=(80,160,220,28))
glow=glow.filter(ImageFilter.GaussianBlur(14))
img=Image.blend(img, Image.composite(glow, img, glow.convert("L").point(lambda v: min(255,v*3))), 0.55)
img=Image.alpha_composite(img.convert("RGBA"), traces).convert("RGB")
# vignette
vig=Image.new("L",(W,H),0)
vd=ImageDraw.Draw(vig)
vd.ellipse([-W*0.25,-H*0.35,W*1.25,H*1.35], fill=255)
vig=vig.filter(ImageFilter.GaussianBlur(180))
dark=Image.new("RGB",(W,H),(2,5,12))
img=Image.composite(img,dark,vig)
img.save("background-tech.jpg", quality=82, optimize=True, progressive=True)
img.resize((960,600)).save("bg-preview.png")
