"""Regenerate all seven vector figures and print PNGs for PACE.
Run python draw.py [1 2 ...]. No database or timing runs required."""
from pathlib import Path
import sys, json, math
import matplotlib as mpl
mpl.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle, Polygon, Circle
from matplotlib.font_manager import findfont
from matplotlib.colors import to_rgb
D=Path(__file__).resolve().parent
out=D/'build'
out.mkdir(exist_ok=True)
data=json.loads((D/'figure-data.json').read_text(encoding='utf-8-sig'))
try:
    findfont('Arial',fallback_to_default=False)
    font='Arial'
except ValueError:
    font='Liberation Sans'
mpl.rcParams.update({'font.family':font, 'pdf.fonttype':42, 'svg.fonttype':'none',
                     'svg.hashsalt':'pace41','mathtext.fontset':'stix','axes.unicode_minus':True,
                     'figure.facecolor':'white','savefig.facecolor':'white','path.simplify':False})
ink='#162C40'; blue='#184D80'; navy='#123C63'; teal='#006E68'; orange='#AC410D'
slate='#475D70'; grid='#BECEDB'; gray='#EAF0F4'; aqua='#DAF0EB'; ice='#E2EEF9'; sand='#FDE8D8'
def start(w,h):
    global fig,ax,W,H,tx
    W=w; H=h; tx=[]
    fig=plt.figure(figsize=(w/72,h/72),dpi=288)
    ax=fig.add_axes([0,0,1,1],xlim=(0,w),ylim=(h,0)); ax.set_axis_off()
def t(x,y,s,sz=8.25,c=ink,b=False,a='center',rot=0,**kw):
    z=ax.text(x,y,str(s),ha=a,va='center',color=c,fontsize=sz,fontweight='bold' if b else 'normal',
              rotation=rot,clip_on=False,zorder=12,**kw)
    tx.append(z)
def line(x,y,X,Y,c=grid,lw=.65,ls='-',z=2):
    ax.plot([x,X],[y,Y],color=c,lw=lw,linestyle=ls,solid_capstyle='butt',dash_capstyle='butt',zorder=z)
def rect(x,y,w,h,fc,ec='none',lw=.6,z=1,**k):
    ax.add_patch(Rectangle((x,y),w,h,facecolor=fc,edgecolor=ec,linewidth=lw,zorder=z,**k))
def poly(v,fc,z=1):
    ax.add_patch(Polygon(v,closed=True,facecolor=fc,edgecolor='none',zorder=z))
def dot(x,y,r=1.7,c=blue,ec='none',lw=.65,z=5):
    ax.add_patch(Circle((x,y),r,facecolor=c,edgecolor=ec,linewidth=lw,zorder=z))
def arrow(x,y,X,Y,c=slate,lw=.95,ls='-',h=4):
    d=math.hypot(X-x,Y-y); i=(X-x)/d; j=(Y-y)/d
    B=X-h*i; C=Y-h*j
    line(x,y,B+i,C+j,c,lw,ls,3)
    poly([(X,Y),(B-.48*h*j,C+.48*h*i),(B+.48*h*j,C-.48*h*i)],c,6)
def timeline(x,X,y,c,ticks=()):
    line(x,y,X,y,c,2.0)
    for xx in ticks:dot(xx,y,1.8,c)
def finish(n):
    fig.canvas.draw()
    r=fig.canvas.get_renderer()
    aa=[(z.get_text(),z.get_window_extent(r).transformed(mpl.transforms.Affine2D().scale(72/fig.dpi))) for z in tx]
    for i,(s,b) in enumerate(aa):
        if min(b.x0,b.y0,W-b.x1,H-b.y1)<-.02: print('CROP',n,s,b)
        for s2,b2 in aa[:i]:
            if min(b.x1,b2.x1)-max(b.x0,b2.x0)>.6 and min(b.y1,b2.y1)-max(b.y0,b2.y0)>1:
                print('check',n,s,'/',s2)
    for ext in ['pdf','svg','png']:
        fig.savefig(out/f'fig{n}.{ext}',dpi=600,metadata={'Creator':'PACE figure source'} if ext!='png' else None)
    fig.savefig(out/f'v{n}.png',dpi=195)
    plt.close(fig)
    if n==2:
        # Raster output inherits the precise vector baselines of the paper.
        try:
            import pymupdf
            with pymupdf.open(out/'fig2.pdf') as pdf:
                for density,fn in [(600,'fig2.png'),(195,'v2.png')]:
                    pdf[0].get_pixmap(dpi=density).save(out/fn)
        except ImportError:
            pass
def fig1():
    start(240,103)
    t(2,6.5,'Same summary',8.6,navy,True,'left')
    t(237,6.5,r'$(b,c,k)=(10,13,3)$',9.6,ink,False,'right')
    line(1,14,239,14,navy,.75)
    xs=[90,137,184,231]
    t(2,21.5,'Event time',8.05,slate,False,'left')
    for i,x in enumerate(xs):
        t(x,21.5,10+i,8.3,orange if i==2 else slate,i==2)
        line(x,27,x,50,grid,.6,(0,(2,1.5)))
    t(2,32,'Logs 50 and 51',8.25,blue,True,'left');timeline(xs[0],xs[-1],32,blue,xs)
    t(2,44,'Log 60',8.25,orange,True,'left');timeline(xs[2],xs[-1],44,orange,xs[2:])
    line(1,54,239,54,navy,.75)
    for x,h in [(33,'Timestamps'),(116,'First-match IDs'),(202,'Pairs')]:t(x,61,h,8.2,slate,True)
    line(1,68,239,68,grid)
    for i in [0,1]:
        y=76+i*15
        for x,s,c in [(11,'10,',ink),(33,str(11+i)+',',orange),(55,'13',ink)]:t(x,y,s,8.7,c,c==orange)
        t(116,y,'50,  50,  50',8.6,blue)
        t(172,y,'2 +',8.6); t(187,y,str(2+i),8.8,orange,True); t(206,y,'+ 3 =',8.6)
        t(229,y,7+i,9.7,navy,True)
    line(1,100,239,100,navy,.75)
    finish(1)

def fig2():
    # All y coordinates are optical centers, with shared typographic baselines.
    # Use a dark title for each subsection and reserve amber for timestamp decoding.
    dark='#203F5D'; blue='#235D91'; navy='#173650'; teal='#086C69'; green='#006457'
    ice='#E6F0F9'; pale='#F1F5F9'; mint='#E1F4EE'; peach='#FDF0E3'; orange='#A44416'
    ink='#172E44'; slate='#496278'; edge='#A7BFCE'; hair='#C9D7E1'
    def tag(x,y,s,size=8.15,c=ink,b=False,ha='center',up=2.65):
        z=ax.text(x,y+up,str(s),ha=ha,va='baseline',color=c,fontsize=size,
                  fontweight='bold' if b else 'normal',clip_on=False,zorder=12)
        if '$' in str(s):
            from matplotlib.mathtext import MathTextParser
            glyphs=MathTextParser('path').parse(str(s),dpi=72,prop=z.get_fontproperties()).glyphs
            z.set_y(y+up+glyphs[0][4])
        tx.append(z)
    def left(x,y,s,size=8.15,c=ink,b=False):tag(x,y,s,size,c,b,'left')
    titles=['Storage and Query Execution','Projection-Aware Block Certification',
            'Factorization Before Decoding','Groups and Clock Offsets']
    def panel(x,X,y,Y,i,c,fs=8.95):
        # Leave a break in the frame at every outgoing connection.
        rect(x,y,X-x,Y-y,'white')
        line(x,y+bar,x,Y,edge,.54)
        if i in (1,2):
            yport=94.2 if i==1 else 109.8
            line(X,y+bar,X,yport-2.7,edge,.54)
            line(X,yport+2.7,X,Y,edge,.54)
        else:
            line(X,y+bar,X,Y,edge,.54)
        ports={1:[73.5],2:[206.5,295.5]}.get(i,[])
        begin=x-.27
        for port in ports:
            line(begin,Y,port-2.6,Y,edge,.54)
            begin=port+2.6
        line(begin,Y,X+.27,Y,edge,.54)
        rect(x-.27,y,X-x+.54,bar,c)
        tag((x+X)/2,y+bar/2,f'({chr(64+i)}) '+titles[i-1],fs,'white',True,up=fs*.342)
    def cell(x,y,w,h,s,fc,ec,color=None,sz=9.1,b=False):
        rect(x-w/2,y-h/2,w,h,fc,ec,.56,4)
        tag(x,y,s,sz,color or ec,b)
    def track(x,X,y,c,w=1.9):
        line(x,y,X,y,c,w)
        for xx in [x,X]:dot(xx,y,1.74,c)
    def elbow(points,c,w=1.0,h=3.9,optional=False):
        from matplotlib.path import Path
        from matplotlib.patches import PathPatch
        (x,y),(u,_),(_,v),(X,_)=points
        rad=2.0
        pts=[(x,y),(u-rad,y),(u,y),(u,y-rad),(u,v+rad),(u,v),(u+rad,v),(X-h+.55,v)]
        codes=[Path.MOVETO,Path.LINETO,Path.CURVE3,Path.CURVE3,Path.LINETO,Path.CURVE3,Path.CURVE3,Path.LINETO]
        ax.add_patch(PathPatch(Path(pts,codes),facecolor='none',edgecolor=c,lw=w,linestyle=(0,(3.4,1.7)) if optional else '-',capstyle='butt',zorder=3))
        poly([(X,v),(X-h,v-h*.48),(X-h,v+h*.48)],c,6)

    # Panel titles share one baseline. Inner rows have extra space below the title bands.
    bar=19.5
    start(504,179)
    # Four distinguishable headings. The question uses the blue of panel B on a light tint.
    storage='#385265'; cert='#205DA0'; factor='#066D65'; groups='#4C5682'
    question='#D6E9FB'
    panel(1,146,1,142,1,storage,8.55)
    panel(158.75,343.25,1,142,2,cert,9.0)
    panel(356,503,1,87.5,3,factor,8.41)
    panel(356,503,91.2,178,4,groups,8.85)
    steel='#405F78'
    # (A) For a fixed query, sweep the bucket windows before probing the directory.
    tag(73.5,30.8,'Sweep log windows',8.75,dark,True)
    tag(73.5,42.5,'One window per log bucket',8.04,slate)
    for j,(x,X) in enumerate([(38,96),(70,132)]):
        y=52.7+j*9.2
        tag(22,y,'$J_'+str(j+1)+'$',9.02,ink)
        if x>39:line(36,y,x-1.74,y,hair,.53)
        line(X+1.74,y,135,y,hair,.53)
        track(x,X,y,steel,1.68)
    split=69.9
    line(9,split,65,split,hair,.55)
    line(82,split,138,split,hair,.55)
    arrow(73.5,split-4.55,73.5,split+4.25,steel,1.0,h=3.95)
    tag(73.5,80.0,'Probe event blocks',8.75,dark,True)
    rect(10.5,88,126,12.5,ice,blue,.56,4)
    tag(73.5,94.2,'Block directory',8.15,blue,True)
    for x,v,lbl in [(31.5,'$b$','Earliest'),(73.5,'$c$','Latest'),(115.5,'$k$','Rows')]:
        cell(x,106.7,42,12.4,v,'white',blue,sz=9.35)
        tag(x,119.0,lbl,8.05,slate)
    rect(7,125,133,13.5,pale)
    tag(33,131.6,r'$k\leq2$ or $b=c$',8.35,navy)
    arrow(59,131.6,67,131.6,navy,.8,h=3.1)
    tag(103,131.6,'Use known times',8.05,navy,True)
    # (B) The selected projection determines the quantity tested over the block.
    mid=80.0
    elbow([(136.85,94.2),(151.95,94.2),(151.95,30.8),(157.75,30.8)],blue,1,h=3.85)
    tag(200.2,30.8,r'$k\geq3$ and $b<c$',8.75,navy)
    arrow(237.5,30.8,252.5,30.8,blue,.92,h=3.8)
    tag(296,30.8,'Certify or decode',8.83,blue,True)
    for x,s,v in [(184.5,'Inner join','Match set'),(248.0,'Pair count','Matches per event'),(314.5,'First match',r'Owner or $\bot$')]:
        tag(x,45.75,s,8.43,ink,True)
        tag(x,59.0,v,8.01,slate)
    for x in [210.5,285.5]:line(x,41.6,x,65.0,hair,.6)
    rect(159.03,mid-8.6,183.94,17.2,question,z=3)
    tag(251,mid,r'Is the selected value constant on $[b,c]$?',9.02,'#103C64',True,up=3)
    for i in (0,1):
        x=206.5+89*i
        c=green if i else orange
        fc=mint if i else peach
        arrow(x,mid+9.55,x,98.05,c,1.02,h=4.04)
        left(x+5,93.5,'Yes' if i else 'No',8.08,c,True)
        rect(x-42.75,99.3,85.5,39.2,fc)
        for xx,t0 in [(x-29,'$b$'),(x+29,'$c$')]:
            tag(xx,120.15,t0,8.35,c)
        if i:track(x-29,x+29,109.8,c,1.75)
        else:
            line(x-29,114.3,x-2,114.3,c,1.75)
            dot(x-29,114.3,1.74,c)
            track(x-2,x+29,105.3,c,1.75)
            line(x-2,105.3,x-2,114.3,c,1)
            dot(x-2,114.3,1.7,'white',c,.78)
        tag(x,131.6,'Use the summary' if i else 'Decode timestamps',8.18,c,True)
    # (C) Only the match-set test justifies this representation for the whole block.
    tag(429.5,30.8,'If all events match the same logs',8.12,teal,True)
    # Fan-in shows which events u represents. Only the arrow to q is a stored link.
    from matplotlib.path import Path
    from matplotlib.patches import PathPatch
    yc=53.55
    gap=10.4
    top=yc-1.5*gap
    x0,x1=362.0,382.25
    bx,br=455.15,497.0
    sx,rad=407.15,7.2
    rect(x0,top,x1-x0,3*gap,ice,blue,.56,4)
    for div in (-.5,.5):
        line(x0,yc+gap*div,x1,yc+gap*div,blue,.56,z=5)
    for j in (-1,0,1):
        y=yc+j*gap
        tag((x0+x1)/2,y,'$n_'+str(j+2)+'$',9.05,blue,up=1.75)
        angle=j*math.radians(36)
        px=sx-(rad-.16)*math.cos(angle)
        py=yc+(rad-.16)*math.sin(angle)
        startx=x1+.15
        d=px-startx
        path=Path([(startx,y),(startx+.41*d,y),(px-.39*d,py),(px,py)],
                  [Path.MOVETO,Path.CURVE4,Path.CURVE4,Path.CURVE4])
        ax.add_patch(PathPatch(path,facecolor='none',edgecolor=steel,lw=.8,
                               capstyle='butt',zorder=3))
    dot(sx,yc,rad,teal)
    tag(sx,yc,r'$u$',11.6,'white',up=2.48)
    tag(sx,yc-12.15,'Source',8.0,steel,True)
    tag(sx,yc+12.15,r'$w_u=3$',8.85,ink,up=2.45)
    # Both boxes share the same top, bottom, and center as the middle event.
    rect(bx,top,br-bx,3*gap,'white',teal,.56,4)
    rect(bx+.28,top+.28,br-bx-.56,1.5*gap-.28,mint,z=5)
    line(bx,yc,br,yc,teal,.55,z=6)
    tag((bx+br)/2,yc-gap*.75,r'Bucket $q$',8.2,teal,True)
    tag((bx+br)/2,yc+gap*.75,'2 log IDs',8.15,ink)
    arrow(sx+rad-.15,yc,bx-1.55,yc,teal,1.0,h=4.0)
    tag((sx+rad+bx-1.55)/2+.30,yc-gap*.75,'1 link',8.12,teal,True)
    rect(356.35,72.75,146.25,14.45,mint)
    tag(375.7,80.0,'Example',8.0,teal)
    line(394.6,75.6,394.6,84.4,'#85BDB2',.6)
    tag(448.65,80.0,'3 events × 2 logs = 6 pairs',8.05,green,True)
    elbow([(338.25,109.8),(349.1,109.8),(349.1,30.8),(355.0,30.8)],green,1.0,h=3.85)
    # (D) The dashed branch is for grouping. The audit is independent.
    tag(429.5,118.2,'Group by owner across keys',8.25,'#394269',True)
    rect(430.5,122.8,28,16.3,'#E1E5F2')
    for j,(x,X) in enumerate([(397,458.5),(430.5,492)]):
        y=127.25+j*9.06
        tag(378.5,y,r'$F_\ell(t_'+('i' if j==0 else 'j')+')$',8.35,ink)
        track(x,X,y,groups,1.7)
    rect(379.85,143.6,8,7.2,'#E1E5F2','#9BA6C8',.5)
    tag(437,147.2,'Shared witness interval',8.1,'#394269')
    rect(356.35,154.5,146.25,23.15,'#F1F3F9')
    line(356.35,154.5,502.65,154.5,edge,.5)
    tag(429.5,160.35,'Audit offsets separately',8.25,'#394269',True)
    tag(429.5,171.85,r'Test coverage of $[-\beta,\beta]$ or find $\beta_{\max}$',8.04,ink)
    rect(1,154.5,342.25,23.5,'#E4EDF4',edge,.5)
    # Each query may use any of the three physical paths. Merge them before
    # the result heading. Only the owner branch feeds the optional grouping.
    rect(1.29,166.2,341.67,11.5,'#F7F9FC')
    tag(172.125,160.35,'Join results',8.5,dark,True)
    for x,lbl in [(58.0,'Match sets'),(172.125,'Pair count'),(286,'Event and owner IDs')]:
        tag(x,171.85,lbl,8.22,ink)
    for x in [115.0,229.25]:
        line(x,166.95,x,176.95,edge,.6)
    from matplotlib.path import Path
    from matplotlib.patches import PathPatch
    def merge(y,x,X,c):
        z=2.4
        pts=[(x,138.5),(x,y-z),(x,y),(x+z,y),(X-z,y),(X,y),(X,y-z),(X,138.5)]
        codes=[Path.MOVETO,Path.LINETO,Path.CURVE3,Path.CURVE3,Path.LINETO,Path.CURVE3,Path.CURVE3,Path.LINETO]
        ax.add_patch(PathPatch(Path(pts,codes),facecolor='none',edgecolor=c,lw=.9,capstyle='butt',zorder=3))
        line(206.5,138.5,206.5,y,c,.90)
        arrow(172.125,y,172.125,153.35,c,.94,h=3.75)
    merge(146.3,73.5,295.5,dark)
    elbow([(343.6,171.85),(349.1,171.85),(349.1,118.2),(355.15,118.2)],groups,1.0,h=3.8,optional=True)
    finish(2)

def fig3():
    # The two families are those of Theorem 3(1), not a trace of one workload.
    start(240,112)
    t(2,6.5,'Change per block',8.45,navy,True,'left')
    t(136,6.5,'First match',8.65,navy,True)
    t(208,6.5,'Pair count',8.65,navy,True)
    line(1,14,239,14,navy,.74)
    for j,(label,detail) in enumerate([('(a) Arrival','Owner unchanged'),('(b) Replacement','Count unchanged')]):
        y=31+37*j
        t(2,y-5,label,8.55,ink,True,'left')
        t(2,y+7,detail,8.1,slate,False,'left')
        for col,cx in enumerate([136,208]):
            need=col!=j
            color=orange if need else teal
            xs=[cx-23,cx-10,cx+16]
            for xx in xs:
                rect(xx,y-10,9,10,sand if need else 'white',color,.72)
                if need:
                    line(xx+2,y-2,xx+7,y-8,color,1.1)
            for off in [3,6,9]:dot(cx+off,y-5,.68,slate)
            t(cx,y+9,r'Decode all $B$' if need else 'Decode none',8.4,color,True)
        line(1,y+19,239,y+19,grid if not j else navy,.68)
    t(120,95.5,r'The matching logs change in every block.',8.25,ink)
    t(120,106,'Hatching marks blocks that require decoding.',8.25,ink)
    finish(3)

def fig4():
    start(250,88)
    # For P<Q the target interval A intersect B(t) expands, slides and contracts.
    axis=26; x,p,q,end=32,90,181,239
    a,b=15,65
    t(5.6,40,r'Log time $\tau$',8.3,slate,rot=90)
    for lo,hi,label in [(x,p,'Expands'),(p,q,'Slides'),(q,end,'Contracts')]:
        t((lo+hi)/2,6.3,label,8.4,navy,True)
    poly([(x,b),(q,a),(end,a),(p,b)],ice)
    for y,l in [(a,'+'),(b,'-')]:
        t(16.3,y,r'$a^{'+l+'}$',9.9,ink)
        line(axis,y,end,y,grid,.55)
        line(axis-2.4,y,axis,y,slate,.75)
    for X,h in [(p,'P'),(q,'Q')]:
        line(X,12,X,72.5,slate,.7,(0,(2,1.5)))
        line(X,72.5,X,75,slate,.75)
        t(X,81.3,r'$'+h+'$',9.5,ink)
    arrow(axis,73,axis,3.5,slate,.75,h=3.9)
    arrow(axis-.4,73,247.3,73,slate,.75,h=3.9)
    line(x,b,q,a,blue,1.45);line(q,a,end,a,blue,1.45)
    line(x,b,p,b,orange,1.45);line(p,b,end,a,orange,1.45)
    X=113; yt=b-(X-x)*(b-a)/(q-x);yb=b-(X-p)*(b-a)/(q-x)
    line(X,yb,X,73,slate,.57,(0,(1.4,1.5)))
    line(X,73,X,75,slate,.72)
    t(X,81.3,r'$t$',9.65,ink)
    line(X,yt,X,yb,ink,.9)
    for yy in [yt,yb]:dot(X,yy,1.55,ink)
    t(137,39.5,r'$A\cap B(t)$',9.55,navy)
    t(75,40,r'$v(t)$',10.25,blue); t(195,41,r'$u(t)$',10.25,orange)
    t(216,81,'Event time',8.42,slate)
    finish(4)

def fig5():
    start(240,130)
    for x,h,c in [(4,'IDs + intervals',orange),(88,'All matches',teal),(159,'First-match IDs',blue)]:
        rect(x,3,9,6.5,c)
        t(x+13,6.5,h,8.25,ink,False,'left')
    left=31; right=239; base=104; top=25
    t(6,63,'Blocks decoded (%)',8.15,slate,rot=90)
    for tick in [0,25,50,75,100]:
        y=base-(base-top)*tick/100
        line(left,y,right,y,slate if tick in (0,100) else grid,.55 if tick!=100 else .85,(0,(3,2)) if tick==100 else '-')
        t(left-3,y,tick,8.0,slate,False,'right')
    t(238,18,r'Candidate blocks with $k\geq3$',8.05,slate,False,'right')
    for i,x in enumerate([64,135,206]):
        t(x,114,data['cohorts'][i],8.35,ink,True)
        t(x,124,f"n = {data['n_blocks'][i]:,}",8.05,slate)
        for j,(key,color) in enumerate([('intervals',orange),('all_matches',teal),('first_match',blue)]):
            val=data['bars_pct'][key][i]
            X=x+(j-1)*20.5
            height=(base-top)*val/100
            rect(X-8.2,base-height,16.4,height,color,z=4)
            rect(X-8.8,base-height-9.6,17.6,8.2,'white',z=5)
            t(X,base-height-5.5,f'{val:.1f}',8.0,ink,True)
    finish(5)
def fig6():
    start(504,119)
    # Measured K settings are equally spaced categories. The y scale is logarithmic.
    # Keep all original normalized vertices. A highlight identifies a sample, not a threshold.
    t(5.9,54,'Latency (µs, log scale)',8.35,slate,rot=90)
    top=20; bottom=77.5
    colors={'pace':blue,'scan':slate,'gallop':orange}
    styles={'pace':'-','scan':(0,(4,2)),'gallop':(0,(1.4,1.7))}
    def symbol(k,x,y):
        if k=='pace':dot(x,y,1.82,blue,z=10)
        elif k=='scan':rect(x-2.92,y-2.92,5.84,5.84,'white',slate,.95,z=7)
        else:poly([(x,y-3.15),(x+3.0,y+2.1),(x-3.0,y+2.1)],orange,8)
    def legend(x,y,k,h):
        line(x,y,x+15,y,colors[k],1.25,styles[k]);symbol(k,x+7.5,y)
        t(x+18,y,h,8.1,ink,False,'left')
    for i,(key,ttl) in enumerate([('array','(a) Plain array'),('leb','(b) LEB128 stream')]):
        left=32+i*247; right=250+i*247
        t(left-14,6.8,ttl,9.15,navy,True,'left')
        if i==0:
            legend(112,7,'pace','PACE');legend(159,7,'scan','Scan');legend(204,7,'gallop','Gallop')
        else:
            legend(388,7,'pace','PACE');legend(448,7,'scan','Scan')
        for j in range(4):
            Y=bottom-j*(bottom-top)/3
            line(left,Y,right,Y,slate if j==0 else grid,.6)
            t(left-4,Y,r'$10^'+str(j+1)+'$',8.8,slate,False,'right')
        line(left,top,left,bottom,slate,.6)
        xs=[left+15+j*46.4 for j in range(5)]
        idx=4-i
        rect(xs[idx]-16.5,top,33,102-top,'#E2ECF3',z=.5)
        for j,x in enumerate(xs):
            line(x,bottom,x,bottom+2,slate,.6)
            t(x,88.3,f"{data['K'][j]:,}",8.2,navy if j==idx else ink,True)
            t(x,98,f"{data['split_pct'][j]:.2f}%",8.1,slate)
        t(left-3.5,88.3,r'$K$',9.4,ink,False,'right')
        t(left-3.5,98,'Split',8.05,slate,False,'right')
        for k in (['gallop','scan','pace'] if i==0 else ['scan','pace']):
            s=[math.log10(t/10) for t in data['latency_us'][key+'_'+k]]
            ys=[bottom-v*(bottom-top)/3 for v in s]
            ax.plot(xs,ys,color=colors[k],lw=1.4 if k=='pace' else 1.2,linestyle=styles[k],zorder=5)
            for x,y in zip(xs,ys):symbol(k,x,y)
        if i==0:t(40,27.5,r'Galloping search is fastest at $K=64$',8.1,orange,True,'left')
        else:t(287,27.5,r'Scan / PACE = 50× at $K=64$',8.1,blue,True,'left')
    line(256,2,256,102,grid,.6)
    t(18,112,r'$K$ = windows',8.2,slate,False,'left')
    t(101,112,'Split = % of blocks that span a change',8.2,slate,False,'left')
    rect(273,107.5,10,8.5,'#E2ECF3','#ACBFCF',.5)
    t(287,112,r'First sampled $K$ at which the scan is fastest',8.25,navy,False,'left')
    finish(6)

def fig7():
    start(240,117)
    for x,h,c in [(39,'PACE-DAG',blue),(120,'Bucketed tuples','#98ADBE')]:
        rect(x,3,10,6.5,c);t(x+14,6.25,h,8.35,ink,True,'left')
    for i,(title,ratio,vals) in enumerate([('Structure (MiB)','41.1×',('0.49','20.26')),
            (r'$Q_1+Q_3$ (ms)','47×',('0.050','2.344')),
            (r'$Q_1$–$Q_5$ (ms)','1.11×',('60.22','66.83'))]):
        x=40+i*80
        if i:line(x-40,17,x-40,94,grid,.6)
        t(x,21,title,8.35,ink,True)
        t(x,34,ratio,10.6,teal,True)
        for j,v in enumerate(vals):
            X=x+30*(j-.5)
            dh=37*float(v)/float(vals[1])
            rect(X-10.5,90-dh,21,dh,[blue,'#98ADBE'][j])
            t(X,84-dh,v,8.2,ink,False)
        line(x-34,90,x+34,90,slate,.65)
    t(120,99,'Ratios = tuples / PACE-DAG. Times exclude probing.',8.1,slate)
    t(120,110,'Only the full workload includes conversion.',8.1,slate)
    finish(7)
if __name__=='__main__':
    for n in sys.argv[1:] or list('1234567'):
        globals()['fig'+n]()

