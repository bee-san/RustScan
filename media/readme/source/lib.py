"""Shared parts of the README pictures: look, characters, recordings, project writer."""
import json, re, html, os, shutil, statistics, sys, pyte
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cast import who as _who
INK, NAVY, PEACH, CYAN, RUST, CREAM = '#071013', '#02254a', '#ffc482', '#02bdfe', '#f2701d', '#fff4e6'
HERE = os.path.dirname(os.path.abspath(__file__)) + '/'
ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')
rec = lambda n: json.load(open(f'{HERE}evidence/{n}.json'))
plain = lambda d: ANSI.sub('', ''.join(x for _, x in d['events']))
when = lambda d, s: next(t for t, x in d['events'] if s in ANSI.sub('', x))
med = lambda ns: statistics.median(rec(n)['seconds'] for n in ns)
BAR = 59.611 / 32; fr = lambda t: round(t * 30) / 30
BOLT = 'M25 0H67L43 60L107 92L42 163L67 102L0 62Z'; SHIELD = 'M0 0H236V190L118 283L0 190Z'
CSS = f'''@font-face{{font-family:JBM;src:url(assets/fonts/JetBrainsMono-400.woff2);font-weight:400}}
@font-face{{font-family:JBM;src:url(assets/fonts/JetBrainsMono-700.woff2);font-weight:700}}
#root{{position:absolute;inset:0;overflow:hidden;font-family:'Archivo Black',sans-serif;color:{INK}}}#root *{{box-sizing:border-box}}
.fill{{position:absolute;inset:0}}.i{{display:inline-block}}.a{{position:absolute}}
.h{{position:absolute;font-size:104px;line-height:1;letter-spacing:-.035em;white-space:nowrap}}
.m{{font-family:JBM,'JetBrains Mono',monospace;font-weight:700;letter-spacing:0;white-space:pre}}
.n{{position:absolute;font-family:Inter;font-weight:700;font-size:36px;line-height:44px;white-space:nowrap}}
.plate{{position:absolute;background:{INK};color:{CREAM};border-radius:32px;box-shadow:0 36px 54px -14px rgba(2,20,40,.45),14px 14px 0 {NAVY}}}
.bub{{position:absolute;background:{CREAM};color:{INK};border:10px solid {INK};border-radius:30px;box-shadow:12px 12px 0 {INK}}}
.dots{{position:absolute;inset:0;background-image:radial-gradient(circle,currentColor 5px,transparent 5.6px);background-size:60px 60px;opacity:.13}}
.shade{{position:absolute;inset:0;background:linear-gradient(180deg,rgba(255,255,255,.14),rgba(0,0,0,0) 40%,rgba(2,20,40,.26))}}'''
JS = '''const tl=gsap.timeline({paused:true});
const blurIn=(s,t)=>tl.fromTo(s,{opacity:0,filter:'blur(10px)'},{opacity:1,filter:'blur(0px)',duration:.16,ease:'power4.out'},t);
const show=(s,t)=>tl.set(s,{opacity:1},t), hide=(s,t)=>tl.set(s,{opacity:0},t);
const side=(s,t,d)=>{tl.set(s,{opacity:1},t);tl.fromTo(s,{x:d||-1900},{x:0,duration:.5,ease:'expo.out'},t);};
const pop=(s,t)=>tl.fromTo(s,{y:760},{y:0,duration:.55,ease:'back.out(1.2)'},t);
const grow=(s,t,o)=>{tl.set(s,{opacity:1},t);tl.fromTo(s,{scale:.2,transformOrigin:o||'50% 130%'},{scale:1,duration:.36,ease:'back.out(1.4)'},t);};
const hop=(s,t)=>tl.to(s,{y:-26,duration:.12,ease:'power2.out',yoyo:true,repeat:1},t);
'''
def ground(id, base, tone, style, shape='bolt', dots=NAVY):
    d, vb = (BOLT, '-6 -6 119 175') if shape == 'bolt' else (SHIELD, '-6 -6 248 295')
    return f'<div class="fill" style="background:{base}"></div><div class="dots" style="color:{dots}"></div><svg id="{id}-g" viewBox="{vb}" data-layout-ignore style="position:absolute;{style};filter:drop-shadow(26px 30px 0 rgba(2,37,74,.22))"><path d="{d}" fill="{tone}"/></svg><div class="shade"></div>\n'
floor = lambda c, top, H=1080: f'<div style="position:absolute;left:0;top:{top}px;width:100%;height:{H - top}px;background:{c};border-top:10px solid {INK}"></div>\n'
who = lambda name, id, x, h, foot: _who(name, id, x, h, foot) + '\n'
def t(id, st, du, body, cls, style=''):
    return f'<div id="{id}" class="clip {cls}" style="{style}" data-start="{st:.3f}" data-duration="{du:.3f}" data-track-index="2"><span class="i" id="{id}-t">{body}</span></div>\n'
def wipe(id, col, W=1920, H=1080):
    pts = [(W + 300, 0)] + [(0 if i % 2 else 110, i * H / 7) for i in range(8)] + [(W + 300, H)]; p = ' '.join(f'{x:.0f},{y:.0f}' for x, y in pts)
    return f'<svg id="{id}-w" viewBox="0 0 {W + 300} {H}" style="position:absolute;left:0;top:0;width:{W + 300}px;height:{H}px;opacity:0" data-layout-ignore><polygon points="{p}" fill="{col}" stroke="{INK}" stroke-width="14"/></svg>\n'
wipejs = lambda id, dur, W=1920: f"tl.set('#{id}-w',{{opacity:1}},{dur - .4:.3f}); tl.fromTo('#{id}-w',{{x:{W + 20}}},{{x:-160,duration:.38,ease:'power3.in'}},{dur - .4:.3f});\n"
class Project:
    def __init__(s, name, W=1920, H=1080):
        s.name, s.W, s.H, s.dir, s.scenes = name, W, H, f'{HERE}{name}/', []
        os.makedirs(s.dir + 'compositions', exist_ok=True)
        if not os.path.exists(s.dir + 'assets'): shutil.copytree(HERE + 'assets', s.dir + 'assets')
        json.dump({'paths': {'blocks': 'compositions', 'components': 'compositions/components', 'assets': 'assets'}}, open(s.dir + 'hyperframes.json', 'w')); json.dump({'id': name, 'name': name}, open(s.dir + 'meta.json', 'w'))
    def scene(s, id, dur, body, js, css=''):
        open(s.dir + f'compositions/{id}.html', 'w').write(f'<template>\n<style>\n{CSS}\n{css}\n</style>\n<div id="root" data-composition-id="{id}" data-width="{s.W}" data-height="{s.H}">\n{body}</div>\n<script>\n(()=>{{\n{JS}{js}\nwindow.__timelines["{id}"]=tl;\n}})();\n</script>\n</template>\n')
        s.scenes.append((id, dur))
    def write(s, cues=(), music=False):
        at, x = {}, 0; hosts = ''
        for id, d in s.scenes:
            at[id] = x; hosts += f'<div id="{id}" data-composition-id="{id}" data-composition-src="compositions/{id}.html" data-start="{x:.4f}" data-duration="{d:.4f}" data-track-index="1" data-track-kind="graphics" data-width="{s.W}" data-height="{s.H}"></div>\n'; x = fr(x + d)
        au = ''
        if music:
            DUR = json.load(open(HERE + 'assets/sfx/durations.json')); au = f'<audio id="music" src="assets/music/bed.wav" data-start="0" data-duration="{x:.4f}" data-volume="0.6" data-track-index="4"></audio>\n'
            for i, (sc, dt, f, v) in enumerate(cues):
                b = fr(at[sc] + dt) + 1 / 30; au += f'<audio id="sfx-{i:02d}-{f}" src="assets/sfx/{f}.wav" data-start="{b:.3f}" data-duration="{min(DUR[f], x - b):.3f}" data-volume="{v}" data-track-index="{5 + i % 3}"></audio>\n'
        open(s.dir + 'index.html', 'w').write(f'<!doctype html>\n<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width={s.W}, height={s.H}"><title>RustScan</title><script src="assets/gsap.min.js"></script><style>*{{margin:0;padding:0;box-sizing:border-box}}html,body{{width:{s.W}px;height:{s.H}px;overflow:hidden;background:{NAVY}}}</style></head>\n<body><div id="root" data-composition-id="main" data-start="0" data-duration="{x:.4f}" data-width="{s.W}" data-height="{s.H}">\n{hosts}{au}</div><script>window.__timelines["main"]=gsap.timeline({{paused:true}});</script></body></html>\n')
        json.dump({'END': x, 'at': at, 'BAR': BAR}, open(s.dir + 'timing.json', 'w')); print(s.name, {k: round(v, 2) for k, v in at.items()}, 'length', round(x, 2))
        return x

def tui(name, CW, CH, FS, id):
    """A recorded terminal, redrawn cell by cell: [(time, svg)], columns, rows, texts."""
    d = rec(name); s = pyte.Screen(d['cols'], d['rows']); st = pyte.Stream(s); out = []; last = None; txt = []
    for tm, x in d['events']:
        if '\x1b[?1049l' in x: break
        st.feed(x); g = [[(c.data, c.fg, c.bold, c.reverse) for c in (s.buffer[y][i] for i in range(d['cols']))] for y in range(d['rows'])]
        if g == last: continue
        last = g; r, tx = [], []
        for y, row in enumerate(g):
            run = None
            for x_, (c, fg, b, rv) in enumerate(row):
                col = CREAM if fg == 'default' else CYAN; X, Y = x_ * CW, y * CH; ink = INK if rv else col
                if rv: r.append(f'<rect x="{X:.1f}" y="{Y}" width="{CW + .4:.1f}" height="{CH}" fill="{col}"/>')
                mx, my, L, R, U, D = X + CW / 2, Y + CH / 2, X - .2, X + CW + .2, Y - .2, Y + CH + .2
                seg = {'─': [(L, my, R, my)], '│': [(mx, U, mx, D)], '┌': [(mx, my, R, my), (mx, my, mx, D)], '┐': [(L, my, mx, my), (mx, my, mx, D)], '└': [(mx, U, mx, my), (mx, my, R, my)], '┘': [(L, my, mx, my), (mx, U, mx, my)]}.get(c)
                if seg: r += [f'<path d="M{a:.1f} {e:.1f}L{f:.1f} {h:.1f}" stroke="{CREAM}" stroke-opacity=".5" stroke-width="2"/>' for a, e, f, h in seg]; run = None
                elif c in '█░': r.append(f'<rect x="{X:.1f}" y="{Y + 5}" width="{CW + .4:.1f}" height="{CH - 10}" fill="{ink}"' + (' fill-opacity=".28"/>' if c == '░' else '/>')); run = None
                elif c == ' ': run = None
                elif run and run[1:3] == [ink, b]: run[0] += c
                else: run = [c, ink, b, x_, y]; tx.append(run)
        out.append((tm, ''.join(r) + ''.join(f'<text x="{x0 * CW:.1f}" y="{y * CH + CH * .74:.1f}" fill="{i}" font-weight="{700 if b else 400}" textLength="{len(c) * CW:.1f}">{html.escape(c)}</text>' for c, i, b, x0, y in tx)))
        txt.append('\n'.join(''.join(c[0] for c in row) for row in g))
    return out, d['cols'], d['rows'], txt
