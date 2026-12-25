"""README films and pictures for RustScan. Every command, port, answer and time is read from evidence/ and asserted."""
from lib import *
E = html.escape
# ---------- facts ----------
FOUR = 'rustscan -a kettle.lab,teapot.lab,printer.lab,fridge.lab'
four = rec('rm-four-1'); T4 = med([f'rm-four-{i}' for i in range(1, 6)]); assert ' '.join(four['cmd']) == FOUR + ' --scripts none --no-banner'
IP = dict(kettle='10.30.0.10', teapot='10.30.0.11', printer='10.30.0.12', fridge='10.30.0.13')
PORTS = {k: [(int(p), when(four, f'Open {ip}:{p}')) for p in re.search(re.escape(ip) + r' -> \[([\d,]+)\]', plain(four)).group(1).split(',')] for k, ip in IP.items()}
nse = rec('rm-nse-1'); nt = plain(nse); TITLES = {'kettle': 'Kettle: descale me, coward', 'teapot': "I'm a teapot", 'printer': 'Printer: out of magenta', 'fridge': 'Fridge: someone left the door open'}
assert ' '.join(nse['cmd']) == FOUR + ' --nse http-title --no-banner'
for k, v in TITLES.items(): assert f'|_http-title: {v}' in nt.split(f'report for {k}.lab')[1].split('Nmap done')[0]
P = [f'film-plain-{i}' for i in range(1, 6)]; A = [f'film-adaptive-{i}' for i in range(1, 6)]
assert all('10.30.0.14 -> [22,80,443,8443]' in plain(rec(n)) for n in P + A); TP, TA = med(P), med(A)
k1 = rec('v2-nse-default-2'); assert '|_http-title: Kettle: descale me, coward' in plain(k1) and '--script default kettle.lab' in plain(k1)
KP, KR, KA = when(k1, ':1883'), when(k1, 'Running script'), when(k1, 'http-title')
NLIST = int(re.search(r'selects (\d+) scripts', plain(rec('v2-nse-list'))).group(1))
lg = plain(rec('rm-langs')); assert all(x in lg for x in ('port 22: SSH-2.0-fridge', "port 80: 200 'Fridge: someone left the door open'", 'port 6379: open to everyone'))
print('four', T4, PORTS, '| adaptive', TP, TA, '| nse', KP, KR, KA, NLIST)
MACH = ['kettle', 'teapot', 'printer', 'fridge']; CX = [265, 730, 1195, 1645]; HT = dict(kettle=320, teapot=300, printer=290, fridge=350); WD = dict(kettle=330, teapot=460, printer=400, fridge=330)
row = lambda p, foot=985, k=1: ''.join(who(m, f'{p}-{m}', round(CX[i] - WD[m] * HT[m] * k / 800), round(HT[m] * k), foot) for i, m in enumerate(MACH))
def ragged(s, n):
    out = ['']
    for w in s.split():
        if out[-1] and len(out[-1]) + 1 + len(w) > n: out.append(w)
        else: out[-1] = (out[-1] + ' ' + w).strip()
    return out
TAIL = lambda x, h: f'<svg viewBox="0 0 120 90" style="position:absolute;left:{x}px;top:{h - 27}px;width:96px;height:72px;overflow:visible"><path d="M8 0L60 78L104 0" fill="{CREAM}" stroke="{INK}" stroke-width="13" stroke-linejoin="round"/></svg>'

# ================= hero =================
p = Project('hero'); B = lambda n: fr(BAR * n)
# a: what is this
d = B(3)
p.scene('a', d, ground('a', PEACH, '#ffa450', 'left:760px;top:-260px;width:1040px;height:1580px') + floor('#e98a3c', 930) + row('a')
        + f'<div class="h a" style="left:90px;top:86px;font-size:138px">What’s open on<br>your network?</div>\n' + t('a-n', 2.0, d - 2.0, 'Every machine has 65,535 ports. Think of them as doors.', 'n', 'left:96px;top:398px;font-size:50px;line-height:60px') + wipe('a', NAVY),
        f"{''.join(f'hop(chr,{x});'.replace('chr', repr('#a-' + m)) for m, x in zip(MACH, (.5, .75, 1.0, 1.25)))} blurIn('#a-n-t',2.0); hop('#a-kettle .lid',2.9); hop('#a-teapot .lid',3.6); tl.fromTo('#a-g',{{y:-40}},{{y:0,duration:{d},ease:'none'}},0);" + wipejs('a', d))
# b: RustScan checks them all, at real speed
d = B(4.5); G = .75; chips = ''; cj = ''
for i, m in enumerate(MACH):
    for j, (port, x) in enumerate(PORTS[m]):
        chips += f'<div id="b-{m}{port}" class="a m" style="left:{CX[i] - 95}px;top:{985 - HT[m] - 92 - j * 78}px;width:190px;height:68px;border-radius:18px;background:{PEACH};color:{INK};border:7px solid {INK};text-align:center;font-size:46px;line-height:52px;opacity:0">{port}</div>\n'; cj += f"grow('#b-{m}{port}',{G + x + j * .02:.3f},'50% 100%');"
p.scene('b', d, ground('b', NAVY, '#0b4378', 'left:-120px;top:-300px;width:1100px;height:1670px', dots=CYAN) + floor('#011a35', 930) + row('b')
        + t('b-h', .05, G + T4 + .1 - .05, 'RustScan knocks on all of them.', 'h', f'left:84px;top:56px;color:{CREAM}') + t('b-h2', G + T4 + .1, d - G - T4 - .1, f'{4 * 65535:,} ports. {T4:.1f} seconds.', 'h', f'left:84px;top:56px;color:{PEACH}')
        + f'<div class="plate" style="left:80px;top:194px;width:1330px;height:112px;box-shadow:12px 12px 0 #01162c"><div class="m a" style="left:44px;top:32px;font-size:35px;line-height:48px"><span style="color:{PEACH}">$</span> {FOUR}</div></div>\n'
        + f'<div class="plate" style="left:1450px;top:194px;width:390px;height:112px;background:{CYAN};color:{INK};box-shadow:12px 12px 0 #01162c"><div id="b-c" class="m a" style="left:0;right:0;top:14px;text-align:center;font-size:76px;line-height:84px;letter-spacing:-.04em">0.0 s</div></div>\n'
        + chips + t('b-n', .4, d - .4, 'Real time. Four test machines, nothing in the way.', 'n', 'left:84px;top:1006px;font-size:34px;color:#c4ddee') + wipe('b', RUST),
        f"const c={{t:0}},e=document.querySelector('#b-c'); tl.fromTo(c,{{t:0}},{{t:{T4},duration:{T4},ease:'none',onUpdate:()=>{{e.textContent=(Math.round(c.t*10)/10).toFixed(1)+' s';}}}},{G}); blurIn('#b-h-t',.05); blurIn('#b-h2-t',{G + T4 + .1:.3f}); blurIn('#b-n-t',.4); {cj} {''.join(f'hop({repr(chr(35) + chr(98) + chr(45) + m)},{G + PORTS[m][0][1]:.3f});' for m in MACH)} hop('#b-fridge',{G + T4 + .15:.3f}); hop('#b-kettle .lid',{G + T4 + .15:.3f});" + wipejs('b', d))
# c: Nmap's scripts get answers
d = B(4.5); bub = ''; bj = ''
for i, m in enumerate(MACH):
    L = ragged(TITLES[m].replace("'", '’'), 15); h = 58 * len(L) + 44; w = 436; top = 985 - HT[m] - 66 - h
    bub += f'<div id="c-b{m}" class="bub" style="left:{min(CX[i] - w // 2, 1920 - w - 34)}px;top:{top}px;width:{w}px;height:{h}px;opacity:0">{TAIL(170, h)}<div class="m a" style="left:22px;top:10px;font-size:45px;line-height:58px;letter-spacing:-.06em">{"<br>".join(L)}</div></div>\n'
    x = 1.7 + i * .45; bj += f"grow('#c-b{m}',{x:.2f}); hop('#c-{m}',{x:.2f});"
p.scene('c', d, ground('c', RUST, '#ff8a3d', 'left:900px;top:-300px;width:1100px;height:1670px') + floor('#c9540f', 930) + row('c')
        + t('c-h', .05, d - .05, 'Then Nmap’s scripts ask what’s there.', 'h', 'left:84px;top:62px;font-size:86px')
        + f'<div id="c-c" class="plate" style="left:80px;top:180px;width:1760px;height:108px"><div class="m a" style="left:44px;top:30px;font-size:35px;line-height:48px"><span style="color:{PEACH}">$</span> {FOUR} <span style="color:{PEACH}">--nse http-title</span></div></div>\n'
        + bub + t('c-n', .6, d - .6, 'Their real answers, one at a time. Needs Nmap installed.', 'n', 'left:84px;top:1006px;font-size:34px;color:#2b0f00') + wipe('c', CYAN),
        f"blurIn('#c-h-t',.05); side('#c-c',.3); blurIn('#c-n-t',.6); {bj} hop('#c-kettle .lid',4.4); hop('#c-teapot .lid',5.2);" + wipejs('c', d))
# d: adaptive
def lanes(pre, x, y, w, G, SP, live=True, fs=128, h=262, gap=30):
    o = ''; bw = w - 96
    for k, bg, fg, lab, v in (('p', INK, CREAM, 'normal scan', TP), ('q', PEACH, INK, '--adaptive', TA)):
        o += f'<div id="{pre}-{k}" class="plate" style="left:{x}px;top:{y}px;width:{w}px;height:{h}px;background:{bg};color:{fg}"><div class="m a" style="left:48px;top:20px;font-size:42px;line-height:52px">{lab}</div><div id="{pre}-{k}c" class="m a" style="left:44px;top:66px;font-size:{fs}px;line-height:1.05;letter-spacing:-.05em">{"0.0" if live else f"{v:.1f}"} s</div><div class="a" style="left:48px;bottom:26px;width:{bw}px;height:32px;border-radius:16px;background:{"rgba(255,255,255,.18)" if fg == CREAM else "rgba(2,37,74,.18)"}"></div><div id="{pre}-{k}b" class="a" style="left:48px;bottom:26px;width:{bw if live else bw * v / TP:.0f}px;height:32px;border-radius:16px;background:{"#8aa3b5" if k == "p" else RUST};transform-origin:0 50%"></div></div>\n'; y += h + gap
    if not live: return o
    return o, f"""const c={{t:0}},p=document.querySelector('#{pre}-pc'),q=document.querySelector('#{pre}-qc'),f=x=>(Math.round(x*10)/10).toFixed(1)+' s';
tl.fromTo(c,{{t:0}},{{t:{TP},duration:{TP / SP:.4f},ease:'none',onUpdate:()=>{{p.textContent=f(c.t);q.textContent=f(Math.min(c.t,{TA}));}}}},{G}); tl.fromTo('#{pre}-pb',{{scaleX:.001}},{{scaleX:1,duration:{TP / SP:.4f},ease:'none'}},{G}); tl.fromTo('#{pre}-qb',{{scaleX:.001}},{{scaleX:{TA / TP:.4f},duration:{TA / SP:.4f},ease:'none'}},{G});"""
d = B(3.5); lb, lj = lanes('d', 800, 330, 1030, .9, 15); done = .9 + TP / 15
p.scene('d', d, ground('d', CYAN, '#39cdff', 'left:-200px;top:-260px;width:1200px;height:1440px', 'shield') + floor('#0a93cf', 930) + who('fort', 'd-fort', 110, 560, 985)
        + t('d-h', .05, done + .1 - .05, 'Firewall ignoring you?', 'h', 'left:84px;top:80px;font-size:128px') + t('d-h2', done + .1, d - done - .1, 'Stop waiting for it.', 'h', 'left:84px;top:80px;font-size:128px')
        + lb + t('d-n', .9, d - .9, 'One firewalled test machine, same 4 ports found. Clocks at 15× speed.', 'n', 'left:84px;top:1006px;font-size:34px;color:#02203f') + wipe('d', PEACH),
        f"blurIn('#d-h-t',.05); side('#d-p',.2,1200); side('#d-q',.35,1200); {lj} blurIn('#d-n-t',.9); blurIn('#d-h2-t',{done + .1:.3f}); hop('#d-fort',{done + .1:.3f});" + wipejs('d', d))
# e: end card
d = B(2.5)
p.scene('e', d, ground('e', PEACH, '#ffa450', 'left:760px;top:-260px;width:1040px;height:1580px') + floor('#e98a3c', 930)
        + '<div id="e-l" class="a" style="left:1130px;top:120px;width:640px;height:400px;overflow:hidden;filter:drop-shadow(0 26px 22px rgba(2,20,40,.35))"><img src="assets/brand/rustscan.png" alt="RustScan" style="position:absolute;left:0;top:0;width:640px"></div>\n'
        + '<div class="h a" style="left:84px;top:110px;font-size:190px;letter-spacing:-.045em">RustScan</div><div class="n a" style="left:96px;top:320px;font-size:54px;line-height:64px">Finds open ports, fast.<br>Then finds out what’s behind them.</div>\n'
        + f'<div id="e-c" class="plate" style="left:80px;top:500px;width:950px;height:138px"><div class="m a" style="left:50px;top:36px;font-size:54px;line-height:66px;letter-spacing:-.01em">cargo install rustscan</div></div>\n'
        + ''.join(who(m, f'e-{m}', x, h, 985) for m, x, h in (('kettle', 90, 250), ('teapot', 400, 230), ('printer', 760, 220), ('fridge', 1140, 270), ('fort', 1480, 300))) + '<div class="n a" style="left:84px;top:1006px;font-size:34px;color:#3a1d05">Only scan what you own, or have permission to test.</div>\n',
        "tl.fromTo('#e-l',{y:-600,rotation:-8},{y:0,rotation:0,duration:.6,ease:'bounce.out'},.02); side('#e-c',.25); " + ''.join(f"pop('#e-{m}',{x});" for m, x in (('fort', .05), ('fridge', .15), ('printer', .25), ('teapot', .35), ('kettle', .45))) + " hop('#e-teapot .lid',2.2); hop('#e-kettle .lid',2.9);")
dn = G + T4
p.write([('a', .5, 'pop', .4), ('a', 2.0, 'typing', .25), ('b', -.3, 'whoosh', .4)] + [('b', G + .02, 'pop', .7), ('b', G + .16, 'pop', .5), ('b', G + .55, 'pop', .6), ('b', dn + .1, 'impact', .7), ('c', -.3, 'whoosh2', .4), ('c', .3, 'whoosh', .25)] + [('c', 1.7 + i * .45, 'pop', .8) for i in range(4)]
        + [('d', -.3, 'whoosh', .4), ('d', .9 + TA / 15, 'pop', .8), ('d', done + .1, 'pop', .6), ('e', -.3, 'whoosh2', .4), ('e', .3, 'impact', .6)], music=True)

# ================= --nse =================
p = Project('nse'); d = 8.4; G = 2.3
card = lambda id, y, bg, title, pills: f'<div id="{id}" class="plate" style="left:930px;top:{y}px;width:900px;height:190px;background:{bg};color:{INK};box-shadow:14px 14px 0 {INK};opacity:0"><div class="a" style="left:44px;top:20px;font-size:56px;line-height:62px;letter-spacing:-.035em;white-space:nowrap">{title}</div><div class="a" style="left:44px;top:96px;white-space:nowrap">' + ''.join(f'<span class="i m" style="background:{INK};color:{CREAM};border-radius:16px;padding:0 24px;margin-right:18px;font-size:52px;line-height:70px">{x}</span>' for x in pills) + '</div></div>\n'
p.scene('n', d, ground('n', RUST, '#ff8a3d', 'left:-260px;top:-300px;width:1100px;height:1670px') + floor('#c9540f', 930) + who('kettle', 'n-kettle', 250, 390, 985)
        + f'<div class="h a" style="left:84px;top:88px;font-size:100px;line-height:1.1">Nmap’s scripts.<br>Now run from</div><div id="n-r" class="plate" data-layout-ignore style="left:76px;top:340px;width:740px;height:160px"><div class="a" style="left:36px;top:14px;font-size:132px;line-height:1;letter-spacing:-.045em;color:{PEACH}">RustScan.</div></div>\n'
        + f'<div id="n-c" class="plate" style="left:930px;top:80px;width:900px;height:190px;opacity:0"><div class="m a" style="left:44px;top:34px;font-size:50px;line-height:60px"><span style="color:{PEACH}">$</span> rustscan -a kettle.lab \\\n    <span style="color:{PEACH}">--nse default</span></div></div>\n'
        + card('n-1', 304, CYAN, 'RustScan finds the ports', ['80', '1883']) + card('n-2', 528, PEACH, 'Nmap’s scripts run on them', ['http-title'])
        + f'<div id="n-b" class="bub" style="left:660px;top:752px;width:1170px;height:150px;opacity:0"><svg viewBox="0 0 120 90" style="position:absolute;left:-82px;top:38px;width:90px;height:90px;overflow:visible"><path d="M96 0L0 62L96 70" fill="{CREAM}" stroke="{INK}" stroke-width="13" stroke-linejoin="round"/></svg><div class="m a" style="left:36px;top:24px;font-size:72px;line-height:82px;letter-spacing:-.055em">Kettle: descale me, coward</div></div>\n'
        + '<div class="n a" style="left:84px;top:1006px;font-size:34px;color:#2b0f00">Real speed. Uses the Nmap you have installed.</div>\n',
        f"tl.fromTo('#n-r',{{rotation:3}},{{rotation:-2,duration:.3,ease:'back.out(1.6)'}},0); side('#n-c',{G - .7},1100); side('#n-1',{G + KP:.3f},1100); side('#n-2',{G + KR - .35:.3f},1100); grow('#n-b',{G + KA:.3f},'-4% 60%'); hop('#n-kettle',{G + KA:.3f}); hop('#n-kettle .lid',{G + KA + .05:.3f}); hop('#n-kettle .lid',{G + KA + .5:.3f}); hop('#n-kettle .lid',{G + KA + 1.8:.3f});")
ROWS = [('--nse default', 'Nmap’s default set'), ("--nse 'vuln and safe'", 'Vulnerability checks, safe ones only'), ('--nse ./fridge-door.nse', 'A script you wrote'), ('--nse-list', f'See them all ({NLIST} on our test box)')]
d2 = 6.4
p.scene('r', d2, ground('r', RUST, '#ff8a3d', 'left:-260px;top:-300px;width:1100px;height:1670px') + floor('#c9540f', 930) + who('kettle', 'r-kettle', 100, 330, 985) + who('fridge', 'r-fridge', 450, 380, 985)
        + f'<div class="h a" style="left:84px;top:70px;font-size:112px">One flag:</div><div id="r-f" class="plate" style="left:76px;top:206px;width:740px;height:236px"><div class="m a" style="left:30px;top:-4px;font-size:226px;line-height:1;letter-spacing:-.06em;color:{PEACH}">--nse</div></div>\n'
        + ''.join(f'<div id="r-{i}" class="plate" style="left:900px;top:{76 + i * 208}px;width:930px;height:182px;opacity:0"><div class="m a" style="left:44px;top:24px;font-size:62px;line-height:72px;letter-spacing:-.045em;color:{PEACH}">{E(c)}</div><div class="n a" style="left:46px;top:104px;font-size:45px;line-height:54px">{x}</div></div>\n' for i, (c, x) in enumerate(ROWS))
        + '<div class="n a" style="left:84px;top:1006px;font-size:34px;color:#2b0f00">Uses the Nmap you have installed.</div>\n',
        ''.join(f"side('#r-{i}',{.05 + i * .5:.2f},1100);" for i in range(4)) + "hop('#r-kettle .lid',2.6); hop('#r-fridge',3.4);")
p.write()

# ================= --tui =================
def interactive(name, W, H, src, CW, CH, FS, KEYS, R0, kx, ky):
  p = Project(name, W, H); fs, cols, rows, txt = tui(src, CW, CH, FS, 'f'); d = 11.0; at = lambda x: max(.001, x - R0)
  assert '418 "I\'m a teapot"' in txt[-1]; r418 = next(i for i, l in enumerate(txt[-1].split('\n')) if '418' in l); c418 = txt[-1].split('\n')[r418].index('418'); T418 = next(x for (x, _), z in zip(fs, txt) if '418' in z)
  X0, Y0 = (W - cols * CW) / 2, 48
  arrow = {'↓': '<path d="M30 6V50M12 33L30 52L48 33"', '↵': '<path d="M50 10V34H12M27 18L11 34L27 50"'}
  keys = ''.join(f'<div id="k{i}" class="a" style="left:{kx}px;top:{ky}px;width:130px;height:130px;border-radius:28px;background:{PEACH};border:9px solid {INK};box-shadow:0 14px 0 {INK};text-align:center;opacity:0">' + (f'<span class="m" style="font-size:74px;line-height:102px">s</span>' if c == 's' else f'<svg viewBox="0 0 60 60" width="70" height="70" style="margin-top:20px">{arrow[c]} fill="none" stroke="{INK}" stroke-width="9"/></svg>') + '</div>' for i, (_, c) in enumerate(KEYS))
  p.scene('t', d, ground('t', CYAN, '#39cdff', 'left:500px;top:-300px;width:1100px;height:1670px') + f'<div class="plate" style="left:{X0 - 34:.0f}px;top:{Y0 - 24:.0f}px;width:{cols * CW + 68:.0f}px;height:{rows * CH + 48:.0f}px;border-radius:26px"><svg viewBox="0 0 {cols * CW:.1f} {rows * CH}" style="position:absolute;left:34px;top:24px;width:{cols * CW:.1f}px;height:{rows * CH}px;font-family:JBM;font-size:{FS}px;white-space:pre"><rect id="hl" x="{(c418 - .4) * CW:.1f}" y="{r418 * CH - 2:.1f}" width="{18.8 * CW:.1f}" height="{CH + 4}" rx="8" fill="#a83c06" style="opacity:0"/>' + ''.join(f'<g id="f{i}" style="opacity:{0 if i else 1}">{s}</g>' for i, (_, s) in enumerate(fs)) + f'</svg></div>\n{keys}\n',
          ''.join(f"show('#f{i}',{at(fs[i][0]):.3f});hide('#f{i - 1}',{at(fs[i][0]):.3f});" for i in range(1, len(fs))) + ''.join(f"tl.fromTo('#k{i}',{{opacity:0,y:-26}},{{opacity:1,y:0,duration:.1}},{at(k) - .1:.3f});tl.to('#k{i}',{{opacity:0,duration:.12}},{at(k) + .5:.3f});" for i, (k, _) in enumerate(KEYS)) + f"tl.to('#hl',{{opacity:1,duration:.15}},{at(T418) + .5:.3f});")
  p.write()
interactive('tui', 1920, 1080, 'rm-tui', 20.4, 37.5, 34, [(1.2, '↓'), (2.2, 's'), (3.2, '↓'), (4.2, '↵')], .3, 1700, 850)
interactive('tui-phone', 1080, 1060, 'film-tui', 20.4, 43, 34, [(1.0, '↓'), (1.8, 's'), (2.5, '↓'), (3.2, '↵')], .1, 900, 880)

# ================= stills =================
def scripts(name, W, H, phone):
    p = Project(name, W, H); S = [('banner.sh', 'Shell', 'port 22: SSH-2.0-fridge'), ('http_title.py', 'Python', "port 80: 200 'Fridge: someone left the door open'"), ('redis_open.pl', 'Perl', 'port 6379: open to everyone')]
    if phone:
        body = floor('#011a35', H - 70, H) + who('fridge', 'fr', 500, 215, H - 34) + f'<div class="h a" style="left:44px;top:40px;font-size:82px;color:{CREAM}">Snitches, in any<br>language.</div>'
        x, y, w, h, st = 40, 240, 710, 176, 200; f1, f2, n = 40, 38, 32
    else:
        body = floor('#011a35', H - 130, H) + who('fridge', 'fr', 110, 520, H - 70) + f'<div class="h a" style="left:80px;top:54px;font-size:112px;color:{CREAM}">Snitches, in any language.</div>'
        x, y, w, h, st = 680, 216, 1150, 196, 220; f1, f2, n = 46, 52, 40
    for i, (f, l, o) in enumerate(S):
        L = '<br>'.join(ragged(o, n)); col = [PEACH, CYAN, RUST][i]
        body += f'<div class="plate" style="left:{x}px;top:{y + i * st}px;width:{w}px;height:{h}px;background:{col};color:{INK};box-shadow:14px 14px 0 {INK}"><div class="m a" style="left:36px;top:14px;font-size:{f1}px;line-height:1.3"><span style="background:{INK};color:{CREAM};border-radius:12px;padding:0 16px">{f}</span></div><div class="m a" style="left:36px;top:{int(f1 * 1.3) + 20}px;font-size:{f2}px;line-height:1.14;letter-spacing:-.05em">{L}</div></div>\n'
    p.scene('s', 1, ground('s', NAVY, '#0b4378', f'left:-60px;top:-160px;width:{W * .62:.0f}px;height:{W * .92:.0f}px', dots=CYAN) + body, "tl.to('#fr',{y:0,duration:.1},0);"); p.write()
scripts('scripts', 1920, 900, False); scripts('scripts-phone', 800, 1060, True)
def adaptive(name, W, H, phone):
    p = Project(name, W, H)
    if phone: body = floor('#0a93cf', H - 70, H) + who('fort', 'fo', 220, 290, H - 34) + '<div class="h a" style="left:44px;top:36px;font-size:88px">Same firewall.<br>Less waiting.</div>' + lanes('z', 40, 240, 710, 0, 1, False, 112, 236, 28)
    else: body = floor('#0a93cf', H - 130, H) + who('fort', 'fo', 100, 520, H - 70) + '<div class="h a" style="left:80px;top:54px;font-size:112px">Same firewall. Less waiting.</div>' + lanes('z', 800, 216, 1030, 0, 1, False, 128, 262, 32)
    p.scene('z', 1, ground('z', CYAN, '#39cdff', f'left:-160px;top:-160px;width:{W * .6:.0f}px;height:{W * .72:.0f}px', 'shield') + body, "tl.to('#fo',{y:0,duration:.1},0);"); p.write()
adaptive('adaptive', 1920, 900, False); adaptive('adaptive-phone', 800, 1090, True)
