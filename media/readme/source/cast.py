"""The test machines as flat, thick-outlined characters in the style of RustScan's logo. Original art. Each stands on y=400 of a 0 0 W 400 box."""
INK, CREAM, PEACH, CYAN, RUST, NAVY, GREY, LIGHT = '#071013', '#fff4e6', '#ffc482', '#02bdfe', '#f2701d', '#02254a', '#808080', '#d5dbe0'
O = f'stroke="{INK}" stroke-width="11" stroke-linejoin="round" stroke-linecap="round"'
eye = lambda x, y, r=9: f'<circle cx="{x}" cy="{y}" r="{r}" fill="{INK}"/>'
line = lambda d, w=9: f'<path d="{d}" fill="none" stroke="{INK}" stroke-width="{w}" stroke-linecap="round" stroke-linejoin="round"/>'
CAST = {
 # electric kettle, unimpressed
 'kettle': (330, f'<path d="M232 130C330 120 330 300 236 300" fill="none" stroke="{INK}" stroke-width="46" stroke-linecap="round"/><path d="M232 130C318 124 318 296 236 300" fill="none" stroke="{GREY}" stroke-width="24" stroke-linecap="round"/>'
    f'<path d="M78 120L22 96L62 190Z" fill="{LIGHT}" {O}/><path d="M78 96H232L262 356H48Z" fill="{LIGHT}" {O}/><path d="M205 104H226L252 348H222Z" fill="{INK}" opacity=".12"/><g class="lid"><path d="M84 96Q155 40 226 96Z" fill="{RUST}" {O}/><circle cx="155" cy="54" r="15" fill="{INK}"/></g>'
    f'<rect x="28" y="352" width="254" height="42" rx="16" fill="{NAVY}" {O}/>{eye(118, 196)}{eye(186, 196)}{line("M100 172L132 182")}{line("M204 172L172 182")}{line("M128 246Q152 226 178 246")}'),
 # printer, sulking with a pale sheet
 'printer': (400, f'<path d="M96 40H304V160H96Z" fill="{CREAM}" {O}/><rect x="24" y="140" width="352" height="170" rx="24" fill="{LIGHT}" {O}/><path d="M300 146H362Q370 146 370 160V296Q370 304 356 304H320Z" fill="{INK}" opacity=".12"/><path d="M74 262H326V394H74Z" fill="{CREAM}" {O}/>'
    f'<rect x="52" y="240" width="296" height="34" rx="12" fill="{NAVY}" {O}/><path d="M112 312H288M112 346H240" stroke="{GREY}" stroke-width="10" stroke-linecap="round" opacity=".55"/>{eye(150, 184)}{eye(222, 184)}{line("M164 218H208")}<circle cx="326" cy="184" r="13" fill="{RUST}" stroke="{INK}" stroke-width="7"/>'),
 # fridge with its door open
 'fridge': (330, f'<rect x="24" y="8" width="196" height="376" rx="24" fill="{LIGHT}" {O}/><path d="M34 140H210V372H34Z" fill="{PEACH}" {O}/><path d="M34 214H210M34 292H210" stroke="{INK}" stroke-width="8"/><rect x="58" y="166" width="30" height="44" rx="6" fill="{RUST}" stroke="{INK}" stroke-width="7"/><path d="M112 210V176L126 160L140 176V210Z" fill="{CYAN}" stroke="{INK}" stroke-width="7" stroke-linejoin="round"/><circle cx="82" cy="270" r="19" fill="{RUST}" stroke="{INK}" stroke-width="7"/><circle cx="128" cy="272" r="17" fill="{CREAM}" stroke="{INK}" stroke-width="7"/>'
    f'<path d="M220 140L308 172V398L220 376Z" fill="{LIGHT}" {O}/><path d="M290 232V312" stroke="{INK}" stroke-width="13" stroke-linecap="round"/>{eye(92, 66)}{eye(156, 66)}<ellipse cx="124" cy="100" rx="13" ry="15" fill="{INK}"/><path d="M52 384V398M192 384V398" stroke="{INK}" stroke-width="16"/>'),
 # teapot, delighted
 'teapot': (460, f'<path d="M322 170C430 130 440 320 312 306" fill="none" stroke="{INK}" stroke-width="48" stroke-linecap="round"/><path d="M322 170C416 138 424 312 312 306" fill="none" stroke="{RUST}" stroke-width="26" stroke-linecap="round"/><path d="M128 300C70 296 82 190 22 172L58 138C122 152 116 214 154 222Z" fill="{RUST}" {O}/>'
    f'<ellipse cx="224" cy="262" rx="124" ry="122" fill="{RUST}" {O}/><path d="M300 176A124 122 0 0 1 262 380A150 150 0 0 0 300 176Z" fill="{INK}" opacity=".16"/><g class="lid"><path d="M150 158Q224 84 298 158Z" fill="{PEACH}" {O}/><circle cx="224" cy="102" r="17" fill="{INK}"/></g><path d="M168 386H280" stroke="{INK}" stroke-width="22" stroke-linecap="round"/>{eye(186, 234, 11)}{eye(258, 234, 11)}<path d="M186 276Q222 320 260 276Z" fill="{INK}"/>'),
 # the firewall: a fort with its eyes shut and its gate down
 'fort': (460, f'<path d="M20 60V20H76V52H112V20H168V130H292V20H348V52H384V20H440V60V394H20Z" fill="{LIGHT}" {O}/><path d="M368 66H434V388H368Z" fill="{INK}" opacity=".12"/><path d="M36 330H92M60 366H120M340 340H398M372 300H424M36 110H84M392 110H424" stroke="{INK}" stroke-width="7" stroke-linecap="round" opacity=".35"/>'
    f'{line("M128 186Q152 206 176 186", 11)}{line("M284 186Q308 206 332 186", 11)}<path d="M160 394V300Q230 226 300 300V394Z" fill="{NAVY}" {O}/><path d="M196 276V390M230 262V390M264 276V390M164 322H296M164 358H296" stroke="{GREY}" stroke-width="9"/>'),
}
def who(name, id, x, h, foot=1712):
    """Puts a character on the floor line, feet on `foot`."""
    w, art = CAST[name]; k = h / 400
    return f'<svg id="{id}" viewBox="0 0 {w} 400" style="position:absolute;left:{x}px;top:{foot - h}px;width:{w * k:.0f}px;height:{h}px;overflow:visible;transform-origin:50% 100%" data-layout-ignore><ellipse cx="{w / 2}" cy="398" rx="{w * .52:.0f}" ry="16" fill="{INK}" opacity=".28"/>{art}</svg>'
