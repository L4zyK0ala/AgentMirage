"""The console's look: one stylesheet and the logo, inlined into every page (strict CSP, no script, no web font).

House rules, so new pages stay in line with the old ones:

* neutral surfaces separated by 1px lines; no gradients, glows, shadows on panels or decorative motion;
* one accent (blue) for links, focus and the primary button; severity colours only for severity, always with a word;
* sentence case everywhere; the monospace face only for things you would copy (addresses, paths, rule ids, commands).
"""

from __future__ import annotations

CSS = """
:root{color-scheme:dark;
--bg:#0c0d0e;--panel:#131416;--raised:#1a1c1f;--field:#0f1011;--line:#24262a;--line-2:#363a40;
--text:#edeef0;--text-2:#b6bac1;--muted:#8b9098;
--accent:#3a6fd8;--link:#8ab0f7;--accent-dim:#18233a;
--sev-critical:#dd3c44;--sev-serious:#f08534;--sev-warning:#f2da66;--sev-good:#3fb27f;--sev-low:#737a85;
--radius:8px;--r-s:5px;
--mono:ui-monospace,"JetBrains Mono","SF Mono",Menlo,Consolas,monospace;
--sans:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif}
*{box-sizing:border-box}
html{background:var(--bg);-webkit-font-smoothing:antialiased}
body{margin:0;color:var(--text);background:var(--bg);font:13.5px/1.5 var(--sans)}
a{color:var(--link)}
b{font-weight:600}
.mono{font-family:var(--mono);font-size:.93em}
.num{font-variant-numeric:tabular-nums}
.muted{color:var(--muted)}
.small{font-size:12px}
.sub{color:var(--muted);font-size:12px;line-height:1.4;margin-top:2px}
.nowrap{white-space:nowrap}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;flex:none;background:var(--c)}

/* shell */
.app{display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}
.side{border-right:1px solid var(--line);padding:18px 12px;position:sticky;top:0;height:100vh;display:flex;
flex-direction:column;gap:22px;overflow-y:auto}
.brand{display:flex;align-items:center;gap:10px;padding:0 8px;color:var(--text)}
.brand svg{flex:none}
.brand b{display:block;font:600 15px/1.2 var(--sans)}
.brand span{display:block;text-wrap:balance;color:var(--muted);font-size:11.5px;line-height:1.35;margin-top:2px}
.side nav{display:flex;flex-direction:column;gap:18px}
.nav-grp{display:flex;flex-direction:column;gap:1px}
.nav-lbl{font-size:12px;color:var(--muted);padding:0 10px 5px}
.side nav a{display:flex;align-items:center;gap:10px;padding:7px 10px;border-radius:var(--r-s);color:var(--text-2);
text-decoration:none;font-size:13.5px;line-height:1.35}
.side nav a:hover{background:var(--panel);color:var(--text)}
.side nav a[aria-current]{background:var(--raised);color:var(--text);font-weight:500}
.side nav svg{width:17px;height:17px;flex:none;stroke:currentColor;fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round;color:var(--muted)}
.side nav a[aria-current] svg{color:var(--link)}
.side .foot{margin-top:auto;color:var(--muted);font-size:12px;line-height:1.7;padding:12px 10px 0;border-top:1px solid var(--line)}
.side .foot .dot{margin-right:7px}
.main{min-width:0;max-width:1560px;padding:0 28px 32px}
.head{display:flex;align-items:center;gap:12px;padding:20px 0 18px;flex-wrap:wrap}
.head h1{margin:0 auto 0 0;font:600 20px/1.25 var(--sans)}
.head h1 small a{color:var(--link);text-decoration:none}.head h1 small a:hover{text-decoration:underline}
.head h1 small{display:block;color:var(--muted);font:400 13px/1.45 var(--sans);margin-top:3px}
footer{color:var(--muted);font-size:12px;margin-top:22px;display:flex;gap:6px 20px;flex-wrap:wrap}
.flash{margin:0 0 14px;padding:10px 14px;border-radius:var(--radius);font-size:13px;
border:1px solid color-mix(in srgb,var(--sev-good) 45%,var(--line));background:color-mix(in srgb,var(--sev-good) 10%,var(--panel))}
.flash.err{border-color:color-mix(in srgb,var(--sev-critical) 50%,var(--line));background:color-mix(in srgb,var(--sev-critical) 12%,var(--panel))}

/* controls: every button, segment and field is 32px high (28px when small) */
.btn,.seg,.mode summary{font:500 13px/1 var(--sans);color:var(--text);white-space:nowrap;text-decoration:none;cursor:pointer;
display:inline-flex;align-items:center;justify-content:center;gap:7px;height:32px;padding:0 12px}
.btn,.mode summary{border:1px solid var(--line-2);border-radius:var(--r-s);background:var(--raised)}
.btn:hover,.mode summary:hover{background:#23262a;border-color:#474c54}
.btn.small{height:28px;padding:0 10px;font-size:12.5px}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.primary:hover{background:#3364c6;border-color:#3364c6}
.btn.danger{color:#f5a9ab;border-color:color-mix(in srgb,var(--sev-critical) 50%,var(--line));background:color-mix(in srgb,var(--sev-critical) 12%,var(--panel))}
.btn.danger:hover{background:color-mix(in srgb,var(--sev-critical) 26%,var(--panel));color:#fff}
.btn[aria-disabled]{opacity:.4;cursor:default}
.act{display:inline-flex;gap:6px;align-items:center;margin:0;flex-wrap:wrap}
.segs,.tabs{display:inline-flex;border:1px solid var(--line-2);border-radius:var(--r-s);overflow:hidden;background:var(--field)}
.segs .act{display:flex}
.seg{border:0;border-radius:0;background:transparent;color:var(--muted);height:28px;padding:0 11px;font-size:12.5px}
details.more>.note{padding-top:0}
.segs>*+*{border-left:1px solid var(--line-2)}
.seg:hover{color:var(--text);background:var(--raised)}
.seg.on{background:var(--accent-dim);color:#c5d8fb;cursor:default}
.tabs a{display:inline-flex;align-items:center;height:30px;padding:0 12px;text-decoration:none;color:var(--muted);font-size:13px}
.tabs a+a{border-left:1px solid var(--line)}
.tabs a:hover{color:var(--text)}
.tabs a[aria-current]{background:var(--raised);color:var(--text);font-weight:500}
input[type=text],input[type=search],input[type=number],input[type=password],input[type=date],select{font:13px var(--sans);height:32px;background:var(--field);color:var(--text);
border:1px solid var(--line-2);border-radius:var(--r-s);padding:0 10px;max-width:100%;min-width:0}
input::placeholder{color:var(--muted);opacity:1}
input:focus,select:focus,:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.mode{position:relative}
.mode summary{list-style:none}
.mode summary::-webkit-details-marker{display:none}
.mode summary::after{content:"";width:5px;height:5px;border:solid var(--muted);border-width:0 1.5px 1.5px 0;transform:translateY(-1px) rotate(45deg)}
.mode .drop{position:absolute;right:0;top:calc(100% + 6px);z-index:5;width:340px;max-width:80vw;background:var(--raised);
border:1px solid var(--line-2);border-radius:var(--radius);padding:14px 16px;box-shadow:0 10px 30px rgba(0,0,0,.45)}
.mode .drop p{margin:0 0 12px;color:var(--text-2);font-size:13px}

/* one line on how things stand */
.posture{display:flex;align-items:center;gap:8px 12px;flex-wrap:wrap;margin:0 0 14px;padding:11px 16px;border:1px solid var(--line);
border-radius:var(--radius);background:var(--panel);color:var(--text-2)}
.posture p{margin:0}
.posture p b{color:var(--text)}

/* figures: one panel divided by lines */
.kpis{display:grid;grid-template-columns:repeat(6,1fr);border:1px solid var(--line);border-radius:var(--radius);background:var(--panel);
overflow:hidden;margin-bottom:14px}
.kpi{padding:14px 18px 15px;min-width:0;color:inherit;text-decoration:none;box-shadow:1px 0 0 var(--line),0 1px 0 var(--line)}
a.kpi:hover{background:var(--raised)}
.kpi .k{color:var(--text-2);font-size:13px}
.kpi .v{font:600 25px/1.25 var(--sans);font-variant-numeric:tabular-nums;margin-top:5px}
.kpi .v.long{font-size:19px;line-height:31px}
.kpi .s{color:var(--muted);font-size:12px;margin-top:2px}

/* panels */
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:14px;margin-bottom:14px}
.grid.start{align-items:start}
.c4{grid-column:span 4}.c5{grid-column:span 5}.c6{grid-column:span 6}.c7{grid-column:span 7}.c8{grid-column:span 8}.c12{grid-column:span 12}
.stack{display:flex;flex-direction:column;gap:14px}
.stack>.panel:last-child{flex:1}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);min-width:0;overflow:hidden;display:flex;flex-direction:column}
.panel>h2{margin:0;padding:0 16px;min-height:50px;display:flex;align-items:center;gap:12px;font:600 14.5px/1.3 var(--sans)}
.panel>h2 small{margin-left:auto;color:var(--muted);font:400 12.5px/1.3 var(--sans);text-align:right}
.panel>h2 .btn{margin-left:auto}
.panel>h2 small+.btn{margin-left:0}
.body{padding:2px 16px 16px}
.scroll+.body{padding-top:14px;border-top:1px solid var(--line)}
.note{color:var(--muted);font-size:12.5px;margin:0;padding:0 16px 14px;max-width:110ch}
.empty{color:var(--muted);padding:4px 16px 18px;font-size:13px}
details.more>summary{padding:0 16px 14px;color:var(--text-2);font-size:12.5px;cursor:pointer}
details.more>summary:hover{color:var(--text)}
td .chip+.rowact{margin-top:6px;gap:6px;flex-wrap:nowrap}
@media(max-width:1300px){td .chip+.rowact{flex-wrap:wrap}}
.rowact{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.setrow{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px 24px;align-items:center;padding:13px 16px;border-top:1px solid var(--line)}
.kv{display:grid;grid-template-columns:140px minmax(0,1fr);gap:9px 16px;margin:0}
.kv dt{color:var(--muted)}
.kv dd{margin:0;word-break:break-word}

/* tables */
.scroll{overflow-x:auto;border-top:1px solid var(--line);scrollbar-width:thin;scrollbar-color:var(--line-2) transparent}
.scroll.box{max-height:440px;overflow:auto}
.scroll.box thead th{position:sticky;top:0;background:var(--panel);z-index:1;box-shadow:inset 0 -1px 0 var(--line)}
table{width:100%;border-collapse:collapse}
th{text-align:left;color:var(--muted);font:400 12.5px/1.2 var(--sans);padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
th:first-child,td:first-child{padding-left:16px}
th:last-child,td:last-child{padding-right:16px}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:rgba(255,255,255,.02)}
.time{font-variant-numeric:tabular-nums;color:var(--text-2);white-space:nowrap}
.ipl{color:var(--link);text-decoration:none}
.ipl:hover{text-decoration:underline}
.ua,.path{font-family:var(--mono);font-size:12px;color:var(--text-2);word-break:break-all}
.ua{max-width:360px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.ua.one{-webkit-line-clamp:1;max-width:520px;color:var(--muted)}
.ua.full{max-width:none;display:block}
.feed .path{max-width:520px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal;color:var(--text)}
.feed.brief .path,.feed.brief .ua.one{max-width:270px}
.verb{color:var(--muted)}

/* badges */
.sev,.res,.chip{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:22px;padding:0 9px;border-radius:4px;
font:500 12px/1 var(--sans);white-space:nowrap;border:1px solid var(--line-2);background:var(--raised);color:var(--text-2)}
.sev{min-width:64px;color:color-mix(in srgb,var(--c) 40%,#fff);background:color-mix(in srgb,var(--c) 20%,var(--panel));border-color:color-mix(in srgb,var(--c) 60%,var(--panel))}
.sev.none{background:transparent;color:var(--text-2);border-color:var(--line-2)}
.res.refused{--c:var(--sev-critical)}.res.trap{--c:var(--accent)}
.chip.on{--c:var(--sev-good)}.chip.off{--c:var(--sev-critical)}.chip.warn{--c:var(--sev-warning)}
.res.refused,.res.trap,.chip.on,.chip.off,.chip.warn{color:color-mix(in srgb,var(--c) 45%,#fff);background:color-mix(in srgb,var(--c) 14%,var(--panel));border-color:color-mix(in srgb,var(--c) 40%,var(--panel))}
.tags{display:flex;flex-wrap:wrap;gap:4px}
.tag{font:12px/1 var(--mono);padding:4px 6px;border-radius:4px;background:var(--raised);color:var(--text-2);white-space:nowrap;text-decoration:none}
a.tag:hover{color:var(--text);background:#282b30}
.tag.fw{color:#f5a9ab;background:color-mix(in srgb,var(--sev-critical) 16%,var(--panel))}
.score{display:flex;align-items:center;gap:10px;min-width:110px}
.score .tr{flex:1;height:4px;background:var(--line);border-radius:2px;overflow:hidden}
.score .tr i{display:block;height:100%;background:var(--c)}

/* lists */
.bars{list-style:none;margin:0;padding:0 0 10px}
.bars li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:5px 12px;padding:5px 16px}
.bars .l{color:var(--text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bars .n{text-align:right;font-variant-numeric:tabular-nums}
.bars .t{grid-column:1/-1;height:4px;background:var(--line);border-radius:2px;overflow:hidden}
.bars .t i{display:block;height:100%;background:var(--accent)}
.wl{list-style:none;margin:0;padding:0}
.wl li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px;align-items:center;padding:11px 16px;border-top:1px solid var(--line)}
.wl b{font-weight:500}
.det{border-top:1px solid var(--line)}
.det summary{list-style:none;cursor:pointer;padding:10px 16px;display:grid;grid-template-columns:minmax(0,1fr) auto 8px;gap:12px;align-items:center}
.det summary::-webkit-details-marker{display:none}
.det summary:hover{background:var(--raised)}
.det summary::after{content:"";width:6px;height:6px;border:solid var(--muted);border-width:1.5px 1.5px 0 0;transform:rotate(45deg)}
.det[open] summary::after{transform:rotate(135deg)}
.det .t{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:500}
.det dl{margin:0;padding:2px 16px 12px;display:grid;grid-template-columns:auto minmax(0,1fr);gap:6px 16px}
.det dt{color:var(--muted)}
.det dd{margin:0;text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.det>.btn{margin:0 16px 14px;display:flex}

/* charts and the map */
.legend{display:flex;gap:6px 18px;flex-wrap:wrap;color:var(--text-2);font-size:12.5px;align-items:center}
.legend span{display:inline-flex;align-items:center;gap:7px}
.legend i{width:8px;height:8px;border-radius:2px;background:var(--c)}
.legend i.round{border-radius:50%}
.legend i.line{height:2px;width:16px;border-radius:0}
.chart{display:block;margin-top:12px}
.chart text{fill:var(--muted);font:11px var(--sans);font-variant-numeric:tabular-nums}
.chart .grid-l{stroke:var(--line);stroke-width:1}
.chart .hit{fill:transparent}
.chart .hit:hover{fill:rgba(255,255,255,.04)}
.map{padding:6px 16px 16px;display:flex;flex-direction:column;gap:12px;flex:1;justify-content:space-between}
.map svg{display:block;width:100%;height:auto;margin:auto 0}
.map path{fill:none;stroke-width:4.4;stroke-linecap:round}
.map .land{stroke:#33373c}
.map .hit{stroke-width:5.6}
.map .area{fill:transparent;stroke:none}
.map .area:hover{fill:rgba(255,255,255,.07)}

/* log search */
.searchbar,.filters,.qchips{display:flex;gap:8px;flex-wrap:wrap;align-items:center;padding:0 16px 10px}
.searchbar .q{flex:1 1 280px}
.filters select{flex:0 1 auto}
.filters input{flex:1 1 90px;max-width:170px}
.qchips{padding-bottom:14px;color:var(--muted);font-size:12.5px;gap:6px}
.qchip{display:inline-flex;align-items:center;height:26px;padding:0 10px;border-radius:4px;border:1px solid var(--line-2);color:var(--text-2);text-decoration:none}
.qchip:hover{color:var(--text);background:var(--raised)}
.qchip.on{background:var(--accent-dim);border-color:var(--accent);color:#c5d8fb}
.spacer{margin-left:auto;display:flex;gap:6px}
.pager{display:flex;gap:16px;align-items:center;justify-content:flex-end;padding:11px 16px;color:var(--muted);font-size:12.5px;border-top:1px solid var(--line)}
.pager a{text-decoration:none}
.pager a:hover{text-decoration:underline}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;align-items:end}
.field label{display:block;font-size:12.5px;color:var(--text-2);margin-bottom:5px}
.field input,.field select{width:100%}
.field.wide{grid-column:span 2}
.ticks{border:0;margin:16px 0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px 28px;min-width:0}
.ticks legend{padding:0;margin-bottom:10px;font-size:12.5px;color:var(--text-2)}
.tick{display:flex;gap:10px;align-items:flex-start;cursor:pointer}
.tick input{margin:3px 0 0;flex:none;accent-color:var(--accent);width:15px;height:15px}
.tick b{display:block;font-weight:500}
.tick small{display:block;color:var(--muted);font-size:12.5px;line-height:1.45}
.form-end{margin-top:18px}
[hidden]{display:none!important}
.views{margin-bottom:14px}
.locked{border:0;margin:0;padding:0;min-width:0;opacity:.6}
.form-grid.first,.form-grid.links{margin-top:16px}
textarea{width:100%;resize:vertical;font:12.5px/1.5 var(--mono);padding:8px 10px;color:var(--text);background:var(--field);border:1px solid var(--line-2);border-radius:var(--r-s)}
.facts{list-style:disc;padding-left:34px}.facts li+li{margin-top:5px}
.note ul{margin:6px 0 0;padding-left:18px}
.matrix{margin-top:16px;border:1px solid var(--line);border-radius:var(--r-s)}
.matrix td:not(:first-child){width:120px}
.matrix .part th{text-align:left;padding-top:14px}
.pick{display:inline-flex;gap:7px;align-items:center;cursor:pointer;color:var(--text-2)}
.pick input{margin:0;accent-color:var(--accent)}
.feed .wrap{max-width:460px;overflow-wrap:anywhere;color:var(--text-2)}
.door{max-width:400px;margin:0 auto;padding:12vh 20px 40px}
.door .brand{padding:0;margin-bottom:28px}
.door h1{font:600 20px/1.3 var(--sans);margin:0 0 16px}
.door h2{font:600 14px/1.3 var(--sans);margin:26px 0 8px}
.door form .field{margin-bottom:14px}
.door form+.rowact,.door table+.rowact{margin-top:22px}
.door p.small{margin-top:16px}
.rowact.ends{justify-content:flex-end;flex-wrap:nowrap}

/* game trap */
.lives{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));border-top:1px solid var(--line)}
.live{padding:16px;display:grid;grid-template-columns:112px minmax(0,1fr);gap:12px 16px;box-shadow:1px 0 0 var(--line),0 1px 0 var(--line)}
.live .big{font:600 22px/1.2 var(--sans);font-variant-numeric:tabular-nums}
.live .lab{color:var(--muted);font-size:12px}
.live .who{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.live .row{display:flex;gap:6px 18px;flex-wrap:wrap;margin:10px 0}
.live .ua{grid-column:1/-1}
.prog{height:4px;border-radius:2px;background:var(--line);overflow:hidden}
.prog i{display:block;height:100%;background:var(--accent)}
.yard{display:block;width:100%;height:auto}
.replay{display:grid;grid-template-columns:minmax(220px,340px) minmax(0,1fr);gap:28px;padding:2px 16px 18px;align-items:start}
.steps{display:flex;gap:6px;flex-wrap:wrap;margin-top:12px}
.dots circle:hover{stroke:var(--text);stroke-width:2}

/* knowledge base */
.kb{display:grid;grid-template-columns:216px minmax(0,1fr);gap:36px;align-items:start}
.kb-nav{position:sticky;top:20px;display:grid;gap:18px;font-size:13px}
.kb-nav summary{padding:0 0 7px;font-weight:500;color:var(--text);cursor:pointer}
.kb-nav h3{margin:0;padding:12px 0 4px 12px;border-left:1px solid var(--line);font:400 12px/1.4 var(--sans);color:var(--muted)}
.kb-nav a{display:block;padding:5px 0 5px 12px;border-left:1px solid var(--line);color:var(--text-2);text-decoration:none;line-height:1.4}
.kb-nav a:hover{color:var(--text);border-color:var(--line-2)}
.kb-nav a[aria-current]{color:var(--text);border-color:var(--link);font-weight:500}
.doc{max-width:860px;font-size:14px;line-height:1.6}
.doc h2{font:600 19px/1.3 var(--sans);margin:0 0 8px}
.doc h3{font:600 15px/1.35 var(--sans);margin:30px 0 10px}
.doc p{margin:0 0 12px;color:var(--text-2);max-width:72ch}
.doc .lead{color:var(--text-2);font-size:14.5px}
.doc table{border-top:1px solid var(--line);border-bottom:1px solid var(--line);font-size:13.5px}
.doc th:first-child,.doc td:first-child{padding-left:0}
.doc td{vertical-align:top}
.doc td:first-child{color:var(--text);white-space:nowrap}
.doc code,.doc pre{font-family:var(--mono);font-size:12.5px}
.doc td code{word-break:break-all;user-select:all}
.doc pre{margin:0;padding:13px 16px;border:1px solid var(--line);border-radius:var(--radius);background:var(--panel);line-height:1.6;overflow-x:auto;user-select:all}
.doc .crumb{color:var(--muted);font-size:13px;margin:0 0 10px}
.kb-index{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:32px;margin-top:26px}
.kb-index h3{margin:0 0 6px;padding-top:14px;border-top:1px solid var(--line-2)}.kb-index p{font-size:13.5px;min-height:3.2em}
.kb-index h4,.tabs-by h4{font:400 12.5px/1.4 var(--sans);color:var(--muted);margin:14px 0 4px}
.kb-index ul{list-style:none;margin:0;padding:0;font-size:13.5px;line-height:1.95}
.tabs-by td:first-child{width:220px}
.parts td:first-child{color:var(--link);width:26px}.parts td:nth-child(2){color:var(--text);font-weight:500;width:178px}.parts td:nth-child(3){width:38%}
.parts tr:target td{background:var(--accent-dim)}
.flow.sketch{margin:22px 0 20px}.sketch a:hover rect{stroke:var(--accent)}.sketch .n{text-anchor:start;fill:var(--link);font-weight:600}.sketch .start{font-weight:400}
.jobs{margin:0;max-width:76ch}.jobs dt{font-weight:500;margin-top:14px}.jobs dd{margin:3px 0 0;color:var(--text-2)}
.doc .steps-l+p{margin-top:16px}
.steps-l{list-style:none;counter-reset:s;margin:0;padding:0;display:grid;gap:12px}
.steps-l li{counter-increment:s;display:grid;grid-template-columns:24px minmax(0,1fr);gap:12px;max-width:76ch}
.steps-l li::before{content:counter(s);height:24px;border:1px solid var(--line-2);border-radius:4px;font-size:12.5px;line-height:22px;text-align:center;color:var(--text-2)}
.flow{display:block;width:100%;height:auto;margin:6px 0 4px}
.flow rect{fill:var(--panel);stroke:var(--line-2)}
.flow .us rect{fill:var(--accent-dim);stroke:var(--accent)}
.flow text{fill:var(--text);font:500 13px var(--sans);text-anchor:middle}
.flow .s{fill:var(--muted);font-weight:400;font-size:12px}
.flow path{fill:none;stroke:var(--muted);stroke-width:1.3}
.flow .opt{stroke-dasharray:4 4}
.flow .end{text-anchor:end}.flow .start{text-anchor:start}
.flow.wide{min-width:560px}
.ways{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.way{display:block;padding:14px 16px 12px;border:1px solid var(--line);border-radius:var(--radius);color:inherit;text-decoration:none}
.way:hover{border-color:var(--line-2);background:var(--panel)}
.way h4,.road h4{font:600 14px/1.35 var(--sans);margin:0 0 6px;color:var(--text)}
.way .flow.wide{min-width:0}.way .flow text{font-size:19px}.way .flow .s{display:none}.way .flow g text{transform:translateY(9px)}
.way p{margin:8px 0;font-size:13.5px}
.way dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:3px 10px;margin:0;font-size:13px}
.way dt{color:var(--muted)}.way dd{margin:0;color:var(--text-2)}
.road{list-style:none;margin:18px 0 0;padding:0;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:18px;border-top:1px solid var(--line-2)}
.road li{position:relative;padding-top:16px;font-size:13.5px}
.road li::before{content:"";position:absolute;top:-5px;left:0;width:9px;height:9px;border-radius:50%;background:var(--link)}
.road .when{color:var(--muted);font-size:12.5px;margin-bottom:3px}
.road .gate{font-size:13px;color:var(--muted)}.road .gate b{font-weight:500;color:var(--text-2)}
.pn{display:flex;justify-content:space-between;gap:16px;margin-top:34px;padding-top:14px;border-top:1px solid var(--line)}
.pn a{text-decoration:none}.pn a:hover{text-decoration:underline}

@media (max-width:1200px){.kpis{grid-template-columns:repeat(3,1fr)}.c4,.c5,.c6,.c7,.c8{grid-column:span 12}}
@media (max-width:1000px){.app{grid-template-columns:minmax(0,1fr)}
.side{position:static;height:auto;padding:14px 16px 10px;gap:12px;border-right:0;border-bottom:1px solid var(--line)}
.side nav{flex-direction:row;overflow-x:auto;gap:2px;scrollbar-width:none}
.nav-grp{flex-direction:row}.nav-lbl,.side .foot{display:none}.side nav a{white-space:nowrap}
.main{padding:0 16px 28px}.kb{grid-template-columns:minmax(0,1fr);gap:26px}.ways,.kb-index{grid-template-columns:minmax(0,1fr)}.kb-index p{min-height:0}
.road{grid-template-columns:minmax(0,1fr);border-top:0;border-left:1px solid var(--line-2);gap:20px}.road li{padding:0 0 0 18px}.road li::before{top:6px;left:-5px}
.kb-nav{position:static;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));padding-bottom:20px;border-bottom:1px solid var(--line)}}
@media (max-width:640px){.kpis{grid-template-columns:repeat(2,1fr)}.kv{grid-template-columns:1fr;gap:2px}.kv dd{margin-bottom:9px}
.setrow{grid-template-columns:1fr;justify-items:start}.field.wide{grid-column:auto}.replay{grid-template-columns:1fr}.doc td:first-child{white-space:normal}}
"""

LOGO = """<svg width="30" height="30" viewBox="0 0 36 36" aria-hidden="true" fill="none" stroke="#8ab0f7" stroke-linecap="round">
<path d="M18 2.5 31 7.2v10C31 24.8 25.4 30.8 18 33.5 10.6 30.8 5 24.8 5 17.2v-10Z" stroke-width="2" stroke-linejoin="round"/>
<path d="M12 17.5a6 6 0 0 1 12 0M9.5 17.5h17" stroke-width="2"/>
<path d="M12.5 22h11M15 26h6" stroke-width="2" opacity=".55"/></svg>"""
