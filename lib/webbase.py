# -*- coding: utf-8 -*-
"""
webbase.py — Web 控制台与工具箱共用的设计系统 (CSS + JS 基础库)

两个界面 (webconsole 题目站 / toolkit_web 工具箱) 共用本模块的 BASE_CSS 与
JS_HELPERS, 保证视觉与交互一致。
"""

from functools import cache

from labenv import LAB


LOGO_URL = "/assets/yihan.png"


@cache
def brand_logo():
    try:
        return (LAB / "yihan.png").read_bytes()
    except OSError:
        return None


BASE_CSS = r"""
:root{
  --bg:#f4f6fa; --panel:#fff; --panel2:#eef3fa; --line:#dce4ef;
  --line2:#c9d5e5; --txt:#14243d; --dim:#4a5d77; --dim2:#5b6d85;
  --acc:#154dc6; --acc2:#244572; --acc-strong:#103da3; --accent-soft:#e8f0ff;
  --ok:#126044; --warn:#765209; --err:#a3343e;
  --r:18px; --r2:10px; --code:#f0f4fa; --focus:#2861dc;
  --lift:0 2px 3px #182e4b06,0 8px 22px #182e4b04;
  --mono:ui-monospace,"Cascadia Code","JetBrains Mono",Consolas,"Courier New",monospace;
  --sans:"Segoe UI",system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0}
html{font-size:16px;-webkit-text-size-adjust:100%}
body{background:var(--bg);
  color:var(--txt);font-family:var(--sans);min-height:100vh;line-height:1.6}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
::selection{background:#d7e6ff;color:var(--txt)}
:focus-visible{outline:2px solid var(--focus);outline-offset:3px}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:#bac9dd;border-radius:6px}
::-webkit-scrollbar-thumb:hover{background:#8da3be}
::-webkit-scrollbar-track{background:transparent}

/* ---------- 布局 ---------- */
.shell{display:flex;min-height:100vh}
.side{width:236px;flex:0 0 236px;border-right:1px solid var(--line);
  background:var(--panel);color:var(--txt);position:sticky;top:0;height:100dvh;
  display:flex;flex-direction:column;padding:22px 16px 16px;gap:20px;overflow-y:auto}
.brand{display:flex;align-items:center;gap:10px;padding:4px 3px;color:var(--txt);line-height:1.3;
  font-weight:750;font-size:.94rem;letter-spacing:-.015em}
.brand:hover{text-decoration:none;color:var(--acc)}
.brand-logo{position:relative;display:block;width:62px;height:46px;flex:none;overflow:hidden;
  border-radius:11px;background:#fff;box-shadow:inset 0 0 0 1px var(--line)}
.brand-logo img{position:absolute;inset:50% auto auto 50%;width:78px;height:78px;
  transform:translate(-50%,-50%);mix-blend-mode:multiply}
.brand small{color:var(--dim2);font-weight:500;font-size:.72rem;display:block;margin-top:3px}
.nav{display:flex;flex-direction:column;gap:2px}
.nav a{display:flex;align-items:center;gap:10px;min-height:42px;padding:8px 11px;border-radius:var(--r2);
  color:var(--dim);font-size:.88rem;font-weight:550;text-decoration:none;transition:.15s}
.nav a:hover{background:var(--panel2);color:var(--txt);text-decoration:none}
.nav a.on{background:var(--accent-soft);color:var(--acc);font-weight:700}
.nav a .ic{width:19px;text-align:center;font-size:.95rem;color:var(--acc2)}
.nav a.on .ic{color:currentColor}
.nav a.nav-external{margin-top:10px;border-top:1px solid var(--line);border-radius:0 0 var(--r2) var(--r2)}
.side .foot{margin-top:auto;padding:10px 11px;border-radius:var(--r2);background:var(--panel2);
  color:var(--dim);font-size:.74rem;line-height:1.6}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:12px;
  min-height:56px;padding:10px clamp(16px,3vw,36px);background:#ffffffef;backdrop-filter:blur(12px);
  border-bottom:1px solid var(--line)}
.topbar .title{min-width:0;overflow-wrap:anywhere;font-size:.87rem;font-weight:650}
.topbar .sp{flex:1}
.page{padding:clamp(16px,3vw,36px);max-width:1380px;width:100%;margin:0 auto}
.page-heading{margin-bottom:24px}
.page-heading h1{font-size:clamp(1.55rem,2.6vw,2rem);letter-spacing:-.035em;overflow-wrap:anywhere}
.page-heading p{margin-top:6px;color:var(--dim)}
.hero{position:relative;isolation:isolate;overflow:hidden;display:grid;grid-template-columns:minmax(0,1fr) minmax(190px,.65fr);
  align-items:center;gap:16px;background:linear-gradient(110deg,#fff 25%,#eff5ff 72%,#e5efff);
  border:1px solid #d7e3f6;border-radius:24px;padding:clamp(24px,4vw,50px);box-shadow:var(--lift)}
.hero::after{content:"";pointer-events:none;position:absolute;z-index:-1;inset:0 0 0 42%;
  background:radial-gradient(circle,#1a53b72b .8px,transparent 1px) 0 0/14px 14px;
  mask-image:linear-gradient(90deg,transparent,#000 72%)}
.hero h1{font-size:clamp(1.8rem,4vw,3.15rem);letter-spacing:-.045em;margin-bottom:8px}
.hero p{color:var(--dim);max-width:46ch}
.hero .actions{margin-top:23px}
.hero-mark{justify-self:end;display:grid;place-items:center;position:relative;
  width:min(100%,335px);height:clamp(112px,16vw,212px)}
.hero-mark img{position:absolute;width:100%;max-width:310px;aspect-ratio:1;
  height:auto;mix-blend-mode:multiply}
.section{margin-top:22px}
.section-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.metric-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:15px}
.metric{border-radius:var(--r2);background:var(--panel2);padding:11px 13px}
.metric strong{display:block;font-size:1.45rem;color:var(--acc);font-variant-numeric:tabular-nums}

/* ---------- 通用组件 ---------- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:39px;padding:7px 14px;border-radius:var(--r2);
  border:1px solid var(--line2);background:var(--panel);color:var(--txt);cursor:pointer;
  font-size:.88rem;font-family:inherit;transition:.15s;white-space:nowrap}
.btn:hover{border-color:var(--acc);color:var(--acc);text-decoration:none}
.btn.primary{background:var(--acc);color:#fff;border-color:var(--acc);font-weight:600}
.btn.primary:hover{background:var(--acc-strong);border-color:var(--acc-strong)}
.btn.ghost{background:transparent}
.btn.sm{min-height:34px;padding:5px 10px;font-size:.8rem}
.btn:disabled{opacity:.5;cursor:progress}
.chip{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:99px;
  border:1px solid var(--line2);background:transparent;color:var(--dim);cursor:pointer;
  font-size:.83rem;font-family:inherit;transition:.15s}
.chip:hover{color:var(--txt);border-color:var(--acc)}
.chip.on{background:var(--accent-soft);
  color:var(--acc-strong);border-color:#a5bef1;font-weight:650}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:16px 17px;box-shadow:var(--lift)}
.card.pad{padding:clamp(16px,2.1vw,24px)}
.tag{display:inline-block;font-size:.72rem;padding:2px 9px;border-radius:99px;font-weight:600;letter-spacing:.2px}
.t-入门{background:rgba(52,211,153,.15);color:var(--ok)}
.t-简单{background:#e2eef4;color:#285c76}
.t-中等{background:rgba(251,191,36,.15);color:var(--warn)}
.t-困难{background:#f5e6d5;color:#86491a}
.t-专家{background:rgba(248,113,113,.18);color:var(--err)}
.t-dim{background:rgba(132,150,184,.14);color:var(--dim)}
.tag.ok{background:rgba(52,211,153,.15);color:var(--ok)}
.tag.bad{background:rgba(132,150,184,.14);color:var(--dim)}
.tag.peek{background:rgba(251,191,36,.15);color:var(--warn)}

/* ---------- flag 提交框 ---------- */
.flagin{flex:1 1 260px;min-width:0;background:var(--panel);border:1px solid var(--line2);
  color:var(--txt);border-radius:var(--r2);padding:9px 13px;font-size:.9rem;
  font-family:var(--mono);outline:none;letter-spacing:.3px;transition:.15s}
.flagin::placeholder{color:var(--dim2)}
.flagin:focus{border-color:var(--acc);box-shadow:0 0 0 3px #2861dc22}
.flagin.ok{border-color:rgba(52,211,153,.7);box-shadow:0 0 0 3px rgba(52,211,153,.12)}
.flagin.bad{border-color:rgba(248,113,113,.7);box-shadow:0 0 0 3px rgba(248,113,113,.12)}

/* ---------- 题目材料（内联展开） ---------- */
.mat{margin-bottom:14px}
.mat:last-child{margin-bottom:0}
.mat-hd{display:flex;align-items:center;gap:10px;margin-bottom:6px;flex-wrap:wrap}
.mat-hd b{font-size:.85rem;color:var(--txt)}
.mat-hd .copy,.mat-hd a.copy{flex:0 0 auto}
.mat pre.code{max-height:42vh;margin-top:2px}
.mat img{display:block;margin-top:6px}
.muted{color:var(--dim)}
.tiny{font-size:.78rem}
.mono{font-family:var(--mono)}
h1{font-size:1.5rem;line-height:1.3}
h2{font-size:1.12rem;line-height:1.35}
h3{font-size:.95rem}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.grid{display:grid;gap:12px}
.search{position:relative;flex:1 1 240px;max-width:420px}
.search input{width:100%;padding:9px 14px 9px 34px;border-radius:var(--r2);
  border:1px solid var(--line2);background:var(--panel);color:var(--txt);
  outline:none;font-size:.9rem;font-family:inherit}
.search input:focus{border-color:var(--acc);box-shadow:0 0 0 3px #2861dc22}
.search .ic{position:absolute;left:11px;top:8px;color:var(--dim2)}
select,input[type=text],input[type=number],textarea{font-family:inherit}
.sel{background:var(--panel);border:1px solid var(--line2);color:var(--txt);
  border-radius:var(--r2);padding:8px 10px;font-size:.86rem;outline:none}
.sel:focus{border-color:var(--acc)}
progress{width:120px;height:7px;border-radius:99px;overflow:hidden;border:none;background:var(--panel2)}
progress::-webkit-progress-bar{background:var(--panel2);border-radius:99px}
progress::-webkit-progress-value{background:linear-gradient(90deg,var(--acc),var(--acc2));border-radius:99px}
.bar{height:7px;border-radius:99px;background:var(--panel2);overflow:hidden}
.bar>i{display:block;height:100%;border-radius:99px;
  background:linear-gradient(90deg,var(--acc),var(--acc2));transition:width .4s}

/* ---------- 卡片墙 ---------- */
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,265px),1fr));gap:14px}
.cc{position:relative;background:var(--panel);border:1px solid var(--line);border-radius:var(--r);
  padding:16px;cursor:pointer;transition:background .16s,border-color .16s,box-shadow .16s,transform .16s;display:flex;flex-direction:column;gap:9px;
  overflow:hidden;text-decoration:none;color:inherit;box-shadow:var(--lift)}
.cc:hover{transform:translateY(-2px);border-color:#adc3e9;box-shadow:0 8px 20px #15386914;text-decoration:none}
.cc.done{background:#f7fcf9}
.cc .hd{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.cc .nm{font-weight:650;font-size:.96rem;overflow-wrap:anywhere}
.cc .pt{color:var(--acc2);font-weight:700;font-size:.81rem;white-space:nowrap}
.cc .tech{color:var(--dim);font-size:.8rem;flex:1}
.cc .ft{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:.76rem;color:var(--dim2);
  border-top:1px solid var(--line);padding-top:9px;margin-top:1px}
.cc .st{font-size:.95rem}
.cc.done .nm::after{content:" ✓";color:var(--ok)}

/* ---------- 标签页 ---------- */
.tabs{display:flex;gap:4px;border:1px solid var(--line);border-radius:var(--r2);background:var(--panel);
  padding:4px;margin:14px 0 16px;overflow-x:auto}
.tabs button{background:none;border:0;border-radius:7px;color:var(--dim);
  min-height:38px;padding:8px 12px;cursor:pointer;font-size:.86rem;font-family:inherit;white-space:nowrap}
.tabs button:hover{color:var(--txt);background:var(--panel2)}
.tabs button.on{color:var(--acc-strong);background:var(--accent-soft);font-weight:700}
.tabs button:focus-visible{outline-offset:-2px}
.pane{display:none}
.pane.on{display:block}

/* ---------- 文本块 ---------- */
pre.code{background:var(--code);border:1px solid var(--line);border-radius:var(--r2);
  padding:12px 14px;overflow:auto;font-size:.8rem;font-family:var(--mono);
  line-height:1.55;max-height:52vh;white-space:pre-wrap;word-break:break-all}
pre.code.short{max-height:none}
.kv{display:grid;grid-template-columns:130px 1fr;gap:6px 14px;font-size:.86rem}
.kv dt{color:var(--dim)}
.kv dd{font-family:var(--mono);word-break:break-all}
.md{font-size:.92rem;line-height:1.75}
.md h3{color:var(--acc);margin:1rem 0 .4rem;font-size:.98rem}
.md h4{color:var(--acc2);margin:.9rem 0 .35rem;font-size:.92rem}
.md p{margin:.45rem 0}
.md ul,.md ol{margin:.4rem 0 .4rem 1.35rem}
.md li{margin:.18rem 0}
.md code{background:var(--code);border:1px solid var(--line);border-radius:5px;
  padding:.06rem .35rem;font-size:.86em;font-family:var(--mono)}
.md pre{background:var(--code);border:1px solid var(--line);border-radius:var(--r2);
  padding:11px 13px;overflow:auto;margin:.55rem 0}
.md pre code{border:none;background:none;padding:0}
.md blockquote{border-left:3px solid var(--acc2);padding:.1rem 0 .1rem .8rem;color:var(--dim);margin:.5rem 0}
.md strong{color:var(--txt)}

/* ---------- 表单 (工具箱) ---------- */
.field{display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
.field label{font-size:.83rem;color:var(--dim);display:flex;gap:4px 8px;align-items:baseline;flex-wrap:wrap}
.field label b{color:var(--txt);font-weight:600;font-size:.87rem}
.field label span{color:var(--dim2);font-size:.76rem;font-weight:400}
.field input[type=text],.field input[type=number],.field textarea,.field select{
  background:#fff;border:1px solid var(--line2);color:var(--txt);border-radius:var(--r2);
  padding:9px 12px;font-size:.88rem;outline:none;font-family:var(--mono);width:100%}
.field textarea{min-height:88px;resize:vertical;line-height:1.5}
.field input:focus,.field textarea:focus,.field select:focus{border-color:var(--acc);box-shadow:0 0 0 3px #2861dc22}
.field .hint{font-size:.75rem;color:var(--dim2)}
.field.inline{flex-direction:row;align-items:center;gap:9px}
.field.inline input[type=checkbox]{width:16px;height:16px;accent-color:var(--acc)}
.actions{display:flex;gap:9px;align-items:center;margin-top:4px;flex-wrap:wrap}
.res{margin-top:16px;display:none}
.res.on{display:block}
.res .hd{display:flex;align-items:center;gap:9px;margin-bottom:8px}
.res .verdict{font-weight:700}
.res .verdict.ok{color:var(--ok)}
.res .verdict.bad{color:var(--err)}
.steps{margin-top:10px;font-size:.8rem;color:var(--dim)}
.steps summary{cursor:pointer;color:var(--dim2)}
.steps ol{margin:.4rem 0 0 1.2rem;font-family:var(--mono);font-size:.78rem;line-height:1.6}
.copy{background:none;border:1px solid var(--line2);color:var(--dim);border-radius:6px;
  padding:2px 7px;font-size:.72rem;cursor:pointer;font-family:inherit}
.copy:hover{color:var(--acc);border-color:var(--acc)}

/* ---------- 工具列表 ---------- */
.tools{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,226px),1fr));gap:11px}
.tool{background:var(--panel);border:1px solid var(--line);border-radius:var(--r2);
  display:block;padding:14px;cursor:pointer;transition:.15s;box-shadow:var(--lift);color:inherit}
.tool:hover{border-color:#adc3e9;transform:translateY(-1px);text-decoration:none}
.tool b{display:block;font-size:.94rem;margin-bottom:4px}
.tool span{font-size:.8rem;color:var(--dim);display:block;line-height:1.5}
.tool.on{border-color:var(--acc);background:var(--panel2)}

/* ---------- 验证过程时间线 ---------- */
.vres{display:flex;align-items:center;gap:10px;padding:10px 14px;border-radius:var(--r2);
  margin:14px 0 10px;border:1px solid var(--line2);background:var(--panel2)}
.vres.ok{border-color:rgba(52,211,153,.45);background:rgba(52,211,153,.08)}
.vres.bad{border-color:rgba(248,113,113,.45);background:rgba(248,113,113,.08)}
.vbadge{font-weight:700;font-size:.86rem}
.vres.ok .vbadge{color:var(--ok)}
.vres.bad .vbadge{color:var(--err)}
.steps2{display:flex;flex-direction:column;gap:2px;margin-top:6px}
.steps2 .st{display:flex;gap:11px;padding:7px 2px;border-bottom:1px solid rgba(34,48,77,.5)}
.steps2 .st:last-child{border-bottom:none}
.steps2 .sn{flex:0 0 22px;height:22px;border-radius:50%;display:flex;align-items:center;
  justify-content:center;font-size:.72rem;font-weight:700;background:var(--panel2);
  border:1px solid var(--line2);color:var(--dim)}
.steps2 .st.ok .sn{border-color:rgba(52,211,153,.6);color:var(--ok);background:rgba(52,211,153,.1)}
.steps2 .st.fail .sn{border-color:rgba(248,113,113,.6);color:var(--err);background:rgba(248,113,113,.1)}
.steps2 .sb{min-width:0;flex:1;font-size:.85rem;display:flex;flex-direction:column;gap:2px}
.steps2 .sb b{font-weight:600}
.steps2 .st.ok .sb b{color:var(--ok)}
.steps2 .st.fail .sb b{color:var(--err)}
.steps2 .sd{font-family:var(--mono);font-size:.76rem;color:var(--dim);
  white-space:pre-wrap;word-break:break-all}
details.io{margin-top:12px}
details.io summary{cursor:pointer;font-size:.8rem;color:var(--dim2);padding:4px 0}
details.io summary:hover{color:var(--acc)}
details.io pre{margin-top:6px}

/* ---------- Toast / 空态 / 表格 ---------- */
#toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%) translateY(8px);
  background:var(--panel2);border:1px solid var(--acc);color:var(--txt);
  padding:10px 18px;border-radius:var(--r2);opacity:0;transition:.25s;z-index:99;
  pointer-events:none;font-size:.86rem;box-shadow:0 8px 24px #18385d25;max-width:80vw}
#toast.show{opacity:1;transform:translateX(-50%)}
.empty{text-align:center;color:var(--dim);padding:3rem 1rem}
.empty .big{font-size:2.2rem;margin-bottom:.5rem;opacity:.8}
table.tb{width:100%;border-collapse:collapse;font-size:.86rem}
table.tb th{text-align:left;color:var(--dim);font-weight:500;padding:8px 10px;border-bottom:1px solid var(--line)}
table.tb td{padding:8px 10px;border-bottom:1px solid rgba(34,48,77,.55);vertical-align:top}
table.tb tr:last-child td{border-bottom:none}
table.tb tr:hover td{background:var(--panel2)}
.spin{width:15px;height:15px;border:2px solid var(--line2);border-top-color:var(--acc);
  border-radius:50%;display:inline-block;animation:sp .7s linear infinite;vertical-align:-2px}
@keyframes sp{to{transform:rotate(360deg)}}

/* ---------- 响应式 ---------- */
@media (max-width:960px){
  .shell{flex-direction:column}
  .side{width:100%;flex:none;height:auto;position:sticky;top:0;z-index:40;
    flex-direction:row;align-items:center;gap:12px;padding:8px 14px;overflow-x:auto;
    border-right:none;border-bottom:1px solid var(--line)}
  .brand{padding:0;font-size:.92rem;white-space:nowrap}
  .brand-logo{width:47px;height:35px}
  .brand-logo img{width:60px;height:60px}
  .brand small{display:none}
  .nav{flex-direction:row;gap:2px}
  .nav .grp{display:none}
  .nav a{padding:7px 10px;font-size:.83rem;white-space:nowrap}
  .nav a.nav-external{margin-top:0;border-top:0;border-radius:var(--r2)}
  .nav a .ic{width:auto}
  .side .foot{display:none}
  .page{padding:14px}
  .topbar{padding:10px 14px}
  .cards{grid-template-columns:repeat(2,minmax(0,1fr))}
  .kv{grid-template-columns:1fr}
  .kv dt{margin-top:6px}
}
@media (max-width:640px){
  html{font-size:15px}
  .side{flex-wrap:wrap;gap:5px;padding:8px 12px 5px}
  .side .brand{width:100%}
  .side .nav{flex-wrap:wrap;gap:2px}
  .side .nav a{min-height:34px;padding:5px 8px;gap:4px;font-size:.81rem}
  .side .nav a .ic{display:none}
  .topbar{position:static;min-height:42px;flex-wrap:wrap}
  .topbar .keyboard-hints,.topbar progress{display:none}
  .hero{grid-template-columns:1fr;padding:23px 18px}
  .hero-mark{display:none}
  .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .cards,.tools{grid-template-columns:1fr}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}
}
"""


JS_HELPERS = r"""
const $=s=>document.querySelector(s);
const $$=s=>[...document.querySelectorAll(s)];
const esc=t=>String(t==null?"":t).replace(/&/g,"&amp;").replace(/</g,"&lt;")
  .replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const fmtB=n=>n<1024?n+" B":n<1048576?(n/1024).toFixed(1)+" KB":(n/1048576).toFixed(1)+" MB";
let _tt;
function toast(msg,ms=1900){const e=$("#toast");if(!e)return;
  e.textContent=msg;e.classList.add("show");clearTimeout(_tt);
  _tt=setTimeout(()=>e.classList.remove("show"),ms);}
async function apiGet(u){const r=await fetch(u,{headers:{"Accept":"application/json"}});
  if(!r.ok)throw new Error("HTTP "+r.status);return r.json();}
async function apiPost(u,body){const r=await fetch(u,{method:"POST",
  headers:{"Content-Type":"application/json"},body:body?JSON.stringify(body):"{}"});
  const j=await r.json().catch(()=>({error:"invalid json"}));
  if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j;}
function copyText(t){navigator.clipboard.writeText(t).then(()=>toast("已复制"),
  ()=>{const ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);
    ta.select();document.execCommand("copy");ta.remove();toast("已复制");});}
function debounce(fn,ms=160){let t;return(...a)=>{clearTimeout(t);t=setTimeout(()=>fn(...a),ms);};}

/* 轻量 markdown (标题/列表/代码块/行内代码/粗体/引用/段落) */
function md(src){
  if(!src)return "";
  const blocks=[];let s=esc(src).replace(/\r/g,"");
  s=s.replace(/```([\s\S]*?)```/g,(m,c)=>{blocks.push("<pre><code>"+c.replace(/^\n/,"")+"</code></pre>");
    return "\u0000B"+(blocks.length-1)+"\u0000";});
  const lines=s.split("\n");const out=[];let list=null,inQ=[];let para=[];let table=null;
  const flushPara=()=>{if(para.length){out.push("<p>"+para.join("<br>")+"</p>");para=[];}};
  const flushList=()=>{if(list){out.push("<"+list.t+">"+list.items.join("")+"</"+list.t+">");list=null;}};
  const flushQ=()=>{if(inQ.length){out.push("<blockquote>"+inQ.join("<br>")+"</blockquote>");inQ=[];}};
  const flushTable=()=>{if(table){const rows=table.rows.filter(r=>!/^\|[\s:|-]+\|$/.test(r));
    const cells=r=>r.replace(/^\||\|$/g,"").split("|").map(c=>c.trim());
    const head=cells(rows[0]||""), body=rows.slice(1).map(cells);
    out.push("<div style=\"overflow-x:auto\"><table class=\"tb\"><thead><tr>"
      +head.map(h=>"<th>"+h+"</th>").join("")+"</tr></thead><tbody>"
      +body.map(r=>"<tr>"+r.map(c=>"<td>"+c+"</td>").join("")+"</tr>").join("")
      +"</tbody></table></div>");table=null;}};
  for(const raw of lines){
    const line=raw.trimEnd();
    if(!line.trim()){flushPara();flushList();flushQ();flushTable();continue;}
    if(line.trim().startsWith("|")){flushPara();flushList();flushQ();
      if(!table)table={rows:[]};table.rows.push(line.trim());continue;}
    flushTable();
    let m;
    if((m=line.match(/^###\s+(.*)$/))||(m=line.match(/^##\s+(.*)$/))){
      flushPara();flushList();flushQ();out.push("<h3>"+m[1]+"</h3>");continue;}
    if((m=line.match(/^#\s+(.*)$/))){flushPara();flushList();flushQ();
      out.push("<h3>"+m[1]+"</h3>");continue;}
    if((m=line.match(/^&gt;\s?(.*)$/))){flushPara();flushList();inQ.push(m[1]);continue;}
    if((m=line.match(/^\s*[-*]\s+(.*)$/))){flushPara();flushQ();
      if(!list)list={t:"ul",items:[]};list.items.push("<li>"+m[1]+"</li>");continue;}
    if((m=line.match(/^\s*\d+[.)]\s+(.*)$/))){flushPara();flushQ();
      if(!list)list={t:"ol",items:[]};list.items.push("<li>"+m[1]+"</li>");continue;}
    if(/^\u0000B\d+\u0000$/.test(line)){flushPara();flushList();flushQ();out.push(line);continue;}
    flushList();flushQ();para.push(line);
  }
  flushPara();flushList();flushQ();flushTable();
  let html=out.join("");
  html=html.replace(/`([^`\n]+)`/g,"<code>$1</code>")
           .replace(/\*\*([^*\n]+)\*\*/g,"<strong>$1</strong>");
  html=html.replace(/\u0000B(\d+)\u0000/g,(m,i)=>blocks[+i]);
  return '<div class="md">'+html+"</div>";
}
"""
