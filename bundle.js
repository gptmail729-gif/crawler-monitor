// Bot detection + CIDR verification. UA alone NEVER means verified.
const BOTS = [
  ["Googlebot", /Googlebot/i, "google"],
  ["Google-InspectionTool", /Google-InspectionTool/i, "google"],
  ["GoogleOther", /GoogleOther/i, "google"],
  ["Google-Extended", /Google-Extended/i, "google"],
  ["Storebot-Google", /Storebot-Google/i, "google"],
  ["AdsBot-Google", /AdsBot-Google/i, "google"],
  ["Bingbot", /bingbot/i, "bing"],
  ["AdIdxBot", /adidxbot/i, "bing"],
  ["GPTBot", /GPTBot/i, "openai"],
  ["ChatGPT-User", /ChatGPT-User/i, "openai"],
  ["OAI-SearchBot", /OAI-SearchBot/i, "openai"],
  ["ClaudeBot", /ClaudeBot/i, "anthropic"],
  ["Claude-User", /Claude-User/i, "anthropic"],
  ["anthropic-ai", /anthropic-ai/i, "anthropic"],
  ["PerplexityBot", /PerplexityBot/i, "perplexity"],
  ["Perplexity-User", /Perplexity-User/i, "perplexity"],
  ["CCBot", /CCBot/i, "ccbot"],
  ["Bytespider", /Bytespider/i, null],
  ["Applebot", /Applebot/i, "apple"],
  ["DuckDuckBot", /DuckDuckBot/i, "duckduckgo"],
  ["YandexBot", /YandexBot/i, null],
  ["Baiduspider", /Baiduspider/i, null],
  ["AhrefsBot", /AhrefsBot/i, null],
  ["SemrushBot", /SemrushBot/i, null],
  ["MJ12bot", /MJ12bot/i, null],
  ["DotBot", /DotBot/i, null],
  ["Meta-ExternalAgent", /Meta-ExternalAgent/i, null],
  ["FacebookExternalHit", /facebookexternalhit/i, null],
  ["Twitterbot", /Twitterbot/i, null],
  ["LinkedInBot", /LinkedInBot/i, null],
  ["Pinterestbot", /Pinterestbot/i, null],
  ["Amazonbot", /Amazonbot/i, null],
  ["cohere-ai", /cohere-ai/i, null],
  ["MistralAI-User", /MistralAI-User/i, null],
];

// Official published IP-range feeds (same JSON shape: prefixes[].ipv4Prefix/ipv6Prefix).
// Refreshed daily by cron into D1; snapshot date = ip_ranges.updated_at shown in dashboard.
const RANGE_SOURCES = {
  google: [
    "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
    "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
  ],
  bing: ["https://www.bing.com/toolbox/bingbot.json"],
  openai: ["https://openai.com/gptbot.json"],
  perplexity: ["https://www.perplexity.ai/perplexitybot.json"],
  apple: ["https://search.developer.apple.com/applebot.json"],
  ccbot: ["https://index.commoncrawl.org/ccbot.json"],
  duckduckgo: ["https://duckduckgo.com/duckduckbot.json"],
};

function detectBot(ua) {
  if (!ua) return null;
  for (const [name, re, group] of BOTS) if (re.test(ua)) return { name, group };
  return null;
}

function ipToBigInt(ip) {
  if (!ip) return null;
  ip = String(ip).trim().toLowerCase();
  if (ip.includes(".")) {
    const p = ip.split(".");
    if (p.length !== 4) return null;
    let n = 0n;
    for (const x of p) {
      if (!/^\d{1,3}$/.test(x) || +x > 255) return null;
      n = (n << 8n) + BigInt(+x);
    }
    return { n, bits: 32 };
  }
  if (ip.includes(":")) {
    // expand :: and embedded ipv4 tail
    let tail = null;
    if (ip.includes(".")) {
      const i = ip.lastIndexOf(":");
      const v4 = ipToBigInt(ip.slice(i + 1));
      if (!v4) return null;
      tail = v4.n; ip = ip.slice(0, i + 1) + "0:0";
    }
    const [l, r] = ip.split("::");
    const lp = l ? l.split(":").filter(Boolean) : [];
    const rp = r !== undefined && r ? r.split(":").filter(Boolean) : [];
    if (r === undefined && lp.length !== 8) return null;
    const parts = [...lp, ...Array(8 - lp.length - rp.length).fill("0"), ...rp];
    if (parts.length !== 8) return null;
    let n = 0n;
    for (const x of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(x)) return null;
      n = (n << 16n) + BigInt(parseInt(x, 16));
    }
    if (tail !== null) n = (n & ~0xffffffffn) + tail;
    return { n, bits: 128 };
  }
  return null;
}

function cidrMatch(ip, cidr) {
  const [base, lenS] = String(cidr).split("/");
  const a = ipToBigInt(ip), b = ipToBigInt(base);
  if (!a || !b || a.bits !== b.bits) return false;
  const len = lenS === undefined ? a.bits : parseInt(lenS, 10);
  if (isNaN(len) || len < 0 || len > a.bits) return false;
  if (len === 0) return true;
  const shift = BigInt(a.bits - len);
  return (a.n >> shift) === (b.n >> shift);
}

function verifyIp(ip, cidrs) {
  if (!ip || !cidrs || !cidrs.length) return false;
  return cidrs.some((c) => cidrMatch(ip, c));
}

const ASSET_RE = /\.(?:css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|mp4|webm|mp3|pdf|zip|xml\.gz)$/i;
function isLoggable(pathname, logAssets) {
  if (pathname.startsWith("/_crawler/") || pathname.startsWith("/cdn-cgi/")) return false;
  if (!logAssets && ASSET_RE.test(pathname)) return false;
  return true; // pages, sitemap.xml, robots.txt, feeds all logged
}

function aggregate(rows, nowMs) {
  const day = 864e5;
  const out = { today: 0, d7: 0, d30: 0, byBot: {}, errors: 0, verified: 0 };
  const startToday = new Date(nowMs); startToday.setHours(0, 0, 0, 0);
  for (const r of rows) {
    const t = r.ts;
    if (t >= startToday.getTime()) out.today++;
    if (t >= nowMs - 7 * day) out.d7++;
    if (t >= nowMs - 30 * day) out.d30++;
    out.byBot[r.bot] = (out.byBot[r.bot] || 0) + 1;
    if (r.status >= 400) out.errors++;
    if (r.verified) out.verified++;
  }
  return out;
}

const DASHBOARD_HTML = `<!DOCTYPE html><html lang="bn"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Crawler Monitor — shoematch.io</title>
<style>
:root{--bg:#0b1020;--bg2:#131a30;--card:rgba(26,34,54,.72);--card2:rgba(255,255,255,.04);--tx:#eef2f8;--mut:#9fb0c7;--bd:rgba(140,165,205,.22);--acc:#37c6a3;--acc2:#5b8cff;--bad:#ff7a7a;--ok:#5ee0a0;--warn:#ffcf6b;--shadow:0 18px 45px rgba(0,0,0,.38);--glow:0 0 0 1px rgba(55,198,163,.12),0 14px 34px rgba(0,0,0,.32)}
body.day{--bg:#eef2f8;--bg2:#e2ebf7;--card:rgba(255,255,255,.78);--card2:rgba(20,50,90,.04);--tx:#17202e;--mut:#5a6a80;--bd:rgba(70,100,145,.2);--acc:#0b8a6c;--acc2:#2f6fe4;--bad:#c0392b;--ok:#0b8a4b;--warn:#9a6a00;--shadow:0 16px 38px rgba(45,75,120,.16);--glow:0 0 0 1px rgba(11,138,108,.1),0 12px 28px rgba(45,75,120,.14)}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--tx);min-height:100vh;background:radial-gradient(900px 480px at 12% -8%,rgba(55,198,163,.28),transparent 60%),radial-gradient(820px 460px at 92% 0%,rgba(91,140,255,.26),transparent 60%),linear-gradient(160deg,var(--bg),var(--bg2));background-attachment:fixed;transition:background .35s ease,color .35s ease}
.wrap{max-width:1140px;margin:auto;padding:0 16px 34px}
header{position:sticky;top:0;z-index:50;backdrop-filter:blur(16px) saturate(1.4);-webkit-backdrop-filter:blur(16px) saturate(1.4);background:color-mix(in srgb,var(--bg) 72%,transparent);border-bottom:1px solid var(--bd)}
.hwrap{max-width:1140px;margin:auto;padding:12px 16px;display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}
.brand{display:flex;gap:12px;align-items:center;min-width:0}
.logo{width:42px;height:42px;border-radius:13px;display:grid;place-items:center;font-size:21px;background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:var(--glow);flex:none}
h1{font-size:20px;margin:0;letter-spacing:.2px;background:linear-gradient(90deg,var(--tx),var(--acc));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--mut);font-size:12.5px;margin-top:2px}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button,select,input{font:inherit;font-size:13.5px;background:var(--card);color:var(--tx);border:1px solid var(--bd);border-radius:11px;padding:8px 13px;transition:transform .15s ease,border-color .15s ease,box-shadow .15s ease}
button{cursor:pointer}button:hover,select:hover,input:hover{border-color:var(--acc);transform:translateY(-1px)}
button:active{transform:translateY(0) scale(.98)}
button:focus-visible,select:focus-visible,input:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.switch{display:inline-flex;gap:7px;align-items:center;font-size:13px;color:var(--mut);background:var(--card);border:1px solid var(--bd);border-radius:11px;padding:7px 11px;cursor:pointer;user-select:none}
.switch input{accent-color:var(--acc);width:16px;height:16px;padding:0}
.live{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 0 rgba(94,224,160,.55);animation:pulse 2s infinite;display:inline-block}
@keyframes pulse{70%{box-shadow:0 0 0 8px rgba(94,224,160,0)}100%{box-shadow:0 0 0 0 rgba(94,224,160,0)}}
.intro{color:var(--mut);font-size:13.5px;line-height:1.65;margin:18px 2px 4px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin:14px 0}
.card{background:var(--card);border:1px solid var(--bd);border-radius:18px;padding:18px;box-shadow:var(--shadow);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);margin:14px 0;animation:rise .5s ease both}
.grid .card{margin:0;position:relative;overflow:hidden}
.grid .card:before{content:"";position:absolute;inset:0 0 auto;height:3px;background:linear-gradient(90deg,var(--acc),var(--acc2))}
.grid .card:hover{transform:translateY(-2px);transition:transform .18s ease}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.num{font-size:32px;font-weight:800;letter-spacing:-.5px;font-variant-numeric:tabular-nums}
.lbl{color:var(--mut);font-size:13px;margin-top:3px}
.ico{font-size:17px;margin-bottom:6px}
h3{margin:2px 0 14px;font-size:16px}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch;border-radius:12px}
table{width:100%;border-collapse:collapse;font-size:13.5px;min-width:560px}
td,th{padding:9px 10px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:middle}
th{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:var(--card)}
tbody tr{animation:fade .4s ease both;transition:background .15s ease}
tbody tr:hover{background:var(--card2)}
@keyframes fade{from{opacity:0}to{opacity:1}}
.path{word-break:break-all;max-width:420px}
.chip{display:inline-flex;gap:7px;align-items:center;font-weight:650;white-space:nowrap}
.ava{width:26px;height:26px;border-radius:9px;display:inline-grid;place-items:center;color:#fff;font-size:11px;font-weight:800;flex:none;box-shadow:inset 0 1px 0 rgba(255,255,255,.35)}
.pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:750;font-variant-numeric:tabular-nums}
.pill.ok{background:rgba(94,224,160,.16);color:var(--ok)}
.pill.bad{background:rgba(255,122,122,.16);color:var(--bad)}
.pill.warn{background:rgba(255,207,107,.18);color:var(--warn)}
.badge{display:inline-flex;gap:4px;align-items:center;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:700;background:linear-gradient(135deg,rgba(55,198,163,.22),rgba(91,140,255,.22));color:var(--acc);border:1px solid var(--bd);white-space:nowrap}
.unv{color:var(--mut);font-size:12.5px}
.share{display:flex;align-items:center;gap:9px;min-width:150px}
.bar{flex:1;height:8px;border-radius:99px;background:var(--card2);border:1px solid var(--bd);overflow:hidden}
.bar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--acc),var(--acc2));width:0;transition:width .8s cubic-bezier(.2,.8,.2,1)}
.chart{display:flex;align-items:flex-end;gap:6px;height:170px;padding:10px 2px 0}
.col{flex:1;display:flex;flex-direction:column;align-items:center;gap:7px;height:100%;justify-content:flex-end;min-width:0}
.stack{width:min(34px,78%);display:flex;flex-direction:column;justify-content:flex-end;height:128px}
.seg{width:100%;transition:height .8s cubic-bezier(.2,.8,.2,1)}
.seg.g{background:linear-gradient(180deg,var(--acc2),var(--acc));border-radius:7px 7px 0 0}
.seg.o{background:linear-gradient(180deg,var(--warn),#e08a3c);border-radius:7px 7px 0 0}
.seg.only{border-radius:7px}
.col:hover .stack{filter:brightness(1.18)}
.dlbl{font-size:10.5px;color:var(--mut);white-space:nowrap}
.dnum{font-size:11px;font-weight:750;font-variant-numeric:tabular-nums}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--mut);font-size:12.5px;margin-top:10px}
.dot{width:10px;height:10px;border-radius:3px;display:inline-block;margin-right:6px}
.controls{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:12px}
.controls input{flex:1;min-width:190px}
.empty{text-align:center;color:var(--mut);padding:28px 12px;font-size:14px;line-height:1.7}
.empty .big{font-size:30px;display:block;margin-bottom:6px}
.skel{border-radius:18px;min-height:96px;background:linear-gradient(100deg,var(--card) 40%,var(--card2) 50%,var(--card) 60%);background-size:200% 100%;animation:shim 1.25s infinite;border:1px solid var(--bd)}
@keyframes shim{to{background-position:-200% 0}}
#msg{margin:12px 2px;font-size:14px}
.mut{color:var(--mut)} .bad{color:var(--bad);font-weight:700} .ok{color:var(--ok);font-weight:700}
footer{color:var(--mut);font-size:12.5px;line-height:1.7;margin:18px 2px}
@media(max-width:640px){h1{font-size:17px}.sub{display:none}.grid{grid-template-columns:repeat(2,1fr)}.num{font-size:25px}.card{padding:14px;border-radius:15px}.chart{gap:3px}.dlbl{transform:rotate(-38deg);font-size:9.5px}table{min-width:520px}.tools{width:100%}.tools>*{flex:1;justify-content:center;text-align:center}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
</style></head><body>
<header><div class="hwrap">
<div class="brand"><div class="logo">🕷️</div><div><h1>Crawler Monitor</h1><div class="sub">shoematch.io · <span class="live"></span> live bot হিসাব · Asia/Dhaka</div></div></div>
<div class="tools">
<label class="switch"><input type="checkbox" id="auto"> Auto-refresh 60s</label>
<button id="theme">☀️ Day</button><button id="reload">↻ Refresh</button>
</div></div></header>
<div class="wrap">
<p class="intro">Google / Bing / AI bot কবে কোন link crawl করলো, status ঠিক ছিল কিনা — সব এক জায়গায়। <b>Verified</b> মানে bot-এর IP official range-এ মিলেছে, শুধু নাম দেখে নয়।</p>
<div id="msg" class="mut"></div>
<div class="grid" id="cards"><div class="skel"></div><div class="skel"></div><div class="skel"></div><div class="skel"></div><div class="skel"></div></div>
<div class="card"><h3>📈 প্রতিদিনের crawl (শেষ ১৪ দিন)</h3><div id="chart"><div class="skel" style="min-height:150px"></div></div>
<div class="legend"><span><i class="dot" style="background:linear-gradient(135deg,var(--acc2),var(--acc))"></i>Google family</span><span><i class="dot" style="background:#e8a34c"></i>অন্য bot</span></div></div>
<div class="card"><h3>🤖 Bot অনুযায়ী (৩০ দিন)</h3><div class="scroll"><table id="bybot"></table></div></div>
<div class="card"><h3>🔥 সবচেয়ে বেশি crawl হওয়া URL (৩০ দিন)</h3><div class="scroll"><table id="top"></table></div></div>
<div class="card"><h3>❌ Error URL (404/5xx, ৩০ দিন)</h3><div class="scroll"><table id="err"></table></div></div>
<div class="card"><h3>🕐 সাম্প্রতিক crawl</h3>
<div class="controls"><select id="filter"><option value="">সব bot</option></select>
<input id="search" type="search" placeholder="🔍 URL বা bot খুঁজো…"></div>
<div class="scroll"><table id="recent"></table></div></div>
<footer id="meta"></footer></div>
<script>
var $=function(id){return document.getElementById(id)};
if(localStorage.cmTheme==='day')document.body.classList.add('day');
function themeBtn(){$('theme').textContent=document.body.classList.contains('day')?'🌙 Night':'☀️ Day'}
themeBtn();
$('theme').onclick=function(){document.body.classList.toggle('day');localStorage.cmTheme=document.body.classList.contains('day')?'day':'night';themeBtn()};
var token=localStorage.cmToken||'', recentData=[], timer=null;
var esc=function(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})};
var fmt=function(ts){return new Date(ts).toLocaleString('en-GB',{timeZone:'Asia/Dhaka',day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'})};
var COLORS=[[/google|storebot|adsbot/i,'linear-gradient(135deg,#4285f4,#34a853)'],[/bing|adidx/i,'linear-gradient(135deg,#008373,#00b7c3)'],[/gpt|chatgpt|oai/i,'linear-gradient(135deg,#10a37f,#0b6e54)'],[/claude|anthropic/i,'linear-gradient(135deg,#d97757,#b3543a)'],[/perplexity/i,'linear-gradient(135deg,#20808d,#13343b)'],[/apple/i,'linear-gradient(135deg,#555,#111)'],[/duck/i,'linear-gradient(135deg,#de5833,#b23a1d)'],[/meta|facebook/i,'linear-gradient(135deg,#1877f2,#0d4fa8)'],[/ahrefs/i,'linear-gradient(135deg,#ff7a1a,#d35400)'],[/semrush/i,'linear-gradient(135deg,#ff642d,#c73e00)'],[/yandex/i,'linear-gradient(135deg,#fc3f1d,#b81f00)'],[/baidu/i,'linear-gradient(135deg,#315efb,#1d3fae)'],[/bytespider/i,'linear-gradient(135deg,#6c5ce7,#4834a8)'],[/ccbot/i,'linear-gradient(135deg,#8e6cc8,#5e3f96)']];
function chip(name){var bg='linear-gradient(135deg,#5b8cff,#37c6a3)';for(var i=0;i<COLORS.length;i++)if(COLORS[i][0].test(name)){bg=COLORS[i][1];break}
 var ini=name.replace(/[^A-Za-z]/g,'').slice(0,2).toUpperCase()||'🤖';
 return '<span class="chip"><span class="ava" style="background:'+bg+'">'+ini+'</span>'+esc(name)+'</span>'}
function pill(st){var c=st>=500?'bad':st>=400?'warn':'ok';return '<span class="pill '+c+'">'+st+'</span>'}
function countUp(el,to){var t0=null;function step(t){if(!t0)t0=t;var p=Math.min(1,(t-t0)/750);el.textContent=Math.round(to*(1-Math.pow(1-p,3))).toLocaleString('en-IN');if(p<1)requestAnimationFrame(step)}requestAnimationFrame(step)}
function emptyRow(cols,icon,text){return '<tr><td colspan="'+cols+'"><div class="empty"><span class="big">'+icon+'</span>'+text+'</div></td></tr>'}
function renderRecent(){
 var q=$('search').value.trim().toLowerCase();
 var rows=recentData.filter(function(u){return !q||u.path.toLowerCase().indexOf(q)>-1||u.bot.toLowerCase().indexOf(q)>-1});
 $('recent').innerHTML='<thead><tr><th>সময়</th><th>Bot</th><th>URL</th><th>Status</th><th>Verified</th></tr></thead><tbody>'+
  (rows.length?rows.map(function(u,i){return '<tr style="animation-delay:'+Math.min(i*22,440)+'ms"><td style="white-space:nowrap">'+fmt(u.ts)+'</td><td>'+chip(u.bot)+'</td><td class="path">'+esc(u.path)+'</td><td>'+pill(u.status)+'</td><td>'+(u.verified?'<span class="badge">✅ verified</span>':'<span class="unv">unverified</span>')+'</td></tr>'}).join('')
  :emptyRow(5,'🔍','কিছু পাওয়া গেল না — search বদলে দেখো, অথবা bot আসার অপেক্ষা করো।'))+'</tbody>';
}
function renderChart(daily){
 if(!daily||!daily.length){$('chart').innerHTML='<div class="empty"><span class="big">📭</span>এখনো কোনো crawl জমেনি — bot এলেই এখানে chart উঠবে।</div>';return}
 var max=1;daily.forEach(function(d){if(d.total>max)max=d.total});
 $('chart').innerHTML='<div class="chart">'+daily.map(function(d){
  var gh=Math.round(d.google/max*128),oh=Math.round(d.other/max*128);
  var lbl=new Date(d.dayStart).toLocaleDateString('en-GB',{timeZone:'Asia/Dhaka',day:'2-digit',month:'short'});
  return '<div class="col" title="'+lbl+' — মোট '+d.total+' (Google '+d.google+', অন্য '+d.other+')"><div class="dnum">'+(d.total||'')+'</div><div class="stack">'+
   (oh?'<div class="seg o" style="height:'+Math.max(oh,3)+'px"></div>':'')+
   (gh?'<div class="seg g'+(oh?'':' only')+'" style="height:'+Math.max(gh,3)+'px"></div>':'')+
   (!d.total?'<div class="seg" style="height:3px;background:var(--bd);border-radius:7px"></div>':'')+
   '</div><div class="dlbl">'+lbl+'</div></div>'}).join('')+'</div>';
}
async function load(){
 try{
  if(!token){token=prompt('Dashboard token দাও (setup-এর সময় যেটা বসিয়েছিলে):')||'';localStorage.cmToken=token}
  var bot=$('filter').value;
  var r=await fetch('/_crawler/api/stats'+(bot?'?bot='+encodeURIComponent(bot):''),{headers:{'x-token':token}});
  if(r.status===401){localStorage.removeItem('cmToken');token='';$('msg').innerHTML='<span class="bad">❌ Token ভুল — Refresh চেপে আবার দাও।</span>';return}
  var d=await r.json();
  $('msg').textContent='';
  var cards=[['📅','আজ',d.counts.today],['🗓️','৭ দিন',d.counts.d7],['📆','৩০ দিন',d.counts.d30],['✅','Verified (৩০ দিন)',d.counts.verified30],['❌','Error (৩০ দিন)',d.counts.errors30]];
  $('cards').innerHTML=cards.map(function(x){return '<div class="card"><div class="ico">'+x[0]+'</div><div class="num" data-n="'+x[2]+'">0</div><div class="lbl">'+x[1]+'</div></div>'}).join('');
  Array.prototype.forEach.call(document.querySelectorAll('.num'),function(el){countUp(el,+el.getAttribute('data-n')||0)});
  renderChart(d.daily);
  var maxBot=d.byBot.length?d.byBot[0].n:1,total30=d.counts.d30||1;
  $('bybot').innerHTML='<thead><tr><th>Bot</th><th>Visit</th><th>Share</th><th>Verified</th><th>Error</th><th>শেষ এসেছে</th></tr></thead><tbody>'+
   (d.byBot.length?d.byBot.map(function(b){var pct=Math.round(b.n/total30*100);
     return '<tr><td>'+chip(b.bot)+'</td><td><b>'+b.n+'</b></td><td><div class="share"><div class="bar"><i data-w="'+Math.round(b.n/maxBot*100)+'"></i></div><span class="mut">'+pct+'%</span></div></td><td>'+b.verified+'</td><td>'+(b.errors?'<span class="pill bad">'+b.errors+'</span>':'0')+'</td><td style="white-space:nowrap">'+fmt(b.last_ts)+'</td></tr>'}).join('')
   :emptyRow(6,'🤖','এখনো কোনো bot আসেনি — Google/Bing এলেই এখানে দেখা যাবে।'))+'</tbody>';
  requestAnimationFrame(function(){Array.prototype.forEach.call(document.querySelectorAll('.bar i'),function(el){el.style.width=el.getAttribute('data-w')+'%'})});
  var sel=$('filter'),cur=sel.value;
  sel.innerHTML='<option value="">সব bot</option>'+d.byBot.map(function(b){return '<option'+(b.bot===cur?' selected':'')+'>'+esc(b.bot)+'</option>'}).join('');
  $('top').innerHTML='<thead><tr><th>#</th><th>URL</th><th>বার</th></tr></thead><tbody>'+
   (d.topUrls.length?d.topUrls.map(function(u,i){return '<tr><td class="mut">'+(i+1)+'</td><td class="path">'+esc(u.path)+'</td><td><b>'+u.n+'</b></td></tr>'}).join('')
   :emptyRow(3,'🔥','এখনো কোনো URL crawl হয়নি।'))+'</tbody>';
  $('err').innerHTML='<thead><tr><th>URL</th><th>Status</th><th>Bot</th><th>বার</th><th>শেষ</th></tr></thead><tbody>'+
   (d.errors.length?d.errors.map(function(u){return '<tr><td class="path">'+esc(u.path)+'</td><td>'+pill(u.status)+'</td><td>'+chip(u.bot)+'</td><td>'+u.n+'</td><td style="white-space:nowrap">'+fmt(u.last_ts)+'</td></tr>'}).join('')
   :emptyRow(5,'✅','কোনো error নেই — bot সব page ঠিকঠাক পাচ্ছে।'))+'</tbody>';
  recentData=d.recent||[];renderRecent();
  $('meta').textContent='IP range snapshot: '+(d.rangesUpdated?fmt(d.rangesUpdated):'এখনো আসেনি')+' · Asset (ছবি/css/js) hit জমা হয় না, শুধু page/sitemap/robots · হিসাব থাকে ৯০ দিন। শেষ update: '+fmt(Date.now());
 }catch(e){$('msg').innerHTML='<span class="bad">⚠️ Load হলো না — net/Worker সমস্যা হতে পারে, Refresh চেপে আবার দেখো।</span>'}
}
$('reload').onclick=load;
$('filter').onchange=load;
$('search').oninput=renderRecent;
$('auto').checked=localStorage.cmAuto==='1';
function setAuto(){clearInterval(timer);if($('auto').checked)timer=setInterval(load,60000);localStorage.cmAuto=$('auto').checked?'1':'0'}
$('auto').onchange=setAuto;setAuto();
load();
</script></body></html>`;


let rangeCache = { at: 0, byGroup: {} };

async function loadRanges(env) {
  if (Date.now() - rangeCache.at < 6 * 3600e3 && Object.keys(rangeCache.byGroup).length)
    return rangeCache.byGroup;
  const byGroup = {};
  try {
    const { results } = await env.DB.prepare("SELECT grp, cidr FROM ip_ranges").all();
    for (const r of results) (byGroup[r.grp] ||= []).push(r.cidr);
  } catch (e) { /* ranges unavailable -> everything stays unverified, honestly */ }
  rangeCache = { at: Date.now(), byGroup };
  return byGroup;
}

async function refreshRanges(env, fetchFn = fetch) {
  let total = 0;
  for (const [grp, urls] of Object.entries(RANGE_SOURCES)) {
    const cidrs = new Set();
    for (const u of urls) {
      try {
        const r = await fetchFn(u);
        if (!r.ok) continue;
        const j = await r.json();
        for (const p of j.prefixes || []) {
          const c = p.ipv4Prefix || p.ipv6Prefix;
          if (c) cidrs.add(c);
        }
      } catch (e) { /* keep old ranges for this group */ }
    }
    if (!cidrs.size) continue;
    const now = Date.now();
    const stmts = [env.DB.prepare("DELETE FROM ip_ranges WHERE grp=?").bind(grp)];
    for (const c of cidrs)
      stmts.push(env.DB.prepare("INSERT INTO ip_ranges(grp,cidr,updated_at) VALUES(?,?,?)").bind(grp, c, now));
    await env.DB.batch(stmts);
    total += cidrs.size;
  }
  rangeCache = { at: 0, byGroup: {} };
  return total;
}

async function logVisit(env, bot, url, status, ip, ua) {
  let verified = 0;
  if (bot.group && ip) {
    const ranges = await loadRanges(env);
    verified = verifyIp(ip, ranges[bot.group]) ? 1 : 0;
  }
  await env.DB.prepare(
    "INSERT INTO visits(ts,bot,path,status,ip,verified,ua) VALUES(?,?,?,?,?,?,?)"
  ).bind(Date.now(), bot.name, url.pathname + url.search, status, ip || "", verified,
         (ua || "").slice(0, 300)).run();
}

function tokenOk(req, env) {
  if (!env.DASHBOARD_TOKEN) return false;
  const given = req.headers.get("x-token") || "";
  if (given.length !== env.DASHBOARD_TOKEN.length) return false;
  let diff = 0;
  for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ env.DASHBOARD_TOKEN.charCodeAt(i);
  return diff === 0;
}

async function stats(req, env) {
  if (!tokenOk(req, env))
    return Response.json({ error: "unauthorized" }, { status: 401 });
  const url = new URL(req.url);
  const botFilter = url.searchParams.get("bot") || "";
  const now = Date.now(), d30 = now - 30 * 864e5, d7 = now - 7 * 864e5;
  // Dhaka = UTC+6, no DST
  const dhakaToday = Math.floor((now + 6 * 3600e3) / 864e5) * 864e5 - 6 * 3600e3;
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a).all().then(r => r.results);
  const one = (sql, ...a) => env.DB.prepare(sql).bind(...a).first();
  const d14Start = dhakaToday - 13 * 864e5;
  const [today, c7, c30, byBot, topUrls, errors, recent, ranges, dailyRows] = await Promise.all([
    one("SELECT COUNT(*) n FROM visits WHERE ts>=?", dhakaToday),
    one("SELECT COUNT(*) n FROM visits WHERE ts>=?", d7),
    one("SELECT COUNT(*) n, SUM(verified) v, SUM(status>=400) e FROM visits WHERE ts>=?", d30),
    q("SELECT bot, COUNT(*) n, SUM(verified) verified, SUM(status>=400) errors, MAX(ts) last_ts FROM visits WHERE ts>=? GROUP BY bot ORDER BY n DESC", d30),
    q("SELECT path, COUNT(*) n FROM visits WHERE ts>=? GROUP BY path ORDER BY n DESC LIMIT 30", d30),
    q("SELECT path, status, bot, COUNT(*) n, MAX(ts) last_ts FROM visits WHERE ts>=? AND status>=400 GROUP BY path,status,bot ORDER BY n DESC LIMIT 50", d30),
    botFilter
      ? q("SELECT ts,bot,path,status,verified FROM visits WHERE bot=? ORDER BY ts DESC LIMIT 200", botFilter)
      : q("SELECT ts,bot,path,status,verified FROM visits ORDER BY ts DESC LIMIT 200"),
    one("SELECT MAX(updated_at) u FROM ip_ranges"),
    // Dhaka day bucket: ts shifted +6h, integer-divided by day length
    q(`SELECT CAST((ts + 21600000) / 86400000 AS INTEGER) AS day,
              COUNT(*) AS total,
              SUM(bot LIKE 'Google%' OR bot IN ('Storebot-Google','AdsBot-Google')) AS google
       FROM visits WHERE ts>=? GROUP BY day ORDER BY day`, d14Start),
  ]);
  const byDay = new Map(dailyRows.map(r => [r.day, r]));
  const daily = Array.from({ length: 14 }, (_, i) => {
    const dayStart = d14Start + i * 864e5;
    const key = Math.floor((dayStart + 21600000) / 86400000);
    const r = byDay.get(key);
    const total = r?.total || 0, google = r?.google || 0;
    return { dayStart, total, google, other: total - google };
  });
  return Response.json({
    counts: { today: today.n, d7: c7.n, d30: c30.n, verified30: c30.v || 0, errors30: c30.e || 0 },
    byBot, topUrls, errors, recent, rangesUpdated: ranges?.u || null, daily,
  }, { headers: { "cache-control": "no-store" } });
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/_crawler/" || url.pathname === "/_crawler")
      return new Response(DASHBOARD_HTML, { headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" } });
    if (url.pathname === "/_crawler/api/stats") return stats(req, env);
    if (url.pathname === "/_crawler/api/refresh-ranges" && req.method === "POST") {
      if (!tokenOk(req, env)) return Response.json({ error: "unauthorized" }, { status: 401 });
      return Response.json({ ranges: await refreshRanges(env) });
    }
    // Pass-through: origin response first, logging after, failure never affects visitor.
    const response = await fetch(req);
    try {
      const bot = detectBot(req.headers.get("user-agent"));
      if (bot && isLoggable(url.pathname, env.LOG_ASSETS === "1")) {
        const ip = req.headers.get("cf-connecting-ip") || "";
        ctx.waitUntil(logVisit(env, bot, url, response.status, ip, req.headers.get("user-agent")).catch(() => {}));
      }
    } catch (e) { /* never break the site for logging */ }
    return response;
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      await refreshRanges(env).catch(() => {});
      await env.DB.prepare("DELETE FROM visits WHERE ts<?").bind(Date.now() - 90 * 864e5).run().catch(() => {});
    })());
  },
};