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
:root{--bg:#0f1420;--card:#1a2233;--tx:#eef2f8;--mut:#9fb0c7;--bd:#2c3a52;--acc:#37c6a3;--bad:#ff7a7a;--ok:#5ee0a0}
body.day{--bg:#f4f6fa;--card:#fff;--tx:#17202e;--mut:#5a6a80;--bd:#d8e0ec;--acc:#0b8a6c;--bad:#c0392b;--ok:#0b8a4b}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--tx);padding:16px}
.wrap{max-width:1100px;margin:auto}h1{font-size:22px;margin:4px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:14px}
.num{font-size:28px;font-weight:700}.lbl{color:var(--mut);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:7px 8px;border-bottom:1px solid var(--bd);text-align:left;word-break:break-word}
.scroll{overflow-x:auto}button,select,input{background:var(--card);color:var(--tx);border:1px solid var(--bd);border-radius:8px;padding:8px 12px}
.bad{color:var(--bad);font-weight:700}.ok{color:var(--ok);font-weight:700}.mut{color:var(--mut)}
.top{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between}
</style></head><body><div class="wrap">
<div class="top"><h1>🕷️ Crawler Monitor — shoematch.io</h1>
<div><button id="theme">☀️ Day</button> <button id="reload">↻ Refresh</button></div></div>
<p class="mut">Google/Bing/AI bot কবে কোন link crawl করলো, status ঠিক ছিল কিনা। সময় Asia/Dhaka। Verified = official IP range মিলেছে (শুধু নাম দেখে নয়)।</p>
<div id="msg" class="mut">Loading…</div>
<div class="grid" id="cards"></div>
<div class="card"><h3>Bot অনুযায়ী (৩০ দিন)</h3><div class="scroll"><table id="bybot"></table></div></div>
<div class="card"><h3>সবচেয়ে বেশি crawl হওয়া URL (৩০ দিন)</h3><div class="scroll"><table id="top"></table></div></div>
<div class="card"><h3>❌ Error URL (404/5xx, ৩০ দিন)</h3><div class="scroll"><table id="err"></table></div></div>
<div class="card"><h3>সাম্প্রতিক crawl</h3>
<select id="filter"><option value="">সব bot</option></select>
<div class="scroll"><table id="recent"></table></div></div>
<p class="mut" id="meta"></p></div>
<script>
const $=id=>document.getElementById(id);
if(localStorage.cmTheme==='day')document.body.classList.add('day');
function themeBtn(){$('theme').textContent=document.body.classList.contains('day')?'🌙 Night':'☀️ Day'}
themeBtn();
$('theme').onclick=()=>{document.body.classList.toggle('day');localStorage.cmTheme=document.body.classList.contains('day')?'day':'night';themeBtn()};
let token=localStorage.cmToken||'';
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt=ts=>new Date(ts).toLocaleString('en-GB',{timeZone:'Asia/Dhaka',day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'});
async function load(){
  if(!token){token=prompt('Dashboard token দাও (setup-এর সময় যেটা বসিয়েছিলে):')||'';localStorage.cmToken=token}
  const bot=$('filter').value;
  const r=await fetch('/_crawler/api/stats'+(bot?'?bot='+encodeURIComponent(bot):''),{headers:{'x-token':token}});
  if(r.status===401){localStorage.removeItem('cmToken');token='';$('msg').textContent='❌ Token ভুল — Refresh চেপে আবার দাও।';return}
  const d=await r.json();
  $('msg').textContent='';
  $('cards').innerHTML=[['আজ',d.counts.today],['৭ দিন',d.counts.d7],['৩০ দিন',d.counts.d30],['Verified (৩০দিন)',d.counts.verified30],['Error (৩০দিন)',d.counts.errors30]]
    .map(x=>'<div class="card"><div class="num">'+x[1]+'</div><div class="lbl">'+x[0]+'</div></div>').join('');
  $('bybot').innerHTML='<tr><th>Bot</th><th>Visit</th><th>Verified</th><th>Error</th><th>শেষ এসেছে</th></tr>'+
    d.byBot.map(b=>'<tr><td>'+esc(b.bot)+'</td><td>'+b.n+'</td><td>'+b.verified+'</td><td class="'+(b.errors?'bad':'')+'">'+b.errors+'</td><td>'+fmt(b.last_ts)+'</td></tr>').join('');
  const sel=$('filter'),cur=sel.value;
  sel.innerHTML='<option value="">সব bot</option>'+d.byBot.map(b=>'<option'+(b.bot===cur?' selected':'')+'>'+esc(b.bot)+'</option>').join('');
  $('top').innerHTML='<tr><th>URL</th><th>বার</th></tr>'+d.topUrls.map(u=>'<tr><td>'+esc(u.path)+'</td><td>'+u.n+'</td></tr>').join('');
  $('err').innerHTML='<tr><th>URL</th><th>Status</th><th>Bot</th><th>বার</th><th>শেষ</th></tr>'+
    (d.errors.map(u=>'<tr><td>'+esc(u.path)+'</td><td class="bad">'+u.status+'</td><td>'+esc(u.bot)+'</td><td>'+u.n+'</td><td>'+fmt(u.last_ts)+'</td></tr>').join('')||'<tr><td colspan="5" class="ok">✅ কোনো error নেই</td></tr>');
  $('recent').innerHTML='<tr><th>সময়</th><th>Bot</th><th>URL</th><th>Status</th><th>Verified</th></tr>'+
    d.recent.map(u=>'<tr><td>'+fmt(u.ts)+'</td><td>'+esc(u.bot)+'</td><td>'+esc(u.path)+'</td><td class="'+(u.status>=400?'bad':'ok')+'">'+u.status+'</td><td>'+(u.verified?'<span class="ok">✅ verified</span>':'<span class="mut">unverified</span>')+'</td></tr>').join('');
  $('meta').textContent='IP range snapshot: '+(d.rangesUpdated?fmt(d.rangesUpdated):'এখনো আসেনি')+' · Asset (ছবি/css/js) hit জমা হয় না, শুধু page/sitemap/robots।';
}
$('reload').onclick=load;$('filter').onchange=load;load();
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
  const [today, c7, c30, byBot, topUrls, errors, recent, ranges] = await Promise.all([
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
  ]);
  return Response.json({
    counts: { today: today.n, d7: c7.n, d30: c30.n, verified30: c30.v || 0, errors30: c30.e || 0 },
    byBot, topUrls, errors, recent, rangesUpdated: ranges?.u || null,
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