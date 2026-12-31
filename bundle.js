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

// Bot x Link matrix helpers + crawl-budget waste analysis.
// Pure functions over grouped rows {bot, path, status, n, last_ts} so the
// Worker only runs one GROUP BY bot,path,status query per period.

const PERIODS = { "24h": 1, "7d": 7, "30d": 30, "90d": 90 };

function parsePeriod(v) {
  return Object.prototype.hasOwnProperty.call(PERIODS, v) ? v : "30d";
}

const GOOGLE_RE = /^(Google|Storebot-Google|AdsBot-Google)/;
const isGoogleBot = (bot) => GOOGLE_RE.test(bot || "");

// Same useful URL crawled again and again: first X hits in the period are
// normal re-checks, only the excess counts as waste. X scales with period.
function repeatAllowance(days) {
  if (days <= 1) return 3;
  if (days <= 7) return 7;
  if (days <= 30) return 15;
  return 30;
}

// One primary category per crawl hit (priority order), so crawl percentages
// sum to 100. Returns {key, waste, rendering?} — repeat-excess and
// robots-excess are split later because only part of those hits is waste.
// API hits are Ghost Portal rendering subresources (the login-check script
// every rendered page calls), NOT pages a bot chose to crawl: they are
// rendering cost, excluded from both waste numerator and denominator.
function classifyHit(path, status) {
  const p = String(path || "/");
  const [pathname, query = ""] = p.split("?");
  if (/^\/(members|ghost)\/api\//.test(pathname) || pathname.startsWith("/wp-json/"))
    return { key: "api", waste: false, rendering: true };
  if (status === 404) return { key: "error404", waste: true };
  if (status >= 500) return { key: "error5xx", waste: true };
  if (status >= 400) return { key: "error4xx", waste: true };
  if (status >= 300) return { key: "redirect", waste: true };
  if (pathname === "/robots.txt") return { key: "robots", waste: false }; // excess split later
  if (/(^|\/)sitemap[^/]*\.xml$/.test(pathname)) return { key: "sitemap", waste: false };
  if (/^\/(tag|author)\//.test(pathname) || /\/page\/\d+\/?$/.test(pathname) ||
      /(^|\/)(rss|feed)(\/|$|\.)/.test(pathname) || pathname.startsWith("/search") ||
      /(^|&)(s|q|search|page)=/.test(query))
    return { key: "listing", waste: true };
  if (query) return { key: "params", waste: true };
  return { key: "useful", waste: false };
}

const CATEGORY_LABELS = {
  useful: "আসল page/post/hub (200)",
  sitemap: "Sitemap",
  robots: "robots.txt (দিনে ১ বার স্বাভাবিক)",
  robotsRepeat: "robots.txt বারবার (দিনে ১ বারের বেশি)",
  repeat: "একই URL বারবার (সীমার বেশি)",
  error404: "404 — page নেই",
  error4xx: "অন্য 4xx error",
  error5xx: "5xx — server error",
  redirect: "Redirect (3xx)",
  api: "Rendering খরচ (API)",
  listing: "Tag/author/pagination/feed/search",
  params: "Query-param URL (?…)",
};

function emptyBucket() {
  // total = crawl hits only (useful + waste); rendering API hits are kept
  // apart in `rendering`, allHits = total + rendering for transparency.
  return { total: 0, useful: 0, waste: 0, rendering: 0, allHits: 0,
           wastePct: 0, usefulPct: 0,
           verdict: "তথ্য কম", verdictKey: "low", categories: {} };
}

function verdictFor(total, wastePct) {
  if (total < 20) return ["তথ্য কম", "low"]; // too few hits to judge
  if (wastePct < 15) return ["ভালো", "good"];
  if (wastePct <= 35) return ["নজর দাও", "watch"];
  return ["নষ্ট হচ্ছে", "bad"];
}

// rows: grouped {bot, path, status, n, last_ts}
// Returns {google, all, topWaste:[{path, category, n, bots, last_ts}]}
function analyzeWaste(rows, days) {
  const buckets = { google: emptyBucket(), all: emptyBucket() };
  const wasteByPath = new Map(); // path|category -> {path, category, n, bots:Set, last_ts}
  const addCat = (b, key, n) => { if (n > 0) b.categories[key] = (b.categories[key] || 0) + n; };
  const addWaste = (row, category, n) => {
    if (n <= 0) return;
    const k = row.path + "|" + category;
    const w = wasteByPath.get(k) || { path: row.path, category, n: 0, bots: new Set(), last_ts: 0 };
    w.n += n; w.bots.add(row.bot); w.last_ts = Math.max(w.last_ts, row.last_ts || 0);
    wasteByPath.set(k, w);
  };

  for (const row of rows) {
    const n = row.n || 0;
    if (!n) continue;
    const { key, waste, rendering } = classifyHit(row.path, row.status);
    let usefulN = 0, wasteN = 0, renderingN = 0, wasteKey = key;
    if (rendering) {
      renderingN = n; // excluded from crawl total entirely
    } else
    if (key === "robots") {
      // ~1 fetch per bot per day is normal (cached); the rest is waste.
      // Grouped row is per bot+path+status, so allowance = days.
      usefulN = Math.min(n, Math.max(1, days));
      wasteN = n - usefulN; wasteKey = "robotsRepeat";
    } else if (key === "useful") {
      usefulN = Math.min(n, repeatAllowance(days));
      wasteN = n - usefulN; wasteKey = "repeat";
    } else if (waste) {
      wasteN = n;
    } else {
      usefulN = n; // sitemap
    }
    for (const b of isGoogleBot(row.bot) ? [buckets.all, buckets.google] : [buckets.all]) {
      b.total += usefulN + wasteN;
      b.allHits += n;
      b.rendering += renderingN;
      b.useful += usefulN;
      b.waste += wasteN;
      if (!renderingN) addCat(b, key, usefulN);
      if (wasteN) addCat(b, wasteKey, wasteN);
      if (!usefulN && !wasteN && !renderingN) addCat(b, key, n);
    }
    if (wasteN) addWaste(row, wasteKey, wasteN);
  }

  for (const b of Object.values(buckets)) {
    b.wastePct = b.total ? Math.round((b.waste / b.total) * 1000) / 10 : 0;
    b.usefulPct = b.total ? Math.round((b.useful / b.total) * 1000) / 10 : 0;
    [b.verdict, b.verdictKey] = verdictFor(b.total, b.wastePct);
    // categories as sorted array with pct, for the dashboard
    b.categories = Object.entries(b.categories)
      .map(([key, n]) => ({ key, label: CATEGORY_LABELS[key] || key, n,
                             pct: b.total ? Math.round((n / b.total) * 1000) / 10 : 0,
                             waste: !["useful", "sitemap", "robots"].includes(key) }))
      .sort((a, c) => c.n - a.n);
  }

  const topWaste = [...wasteByPath.values()]
    .sort((a, b) => b.n - a.n).slice(0, 15)
    .map(w => ({ path: w.path, category: w.category,
                 label: CATEGORY_LABELS[w.category] || w.category,
                 n: w.n, bots: [...w.bots].slice(0, 4), last_ts: w.last_ts }));
  return { google: buckets.google, all: buckets.all, topWaste };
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

.segbtns{display:inline-flex;gap:4px;background:var(--card2);border:1px solid var(--bd);border-radius:12px;padding:4px}
.segbtns button{border:0;background:transparent;padding:6px 12px;border-radius:9px;color:var(--mut);font-weight:650}
.segbtns button.on{background:linear-gradient(135deg,var(--acc),var(--acc2));color:#fff;box-shadow:var(--glow)}
.wastegrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.wbox{background:var(--card2);border:1px solid var(--bd);border-radius:15px;padding:16px}
.wbox h4{margin:0 0 8px;font-size:14.5px}
.bigpct{font-size:34px;font-weight:800;font-variant-numeric:tabular-nums}
.wbar{display:flex;height:14px;border-radius:99px;overflow:hidden;border:1px solid var(--bd);margin:10px 0;background:var(--card2)}
.wbar .u{background:linear-gradient(90deg,var(--acc),var(--acc2))}
.wbar .w{background:linear-gradient(90deg,#e8a34c,var(--bad))}
.verdict{display:inline-block;padding:4px 13px;border-radius:999px;font-weight:800;font-size:13.5px}
.verdict.good{background:rgba(94,224,160,.18);color:var(--ok)}
.verdict.watch{background:rgba(255,207,107,.2);color:var(--warn)}
.verdict.bad{background:rgba(255,122,122,.18);color:var(--bad)}
.verdict.low{background:var(--card2);color:var(--mut)}
.catbar{display:flex;align-items:center;gap:9px;min-width:150px}
a.pathlink{color:var(--acc2);text-decoration:none;word-break:break-all}
a.pathlink:hover{text-decoration:underline}
.note{color:var(--mut);font-size:12.5px;line-height:1.7;margin-top:10px}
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

<div class="card"><h3>🔗 Bot × Link — কোন bot কোন link কতবার crawl করলো</h3>
<div class="controls"><span class="segbtns" id="periodBtns">
<button data-p="24h">২৪ ঘণ্টা</button><button data-p="7d">৭ দিন</button><button data-p="30d" class="on">৩০ দিন</button><button data-p="90d">৯০ দিন</button></span>
<select id="bxBot"><option value="">সব bot</option></select>
<input id="bxSearch" type="search" placeholder="🔍 Link খুঁজো (যেমন: red-dress)…"></div>
<div id="bxMeta" class="mut" style="font-size:13px;margin-bottom:10px"></div>
<div class="scroll"><table id="boturl"></table></div></div>
<div class="card"><h3>💸 Crawl Budget — নষ্ট হচ্ছে কিনা</h3>
<div id="waste"><div class="skel" style="min-height:150px"></div></div>
<p class="note">কীভাবে বুঝবে: bot-এর প্রতিটা hit হয় <b>কাজের</b> (আসল page/post/hub 200, sitemap, দিনে ১ বার robots.txt) নয়তো <b>নষ্ট</b> (404/5xx, redirect, tag/author/pagination/feed, query-param URL, একই URL সীমার বেশি বার)। <b>Rendering খরচ (API)</b> — Ghost-এর login-check script-এর hit (/members/api/ ইত্যাদি), page render-এর সময় আসে, bot page বেছে crawl করেনি বলে এটা crawl budget নষ্ট নয়; তাই নষ্টের হিসাবের বাইরে আলাদা দেখানো হয়। নষ্ট <b>১৫%-এর নিচে = ভালো</b>, <b>১৫–৩৫% = নজর দাও</b>, <b>৩৫%-এর বেশি = নষ্ট হচ্ছে</b>। Googlebot-এর হিসাবটাই আসল crawl budget; সব bot মিলিয়ে হিসাবটা server-এর উপর চাপ বোঝায়। ২০ hit-এর কম হলে রায় দেওয়া হয় না — তথ্য কম।</p>
<h3 style="margin-top:18px">🗑️ সবচেয়ে বেশি নষ্ট হওয়া link</h3>
<div class="scroll"><table id="topwaste"></table></div></div>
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
var token=localStorage.cmToken||'', recentData=[], timer=null, period='30d', bxTimer=null;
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

function statusPills(u){
 var out='';
 if(u.s2xx)out+='<span class="pill ok">2xx ×'+u.s2xx+'</span> ';
 if(u.s3xx)out+='<span class="pill warn">3xx ×'+u.s3xx+'</span> ';
 if(u.s4xx)out+='<span class="pill bad">4xx ×'+u.s4xx+'</span> ';
 if(u.s5xx)out+='<span class="pill bad">5xx ×'+u.s5xx+'</span>';
 return out||'<span class="unv">—</span>'}
function renderBotUrl(d){
 var rows=(d.botUrl&&d.botUrl.rows)||[],meta=d.botUrl||{};
 $('bxMeta').textContent='মোট '+((meta.totalPairs||0).toLocaleString('en-IN'))+' জোড়া (bot × link), '+((meta.totalHits||0).toLocaleString('en-IN'))+' hit — দেখাচ্ছে সেরা '+rows.length+'টা, বেশি crawl আগে।';
 var max=rows.length?rows[0].n:1;
 $('boturl').innerHTML='<thead><tr><th>Bot</th><th>Link</th><th>কতবার</th><th>Status</th><th>Verified</th><th>শেষ crawl</th></tr></thead><tbody>'+
  (rows.length?rows.map(function(u,i){
    return '<tr style="animation-delay:'+Math.min(i*18,360)+'ms"><td>'+chip(u.bot)+'</td>'+
    '<td class="path"><a class="pathlink" target="_blank" rel="noopener" href="https://shoematch.io'+esc(encodeURI(u.path))+'">'+esc(u.path)+'</a></td>'+
    '<td><div class="share"><div class="bar"><i data-w="'+Math.round(u.n/max*100)+'"></i></div><b>'+u.n+'</b></div></td>'+
    '<td style="white-space:nowrap">'+statusPills(u)+'</td>'+
    '<td>'+(u.verified?'<span class="badge">✅ '+u.verified+'</span>':'<span class="unv">0</span>')+'</td>'+
    '<td style="white-space:nowrap">'+fmt(u.last_ts)+'</td></tr>'}).join('')
  :emptyRow(6,'🔗','এই সময়ে/খোঁজে কোনো bot × link নেই — period বড় করে বা search মুছে দেখো।'))+'</tbody>';
 requestAnimationFrame(function(){Array.prototype.forEach.call(document.querySelectorAll('#boturl .bar i'),function(el){el.style.width=el.getAttribute('data-w')+'%'})});
}
function wasteBox(title,b){
 if(!b||!(b.total||b.rendering))return '<div class="wbox"><h4>'+title+'</h4><div class="empty"><span class="big">📭</span>এই সময়ে hit নেই।</div></div>';
 var cats=b.categories.map(function(c){
   return '<tr><td>'+(c.waste?'🗑️ ':'✅ ')+esc(c.label)+'</td><td><b>'+c.n+'</b></td>'+
   '<td><div class="catbar"><div class="bar"><i data-w="'+Math.min(100,Math.round(c.pct))+'" style="'+(c.waste?'background:linear-gradient(90deg,#e8a34c,var(--bad))':'')+'"></i></div><span class="mut">'+c.pct+'%</span></div></td></tr>'}).join('')+
   (b.rendering?'<tr><td>⚙️ Rendering খরচ (API)</td><td><b>'+b.rendering+'</b></td><td><span class="mut">crawl হিসাবের বাইরে</span></td></tr>':'');
 return '<div class="wbox"><h4>'+title+'</h4>'+
  '<div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap"><span class="bigpct">'+b.wastePct+'%</span>'+
  '<span class="verdict '+b.verdictKey+'">'+esc(b.verdict)+'</span></div>'+
  '<div class="mut" style="font-size:13px">নষ্ট '+b.waste+' / crawl hit '+b.total+' · কাজের '+b.usefulPct+'%'+(b.rendering?' · ⚙️ Rendering খরচ (API) '+b.rendering+' hit (হিসাবের বাইরে)':'')+'</div>'+
  '<div class="wbar"><div class="u" style="width:'+b.usefulPct+'%"></div><div class="w" style="width:'+b.wastePct+'%"></div></div>'+
  '<div class="scroll"><table style="min-width:0">'+cats+'</table></div></div>'}
function renderWaste(d){
 var w=d.waste||{};
 $('waste').innerHTML='<div class="wastegrid">'+wasteBox('🟢 Googlebot family (আসল crawl budget)',w.google)+wasteBox('🤖 সব bot মিলিয়ে',w.all)+'</div>';
 requestAnimationFrame(function(){Array.prototype.forEach.call(document.querySelectorAll('#waste .bar i'),function(el){el.style.width=el.getAttribute('data-w')+'%'})});
 var tw=w.topWaste||[];
 $('topwaste').innerHTML='<thead><tr><th>Link</th><th>কেন নষ্ট</th><th>নষ্ট hit</th><th>কোন bot</th><th>শেষ</th></tr></thead><tbody>'+
  (tw.length?tw.map(function(u){
    return '<tr><td class="path"><a class="pathlink" target="_blank" rel="noopener" href="https://shoematch.io'+esc(encodeURI(u.path))+'">'+esc(u.path)+'</a></td>'+
    '<td>'+esc(u.label)+'</td><td><b>'+u.n+'</b></td><td>'+u.bots.map(chip).join(' ')+'</td>'+
    '<td style="white-space:nowrap">'+fmt(u.last_ts)+'</td></tr>'}).join('')
  :emptyRow(5,'✅','নষ্ট hit নেই — crawl budget কাজের page-এই যাচ্ছে।'))+'</tbody>';
}
async function load(){
 try{
  if(!token){token=prompt('Dashboard token দাও (setup-এর সময় যেটা বসিয়েছিলে):')||'';localStorage.cmToken=token}
  var bot=$('bxBot').value||$('filter').value;
  var qs='?period='+period+(bot?'&bot='+encodeURIComponent(bot):'');
  var bq=$('bxSearch').value.trim(); if(bq)qs+='&q='+encodeURIComponent(bq);
  var r=await fetch('/_crawler/api/stats'+qs,{headers:{'x-token':token}});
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
  var bx=$('bxBot'),bxCur=bx.value||cur;
  bx.innerHTML='<option value="">সব bot</option>'+d.byBot.map(function(b){return '<option'+(b.bot===bxCur?' selected':'')+'>'+esc(b.bot)+'</option>'}).join('');
  renderBotUrl(d);renderWaste(d);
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
$('filter').onchange=function(){$('bxBot').value=$('filter').value;load()};
$('bxBot').onchange=function(){$('filter').value=$('bxBot').value;load()};
$('bxSearch').oninput=function(){clearTimeout(bxTimer);bxTimer=setTimeout(load,450)};
Array.prototype.forEach.call(document.querySelectorAll('#periodBtns button'),function(btn){
 btn.onclick=function(){period=btn.getAttribute('data-p');
  Array.prototype.forEach.call(document.querySelectorAll('#periodBtns button'),function(x){x.classList.toggle('on',x===btn)});
  load()}});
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
  const period = parsePeriod(url.searchParams.get("period"));
  const periodDays = PERIODS[period];
  const since = Date.now() - periodDays * 864e5;
  const searchQ = (url.searchParams.get("q") || "").trim().slice(0, 200);
  const limit = Math.min(300, Math.max(10, parseInt(url.searchParams.get("limit"), 10) || 100));
  const now = Date.now(), d30 = now - 30 * 864e5, d7 = now - 7 * 864e5;
  // Dhaka = UTC+6, no DST
  const dhakaToday = Math.floor((now + 6 * 3600e3) / 864e5) * 864e5 - 6 * 3600e3;
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a).all().then(r => r.results);
  const one = (sql, ...a) => env.DB.prepare(sql).bind(...a).first();
  const d14Start = dhakaToday - 13 * 864e5;
  // Bot x Link matrix filters (period + optional bot + optional path search)
  const bxWhere = ["ts>=?"], bxArgs = [since];
  if (botFilter) { bxWhere.push("bot=?"); bxArgs.push(botFilter); }
  if (searchQ) { bxWhere.push("path LIKE ? ESCAPE '\\'"); bxArgs.push("%" + searchQ.replace(/[%_\\]/g, "\\$&") + "%"); }
  const bxCond = bxWhere.join(" AND ");
  const [today, c7, c30, byBot, topUrls, errors, recent, ranges, dailyRows,
         botUrlRows, botUrlTotal, wasteRows] = await Promise.all([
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
    q(`SELECT bot, path, COUNT(*) n, SUM(verified) verified, MAX(ts) last_ts,
              SUM(status BETWEEN 200 AND 299) s2xx, SUM(status BETWEEN 300 AND 399) s3xx,
              SUM(status BETWEEN 400 AND 499) s4xx, SUM(status>=500) s5xx
       FROM visits WHERE ${bxCond} GROUP BY bot, path ORDER BY n DESC, last_ts DESC LIMIT ?`,
      ...bxArgs, limit),
    one(`SELECT COUNT(*) pairs, COALESCE(SUM(n),0) hits FROM
           (SELECT COUNT(*) n FROM visits WHERE ${bxCond} GROUP BY bot, path)`, ...bxArgs),
    // grouped rows for waste analysis (Google + all bots, ignores bot/search filter)
    q(`SELECT bot, path, status, COUNT(*) n, MAX(ts) last_ts
       FROM visits WHERE ts>=? GROUP BY bot, path, status`, since),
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
    period, periodDays,
    botUrl: { rows: botUrlRows, totalPairs: botUrlTotal?.pairs || 0,
              totalHits: botUrlTotal?.hits || 0, limit },
    waste: { period, periodDays, ...analyzeWaste(wasteRows, periodDays) },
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
