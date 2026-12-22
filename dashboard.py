"""
Live dashboard that reads events.jsonl written by the WAF.
Run:  python dashboard.py     then open http://localhost:5001
"""
import json
import os
import time
from collections import Counter, deque

from flask import Flask, Response, jsonify

EVENT_LOG = os.environ.get("EVENT_LOG", "events.jsonl")
app = Flask(__name__)


def load_events(limit=20000):
    if not os.path.exists(EVENT_LOG):
        return []
    out = deque(maxlen=limit)
    with open(EVENT_LOG, encoding="utf-8") as f:
        for line in f:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return list(out)


@app.route("/api/stats")
def stats():
    ev = load_events()
    requests_ = [e for e in ev if e.get("action") != "BAN"]
    blocked = [e for e in requests_ if e["action"] in ("BLOCK", "BANNED")]
    detected = [e for e in requests_ if e["action"] == "DETECT"]
    bans = [e for e in ev if e.get("action") == "BAN"]
    threats = [e for e in requests_ if e["action"] in ("BLOCK", "DETECT", "BANNED")]

    now_min = int(time.time() // 60)
    timeline = [[0, 0] for _ in range(30)]  # [allowed, blocked] per minute, oldest first
    for e in requests_:
        i = 29 - (now_min - int(e.get("epoch", 0) // 60))
        if 0 <= i < 30:
            timeline[i][1 if e["action"] in ("BLOCK", "BANNED", "DETECT") else 0] += 1

    real = [e for e in threats if e["action"] != "BANNED"]
    return jsonify({
        "total": len(requests_),
        "blocked": len(blocked),
        "detected": len(detected),
        "bans": len(bans),
        "banned_ips": len({e["ip"] for e in bans}),
        "by_category": Counter(e["category"] for e in real).most_common(8),
        "by_owasp": Counter(e.get("owasp", "n/a") for e in real).most_common(6),
        "by_detector": Counter(e.get("detector", "?") for e in real).most_common(8),
        "top_ips": Counter(e["ip"] for e in threats).most_common(6),
        "timeline": timeline,
        "recent": [e for e in reversed(ev) if e.get("action") != "ALLOW"][:15],
    })


@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")


PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>AI-WAF Dashboard</title>
<style>
:root{--bg:#0f1420;--card:#171d2c;--line:#262e42;--txt:#e6e9f2;--mut:#8a93aa;
--red:#ff5d6c;--grn:#3ecf8e;--amb:#f5a524;--blu:#5b8def}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);
font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:18px 28px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center}
h1{font-size:18px;margin:0}h1 span{color:var(--blu)}.live{color:var(--grn);font-size:12px}
main{padding:22px 28px;max-width:1300px;margin:auto}
.grid{display:grid;gap:16px}.g4{grid-template-columns:repeat(4,1fr)}.g2{grid-template-columns:1fr 1fr}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:0 0 12px}
.big{font-size:32px;font-weight:700}.mut{color:var(--mut)}
.row{display:grid;grid-template-columns:190px 1fr 40px;gap:10px;align-items:center;margin:7px 0;font-size:13px}
.lbl{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.row b{text-align:right}
.bar{background:#0f1420;border-radius:5px;height:10px}.bar i{display:block;height:100%;border-radius:5px}
.tl{display:flex;gap:3px;align-items:flex-end;height:110px}
.col{flex:1;height:100%;display:flex;flex-direction:column-reverse}
.col i{display:block;min-height:0}.col .a{background:var(--grn);opacity:.75}.col .b{background:var(--red)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;color:var(--mut);font-weight:500;padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:6px 8px;border-bottom:1px solid var(--line);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tag{padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600}
.BLOCK,.BANNED{background:#ff5d6c22;color:var(--red)}.BAN{background:#f5a52422;color:var(--amb)}.DETECT{background:#5b8def22;color:var(--blu)}
</style></head><body>
<header><h1><span>AI-WAF</span> Security Dashboard</h1><div class="live">&#9679; live &middot; refreshes every 2s</div></header>
<main>
<div class="grid g4">
 <div class="card"><h2>Total requests</h2><div class="big" id="total">0</div></div>
 <div class="card"><h2>Blocked</h2><div class="big" style="color:var(--red)" id="blocked">0</div></div>
 <div class="card"><h2>Detected (log-only)</h2><div class="big" style="color:var(--blu)" id="detected">0</div></div>
 <div class="card"><h2>Auto-bans issued</h2><div class="big" style="color:var(--amb)" id="bans">0</div><div class="mut" id="bannedips"></div></div>
</div><br>
<div class="grid g2">
 <div class="card"><h2>Attack types</h2><div id="cat"></div></div>
 <div class="card"><h2>Top offending IPs</h2><div id="ips"></div></div>
</div><br>
<div class="grid g2">
 <div class="card"><h2>OWASP Top 10 mapping</h2><div id="owasp"></div></div>
 <div class="card"><h2>Detection source</h2><div id="det"></div></div>
</div><br>
<div class="card"><h2>Last 30 minutes &mdash; <span style="color:var(--grn)">allowed</span> vs <span style="color:var(--red)">blocked</span></h2><div class="tl" id="tl"></div></div><br>
<div class="card"><h2>Recent security events</h2>
<table><thead><tr><th>Time</th><th>Action</th><th>IP</th><th>Request</th><th>Category</th><th>Source</th><th>ML</th><th>MITRE ATT&amp;CK</th><th>Payload</th></tr></thead>
<tbody id="feed"></tbody></table></div>
</main>
<script>
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function bars(id, items, color){
  const max = Math.max(1, ...items.map(i => i[1]));
  document.getElementById(id).innerHTML = items.length ? items.map(([k,v]) =>
    '<div class="row"><span class="lbl" title="'+esc(k)+'">'+esc(k)+'</span><div class="bar"><i style="width:'+(v/max*100)+'%;background:'+color+'"></i></div><b>'+v+'</b></div>'
  ).join('') : '<span class="mut">No data yet</span>';
}
async function refresh(){
  let d; try { d = await (await fetch('/api/stats')).json(); } catch(e){ return; }
  for (const k of ['total','blocked','detected','bans']) document.getElementById(k).textContent = d[k];
  document.getElementById('bannedips').textContent = d.banned_ips + ' unique IP(s)';
  bars('cat', d.by_category, 'var(--red)'); bars('ips', d.top_ips, 'var(--amb)');
  bars('owasp', d.by_owasp, 'var(--blu)');  bars('det', d.by_detector, 'var(--grn)');
  const tmax = Math.max(1, ...d.timeline.map(t => t[0]+t[1]));
  document.getElementById('tl').innerHTML = d.timeline.map(t =>
    '<div class="col" title="allowed '+t[0]+' / blocked '+t[1]+'"><i class="a" style="height:'+(t[0]/tmax*100)+'%"></i><i class="b" style="height:'+(t[1]/tmax*100)+'%"></i></div>').join('');
  document.getElementById('feed').innerHTML = d.recent.map(e =>
    '<tr><td>'+esc((e.ts||'').slice(11,19))+'</td><td><span class="tag '+esc(e.action)+'">'+esc(e.action)+'</span></td><td>'+esc(e.ip)+
    '</td><td>'+esc(e.method)+' '+esc(e.path)+'</td><td>'+esc(e.category)+'</td><td>'+esc(e.detector)+
    '</td><td>'+(e.ml_score==null?'':esc(e.ml_score))+'</td><td>'+esc(e.attack_id||'')+'</td><td title="'+esc(e.value||e.rule||'')+'">'+esc(e.value||e.rule||'')+'</td></tr>'
  ).join('') || '<tr><td colspan="9" class="mut">No security events yet</td></tr>';
}
refresh(); setInterval(refresh, 2000);
</script></body></html>"""


if __name__ == "__main__":
    print("Dashboard on http://localhost:5001 (reading", EVENT_LOG + ")")
    app.run(host="0.0.0.0", port=5001)
