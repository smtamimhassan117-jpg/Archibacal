// StrangerTalk: anonymous random chat. No accounts, no logs, no storage.
const http = require('http'), fs = require('fs'), path = require('path');
const { WebSocketServer } = require('ws');
const crypto = require('crypto');
const SALT = crypto.randomBytes(16);
const bans = new Map(); // hashed IP -> expiry time, memory only, cleared on restart
const BAN_MS = 30 * 60 * 1000;
const PORT = process.env.PORT || 3000;
const html = fs.readFileSync(path.join(__dirname, 'index.html'));
const SEC = {
  'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws: wss:; base-uri 'none'; frame-ancestors 'none'"
};
const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url.startsWith('/?')) { res.writeHead(200, { ...SEC, 'Content-Type': 'text/html; charset=utf-8' }); res.end(html); }
  else if (req.url === '/health') { res.writeHead(200, SEC); res.end('ok'); }
  else { res.writeHead(404, SEC); res.end('Not found'); }
});

// ---- privacy rules (the server is the authority) ----
var RULES=[
 [/[\w.+-]+\s*(@|\(at\)|\[at\]|\bat\b)\s*[\w-]+\s*(\.|\(dot\)|\[dot\]|\bdot\b)\s*[a-z]{2,}/i,'email'],
 [/(https?:\/\/|www\.|\b[a-z0-9-]{2,}\.(com|net|org|io|me|co|info|xyz|ly|gg|app|bd)\b)/i,'link'],
 [/(^|\s)@\w{3,}/,'social handle'],
 [/\b(insta(gram)?|snap(chat)?|whats?\s?app|telegram|facebook|fb|messenger|discord|tiktok|viber|wechat|skype|kik)\b/i,'social or contact app'],
 [/\b(my|your|ur)\s+(number|phone|mobile|email|e-?mail|contact|insta|id)\b|\b(dm me|add me|text me|call me|contact me)\b/i,'contact info'],
 [/\b(how old|\d{1,2}\s*(years?|yrs?)\s*old|\d{1,2}\s*y\/?o|a\/s\/l|asl|my age|your age|ur age)\b/i,'age'],
 [/\b(i'?m|i am|im)\s+\d{1,2}\b|\b\d{1,2}[mf]\b/i,'age'],
 [/\b(i'?m|i am|im|are you|r u|u r)\s+(a\s+)?(male|female|man|woman|boy|girl|guy|lady|gay|straight|trans)\b|\b(m\/f|f\/m|m or f|f or m|male or female|boy or girl|girl or boy|gender|sex|sexual)\b/i,'age or gender'],
 [/\b(my name is|my name's|real name|your name|ur name)\b/i,'name'],
 [/\b(where (do|are) (you|u)|where r u|i live in|i'?m from|im from|my (address|city|town|school|college|university|workplace|office|country)|which (school|college|university|city|country))\b/i,'location or school']
];
function risky(t){
  for(var i=0;i<RULES.length;i++){ if(RULES[i][0].test(t)) return RULES[i][1]; }
  if(t.replace(/\D/g,'').length>=7) return 'phone number';
  if(/(\b(zero|one|two|three|four|five|six|seven|eight|nine|oh)\b[\s,.-]*){7,}/i.test(t)) return 'phone number';
  return null;
}

// ---- matching ----
const A1 = ['Quiet','Silver','Hollow','Amber','Velvet','Lunar','Paper','Cobalt','Misty','Pale','Quartz','Ivory'];
const A2 = ['Fox','Heron','Moth','Owl','Lynx','Otter','Raven','Gecko','Finch','Wolf','Crane','Swift'];
const pick = a => a[Math.floor(Math.random() * a.length)];
const newAlias = () => pick(A1) + ' ' + pick(A2) + ' ' + (10 + Math.floor(Math.random() * 90));
const clients = new Set();
let waiting = [];
let rooms = [];
const MAXG = 8;
const send = (c, o) => { if (c.ws.readyState === 1) c.ws.send(JSON.stringify(o)); };
const broadcastCount = () => clients.forEach(c => send(c, { t: 'count', n: clients.size }));
function leaveRoom(c) {
  const r = c.room; if (!r) return;
  c.room = null; r.members.delete(c);
  if (!r.members.size) rooms = rooms.filter(x => x !== r);
  else r.members.forEach(x => send(x, { t: 'note', text: c.alias + ' left', n: r.members.size }));
}
function joinGroup(c) {
  unpair(c, true);
  let r = rooms.filter(x => x.members.size < MAXG).sort((a, b) => b.members.size - a.members.size)[0];
  if (!r) { r = { members: new Set() }; rooms.push(r); }
  c.sid = crypto.randomBytes(4).toString('hex'); c.strikes = 0;
  r.members.forEach(x => send(x, { t: 'note', text: c.alias + ' joined', n: r.members.size + 1 }));
  r.members.add(c); c.room = r;
  send(c, { t: 'joined', n: r.members.size });
}
function unpair(c, notify) {
  leaveRoom(c);
  const p = c.partner; c.partner = null;
  if (p) { p.partner = null; if (notify) send(p, { t: 'left' }); }
  waiting = waiting.filter(x => x !== c);
}
function find(c) {
  unpair(c, true);
  waiting = waiting.filter(x => x !== c && x.ws.readyState === 1);
  const p = waiting.shift();
  if (p) {
    c.partner = p; p.partner = c; c.strikes = 0; p.strikes = 0;
    send(c, { t: 'matched', al: p.alias }); send(p, { t: 'matched', al: c.alias });
  } else waiting.push(c);
}
const wss = new WebSocketServer({ server, maxPayload: 4096 });
wss.on('connection', (ws, req) => {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
  const ip = crypto.createHash('sha256').update(SALT).update(fwd).digest('hex');
  if ((bans.get(ip) || 0) > Date.now()) { ws.send(JSON.stringify({ t: 'banned' })); ws.close(); return; }
  const c = { ws, ip, id: crypto.randomBytes(6).toString('hex'), reportedBy: new Set(), lastTy: 0, alias: newAlias(), partner: null, strikes: 0, tokens: 5, last: Date.now() };
  clients.add(c); ws.isAlive = true; ws.on('pong', () => { ws.isAlive = true; });
  send(c, { t: 'hello', alias: c.alias }); broadcastCount();
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch (e) { return; }
    if (!m || typeof m.t !== 'string') return;
    if (m.t === 'find') return find(c);
    if (m.t === 'group') return joinGroup(c);
    if (m.t === 'stop') return unpair(c, true);
    if (m.t === 'typing') {
      if (c.partner && Date.now() - c.lastTy > 1000) { c.lastTy = Date.now(); send(c.partner, { t: 'typing' }); }
      return;
    }
    if (m.t === 'report') {
      let p = c.partner;
      if (c.room) { p = null; c.room.members.forEach(x => { if (x !== c && x.sid === m.sid) p = x; }); }
      if (!p) return;
      p.reportedBy.add(c.id);
      if (c.room) send(c, { t: 'note', text: 'Reported. Thank you.' }); else unpair(c, true);
      if (p.reportedBy.size >= 3) { bans.set(p.ip, Date.now() + BAN_MS); send(p, { t: 'banned' }); p.ws.close(); }
      return;
    }
    if (m.t === 'alias') {
      const old = c.alias; c.alias = newAlias(); send(c, { t: 'alias', alias: c.alias });
      if (c.room) c.room.members.forEach(x => { if (x !== c) send(x, { t: 'note', text: old + ' is now ' + c.alias }); });
      if (c.partner) send(c.partner, { t: 'partner_alias', al: c.alias });
      return;
    }
    if (m.t !== 'msg' || (!c.partner && !c.room)) return;
    const now = Date.now(); c.tokens = Math.min(5, c.tokens + (now - c.last) / 400); c.last = now;
    if (c.tokens < 1) return; c.tokens--;
    const text = String(m.text || '').trim().slice(0, 500);
    if (!text) return;
    const why = risky(text);
    if (why) {
      c.strikes++;
      if (c.strikes >= 3) { send(c, { t: 'removed' }); unpair(c, true); }
      else send(c, { t: 'blocked', why, strikes: c.strikes });
      return;
    }
    let rp = null;
    if (m.rp && typeof m.rp.t === 'string' && typeof m.rp.w === 'string') {
      rp = { w: m.rp.w.replace(/[^A-Za-z0-9 ]/g, '').slice(0, 30), t: m.rp.t.slice(0, 80) };
      if (risky(rp.t)) rp.t = '[hidden]';
    }
    send(c, { t: 'sent', text, rp });
    if (c.room) c.room.members.forEach(x => { if (x !== c) send(x, { t: 'msg', text, rp, al: c.alias, sid: c.sid }); });
    else send(c.partner, { t: 'msg', text, rp });
  });
  ws.on('close', () => { clients.delete(c); unpair(c, true); broadcastCount(); });
  ws.on('error', () => {});
});
setInterval(() => { const now = Date.now(); bans.forEach((t, k) => { if (t < now) bans.delete(k); }); }, 60000);
setInterval(() => wss.clients.forEach(ws => { if (!ws.isAlive) return ws.terminate(); ws.isAlive = false; ws.ping(); }), 30000);
server.listen(PORT, () => console.log('StrangerTalk running on port ' + PORT));
