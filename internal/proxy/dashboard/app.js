import { createScene } from './scene.js';

const $ = id => document.getElementById(id);
const all = selector => document.querySelectorAll(selector);
const rank = { viewer: 1, analyst: 2, admin: 3 };
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const DECISIONS = {
  allow: 'Let through', waf_detect: 'Detected, let through', waf_block: 'Blocked by rules', ban_block: 'Banned address', ioc_block: 'Known threat', rate_limit: 'Rate limited',
  auth_deny: 'Not authenticated', scope_deny: 'Missing scope', auth_unavailable: 'Sign-in keys unavailable', inspection_error: 'Unreadable request', path_ambiguous: 'Ambiguous path', deny_list: 'On the deny list',
};
const passed = e => e.action === 'allow' || e.action === 'waf_detect';
let past = null; // search results shown in place of live events
let me = null, events = [], stats = {}, stream = null, liveTimer = null, newest = null, refreshing = false;

// Small helpers. Server data is only ever inserted as text.
function el(tag, props = {}, ...children) {
  const { data, ...rest } = props, node = Object.assign(document.createElement(tag), rest);
  Object.assign(node.dataset, data);
  node.append(...children);
  return node;
}
function svg(tag, attributes, ...children) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  node.append(...children);
  return node;
}
let noticeTimer;
function notice(text) {
  $('notice').firstElementChild.textContent = text;
  $('notice').hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { $('notice').hidden = true; }, 8000);
}
$('notice').lastElementChild.onclick = () => { $('notice').hidden = true; };
async function api(path, body, method = 'POST') {
  const response = await fetch('/api/v1/' + path, body === undefined ? {} : { method, headers: { 'Content-Type': 'application/json', 'X-GateKeep-Local': '1', 'X-CSRF-Token': me?.csrf || '' }, body: JSON.stringify(body) });
  if (response.status === 401 && me) leave('Your session ended. Sign in again.');
  const detail = response.ok ? '' : (await response.json().catch(() => ({}))).detail;
  if (detail) throw Object.assign(Error(detail[0].toUpperCase() + detail.slice(1) + '.'), { status: response.status });
  if (!response.ok) throw Object.assign(Error(response.status === 403 ? 'Your role does not allow this.' : response.status === 400 ? 'The gateway did not accept that value.' : `The gateway answered with an error (${response.status}).`), { status: response.status });
  return response.json();
}
const attempt = work => async event => { event?.preventDefault(); try { await work(event); } catch (e) { notice(e.message); } };

// The 3D fort is one canvas that moves between the sign-in page and the overview.
let fort = null;
try { fort = createScene(document.createElement('canvas'), { reducedMotion: calm }); } catch { /* no WebGL: the pages work without it */ }
const narrow = matchMedia('(max-width: 900px)');
const placeFort = () => fort?.host(me ? $('hero') : $('gate-scene'), me && !narrow.matches ? .17 : 0, me ? (narrow.matches ? .2 : 0) : (narrow.matches ? 0 : .1));
narrow.addEventListener('change', placeFort);
setInterval(() => { if (!me) fort?.emit(Math.random() < .6 ? 'pass' : 'stop'); }, 650);

const theme = () => document.documentElement.dataset.theme;
function setTheme(name) {
  document.documentElement.dataset.theme = name;
  all('.theme').forEach(b => b.setAttribute('aria-checked', name === 'night'));
  fort?.setTheme(name);
}
all('.theme').forEach(button => button.onclick = () => {
  const next = theme() === 'night' ? 'day' : 'night';
  try { localStorage.setItem('gatekeep-theme', next); } catch { /* not remembered */ }
  if (calm || !document.startViewTransition) return setTheme(next);
  const box = button.getBoundingClientRect(), x = box.x + box.width / 2, y = box.y + box.height / 2;
  // The new light spreads out from the switch.
  document.startViewTransition(() => setTheme(next)).ready.then(() => document.documentElement.animate(
    { clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${Math.hypot(innerWidth, innerHeight)}px at ${x}px ${y}px)`] },
    { duration: 650, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' })).catch(() => {});
});

// Sign in and sign up
function gate(view) {
  for (const id of ['signin', 'signup', 'signup-done']) $(id).hidden = id !== view;
  $('gate-switch').hidden = view === 'signup-done';
  all('#gate-switch button').forEach(b => b.setAttribute('aria-pressed', b.dataset.gate === view));
  $(view).querySelector('input,button').focus({ preventScroll: true });
}
all('[data-gate]').forEach(b => b.onclick = () => gate(b.dataset.gate));
all('[data-reveal]').forEach(b => b.onclick = () => {
  const shown = $(b.dataset.reveal).type === 'text';
  $(b.dataset.reveal).type = shown ? 'password' : 'text';
  b.textContent = shown ? 'Show' : 'Hide';
  b.setAttribute('aria-pressed', !shown);
});
function note(id, text, bad = true) { $(id).textContent = text; $(id).classList.toggle('bad', bad && !!text); }
$('signin').onsubmit = async event => {
  event.preventDefault();
  const button = event.target.querySelector('.primary');
  button.disabled = true;
  note('signin-note', 'Checking…', false);
  try {
    const session = await api('login', { username: $('signin-user').value.trim(), password: $('signin-password').value });
    note('signin-note', '');
    enter(session);
  } catch (e) {
    note('signin-note', { 401: 'Wrong username or password.', 403: 'An admin still has to approve this account.', 429: 'Too many attempts. Wait a few seconds.', 503: 'No admin account is set up yet. See the README.' }[e.status] || 'Could not reach the gateway.');
  } finally { button.disabled = false; $('signin-password').value = ''; }
};
function checkSignup() {
  const long = $('signup-password').value.length >= 12, same = !!$('signup-confirm').value && $('signup-password').value === $('signup-confirm').value;
  $('rule-length').classList.toggle('met', long);
  $('rule-match').classList.toggle('met', same);
  $('signup-confirm').setCustomValidity(same ? '' : 'The passwords do not match.');
}
$('signup').oninput = checkSignup;
$('signup').onsubmit = async event => {
  event.preventDefault();
  const button = event.target.querySelector('.primary'), username = $('signup-user').value;
  button.disabled = true;
  note('signup-note', 'Sending…', false);
  try {
    await api('signup', { username, password: $('signup-password').value });
    note('signup-note', '');
    event.target.reset();
    checkSignup();
    $('signup-name').textContent = username;
    gate('signup-done');
  } catch (e) {
    note('signup-note', { 400: 'Check the username, and use at least 12 characters for the password.', 403: 'Sign-up is turned off here.', 409: 'That username is taken.', 429: 'Too many requests. Try again later.' }[e.status] || 'Could not reach the gateway.');
  } finally { button.disabled = false; }
};
function leave(message = '') {
  past = null;
  me = null;
  stopLive();
  stream?.close();
  stream = null;
  $('detail').close();
  $('app').hidden = true;
  $('gate').hidden = false;
  document.title = 'Sign in to GateKeep';
  placeFort();
  gate('signin');
  note('signin-note', message, false);
}
function enter(session) {
  me = session;
  newest = null;
  $('gate').hidden = true;
  $('app').hidden = false;
  $('user-name').textContent = me.user;
  $('user-role').textContent = me.role;
  $('avatar').textContent = me.user[0].toUpperCase();
  all('[data-role]').forEach(e => { e.hidden = rank[me.role] < rank[e.dataset.role]; });
  placeFort();
  route();
  refresh();
  if (me.role === 'admin') loadPeople().catch(() => {});
  stream = new EventSource('/api/v1/events/stream');
  stream.onmessage = refresh;
  stream.onerror = () => connection('off', 'Reconnecting');
}
$('signout').onclick = async () => { try { await api('logout', {}); } catch { /* leaving anyway */ } if (me) leave('You are signed out.'); };

// Pages
const loaders = { alerts: loadAlerts, rules: loadRules, accuracy: loadAccuracy, threats: loadThreats, bans: loadBans, routes: loadRoutes, people: loadPeople, audit: loadAudit };
function route() {
  if (!me) return;
  const link = [...all('.top nav a')].find(a => a.hash === location.hash && !a.hidden), page = link ? link.hash.slice(1) : 'overview';
  all('.page').forEach(p => { p.hidden = p.id !== page; });
  all('.top nav a').forEach(a => a.hash === '#' + page ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  document.title = (link?.firstChild.textContent || 'Overview') + ' · GateKeep';
  scrollTo(0, 0);
  loaders[page]?.().catch(e => notice(e.message));
  render();
}
addEventListener('hashchange', route);
document.addEventListener('click', e => { if (!e.target.closest('.who')) document.querySelector('.who').open = false; });

// Live data
function connection(state, text) { $('connection').className = 'link-state ' + state; $('connection').textContent = text; }
async function refresh() {
  if (!me || refreshing) return;
  refreshing = true;
  try {
    [events, stats] = await Promise.all([api('events'), api('stats/summary')]);
    connection('on', 'Live');
    const last = events.at(-1)?.request_id;
    if (last !== newest || newest === null) {
      const seen = events.findIndex(e => e.request_id === newest);
      const fresh = newest === null ? [] : events.slice(seen + 1).slice(-24);
      newest = last ?? '';
      fresh.forEach((e, i) => setTimeout(() => fort?.emit(passed(e) ? 'pass' : 'stop'), i * 900 / fresh.length));
      ticker(fresh.length ? fresh.slice(-4) : events.slice(-4));
    }
    render();
  } catch { if (me) connection('off', 'Offline'); } finally { refreshing = false; }
}
setInterval(refresh, 10000);
setInterval(() => { if (me && !$('alerts').hidden) loadAlerts().catch(() => {}); }, 5000);
setInterval(() => { if (me?.role === 'admin') loadPeople().catch(() => {}); }, 10000);

const mark = e => el('span', { className: 'key ' + (passed(e) ? 'pass' : 'stop') });
function ticker(list) {
  for (const e of list) $('ticker').prepend(el('li', {}, mark(e), el('span', { textContent: DECISIONS[e.action] || e.action }), el('small', { textContent: `${e.method} ${e.path} from ${e.source}` })));
  while ($('ticker').children.length > 4) $('ticker').lastChild.remove();
}
const why = e => e.matches?.map(m => m.name).join(', ') || (e.indicator ? 'Known threat ' + e.indicator : e.principal ? 'Caller ' + e.principal : '');
function eventRows(body, list) {
  body.replaceChildren(...list.map(e => {
    const open = () => showEvent(e), row = el('tr', { tabIndex: 0, onclick: open, onkeydown: k => { if (k.key === 'Enter') open(); } },
      el('td', { textContent: past ? new Date(e.time).toLocaleString([], { hour12: false }) : new Date(e.time).toLocaleTimeString([], { hour12: false }) }),
      el('td', { className: 'path' }, el('span', { textContent: e.method }), e.path),
      el('td', { textContent: e.source + (e.simulated ? ' (simulated)' : '') }),
      el('td', {}, el('span', { className: 'decision' }, mark(e), DECISIONS[e.action] || e.action)),
      el('td', { className: 'why', textContent: why(e) }),
      el('td', { textContent: e.duration_ms.toFixed(1) + ' ms' }));
    return row;
  }));
  if (!list.length) body.append(el('tr', {}, el('td', { colSpan: 6, className: 'none', textContent: events.length ? 'No events match these filters.' : 'No requests yet. Start live traffic on the overview to see some.' })));
}
all('#recent,#all').forEach(b => b.previousElementSibling.append(el('tr', {}, ...['Time', 'Request', 'Source', 'Decision', 'Reason', 'Time taken'].map(t => el('th', { scope: 'col', textContent: t })))));
function showEvent(e) {
  $('detail-title').textContent = DECISIONS[e.action] || e.action;
  const facts = [['Request', `${e.method} ${e.path}`], ['When', new Date(e.time).toLocaleString()], ['Source', e.source + (e.simulated ? ' (simulated by the demo)' : '')], ['Route', e.route || 'None matched'], ['Caller', e.principal || 'Not identified'], ...(e.indicator ? [['Known threat', e.indicator]] : []), ['Response status', e.status], ['Rule score', e.score],
    ...(e.matches || []).map(m => [m.rule_id, `${m.name}, in ${m.field} (+${m.score})`]), ['Time taken', e.duration_ms.toFixed(2) + ' ms'], ['Request ID', e.request_id]];
  $('detail-body').replaceChildren(...facts.flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', { textContent: v })]));
  $('detail').showModal();
}
$('detail').onclick = e => { if (e.target === $('detail')) $('detail').close(); };

function render() {
  if (!me) return;
  const count = n => (n || 0).toLocaleString();
  if (!$('overview').hidden) {
    const refused = (stats.blocked || 0) + (stats.denied || 0) + (stats.throttled || 0);
    $('refused').textContent = count(refused);
    $('hero-sub').textContent = stats.requests ? `out of ${count(stats.requests)} requests since ${new Date(stats.since).toLocaleDateString([], { day: 'numeric', month: 'long', year: 'numeric' })}` : 'No requests yet. Start live traffic to see it work.';
    for (const k of ['requests', 'blocked', 'denied', 'throttled']) $('f-' + k).textContent = count(stats[k]);
    $('f-p95').textContent = (stats.p95 || 0).toFixed(1) + ' ms';
    chart();
    const tally = (items, key) => { const m = new Map(); for (const i of items) m.set(key(i), (m.get(key(i)) || 0) + 1); return [...m].sort((a, b) => b[1] - a[1]).slice(0, 4); };
    bars('top-rules', tally(events.flatMap(e => e.matches || []), m => m.name), 'No attack patterns seen.');
    bars('top-sources', tally(events.filter(e => !passed(e)), e => e.source), 'Nobody has been refused.');
    eventRows($('recent'), events.slice(-7).reverse());
  }
  if (!$('events').hidden && !past) {
    const action = $('filter-action').value, text = $('filter-text').value.trim();
    // Keep keyboard focus in place: only redraw when the reader is elsewhere.
    if (!$('all').contains(document.activeElement)) eventRows($('all'), events.filter(e => (!action || e.action === action) && (e.path + ' ' + e.source).includes(text)).reverse());
    $('retained').textContent = `Showing up to the latest ${stats.capacity || 500} events, kept ${stats.storage === 'disk' ? 'on disk' : 'in memory only'}. For a match, a short piece of the text is kept with likely secrets removed; full contents are not.`;
  }
}
$('filter-action').append(el('option', { value: '', textContent: 'All decisions' }), ...Object.entries(DECISIONS).map(([value, textContent]) => el('option', { value, textContent })));
$('filter-action').onchange = () => { if (past) search().catch(e => notice(e.message)); else render(); };
$('filter-text').oninput = render;

// Older events, a page at a time.
async function search(more = false) {
  const p = new URLSearchParams({ limit: 50 });
  for (const k of ['source', 'user', 'rule', 'q']) if ($('h-' + k).value.trim()) p.set(k, $('h-' + k).value.trim());
  for (const k of ['from', 'to']) if ($('h-' + k).value) p.set(k, new Date($('h-' + k).value).toISOString());
  if ($('filter-action').value) p.set('action', $('filter-action').value);
  if (more) p.set('cursor', past.next);
  const page = await api('events/search?' + p);
  past = { list: more ? past.list.concat(page.events) : page.events, next: page.next };
  showPast();
}
function showPast() {
  eventRows($('all'), past?.list || []);
  $('h-more').hidden = !past?.next;
  $('h-clear').hidden = !past;
  $('filter-text').disabled = !!past;
  if (past) $('retained').textContent = `${past.list.length} found${past.next ? ' so far' : ''}, newest first.`; else render();
}
$('history').onsubmit = attempt(() => search());
$('h-more').onclick = attempt(() => search(true));
$('h-clear').onclick = () => { past = null; $('history').reset(); $('h-clear').blur(); showPast(); };

function bars(id, rows, empty) {
  const max = rows[0]?.[1] || 1;
  $(id).replaceChildren(...rows.map(([name, n]) => el('div', { className: 'bar' }, el('span', { textContent: name, title: name }), el('b', { textContent: n }), svg('svg', { 'aria-hidden': true }, svg('rect', { class: 'track', width: '100%', height: 6, rx: 3 }), svg('rect', { class: 'fill', width: n / max * 100 + '%', height: 6, rx: 3 })))));
  if (!rows.length) $(id).append(el('p', { className: 'none', textContent: empty }));
}

let chartKey = '';
function chart() {
  const now = Date.now(), minutes = Array.from({ length: 12 }, (_, i) => ({ at: new Date(now - (11 - i) * 60000), pass: 0, stop: 0 }));
  for (const e of events) { const i = 11 - Math.floor((now - new Date(e.time)) / 60000); if (i >= 0 && i < 12) minutes[i][passed(e) ? 'pass' : 'stop']++; }
  const time = d => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  const W = $('chart').clientWidth || 700, H = 290, key = JSON.stringify([W, minutes.map(m => [time(m.at), m.pass, m.stop])]);
  if (key === chartKey || $('chart').contains(document.activeElement)) return;
  chartKey = key;
  $('chart-table').replaceChildren(el('table', {}, el('thead', {}, el('tr', {}, ...['Minute', 'Let through', 'Refused'].map(t => el('th', { scope: 'col', textContent: t })))), el('tbody', {}, ...minutes.map(m => el('tr', {}, ...[time(m.at), m.pass, m.stop].map(t => el('td', { textContent: t })))))));
  const most = Math.max(4, ...minutes.map(m => m.pass + m.stop)), step = [1, 2, 5, 10, 20, 50, 100, 200, 500].find(s => most / s <= 4) || 500, top = Math.ceil(most / step) * step;
  const L = 38, B = 28, T = 10, slot = (W - L) / 12, bar = Math.min(24, slot * .6), y = v => T + (H - T - B) * (1 - v / top);
  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': 'Requests per minute' });
  for (let v = 0; v <= top; v += step) { const label = svg('text', { x: L - 10, y: y(v) + 4, 'text-anchor': 'end' }); label.textContent = v; root.append(svg('line', { class: 'grid', x1: L, x2: W, y1: y(v), y2: y(v) }), label); }
  const column = (cls, x, from, to, round) => { const h = y(from) - y(to), r = round ? Math.min(4, h) : 0, t = y(to); return svg('path', { class: cls, d: `M${x} ${t + h}V${t + r}Q${x} ${t} ${x + r} ${t}H${x + bar - r}Q${x + bar} ${t} ${x + bar} ${t + r}V${t + h}Z` }); };
  minutes.forEach((m, i) => {
    const x = L + i * slot + (slot - bar) / 2, g = svg('g', { tabindex: 0, role: 'img', 'aria-label': `${time(m.at)}: ${m.pass} let through, ${m.stop} refused` }, svg('rect', { class: 'hit', x: L + i * slot, y: T, width: slot, height: H - T - B }));
    if (m.pass) g.append(column('pass', x, 0, m.pass, !m.stop));
    if (m.stop) { const s = column('stop', x, m.pass, m.pass + m.stop, true); if (m.pass) s.setAttribute('transform', 'translate(0 -2)'); g.append(s); }
    const show = () => {
      const tip = $('tip'), box = g.getBoundingClientRect();
      tip.replaceChildren(el('div', { textContent: time(m.at) }), el('div', {}, el('i'), el('b', { textContent: m.pass }), 'let through'), el('div', {}, el('i', { className: 'stop' }), el('b', { textContent: m.stop }), 'refused'));
      tip.hidden = false;
      tip.style.left = Math.min(innerWidth - tip.offsetWidth - 8, box.x + box.width / 2 + 16) + 'px';
      tip.style.top = Math.max(8, box.y) + 'px';
    };
    g.onpointerenter = g.onfocus = show;
    g.onpointerleave = g.onblur = () => { $('tip').hidden = true; };
    root.append(g);
    if (i % (W < 560 ? 3 : 2) === 1 || i === 11) { const label = svg('text', { x: x + bar / 2, y: H - 6, 'text-anchor': 'middle' }); label.textContent = time(m.at); root.append(label); }
  });
  $('tip').hidden = true;
  $('chart').replaceChildren(root);
}
addEventListener('resize', () => { if (me && !$('overview').hidden) chart(); });
$('chart-toggle').onclick = () => { const table = $('chart').hidden; $('chart').hidden = !table; $('chart-table').hidden = table; $('chart-toggle').textContent = table ? 'Show table' : 'Show chart'; chartKey = ''; chart(); };

// Demo traffic
function stopLive() { clearInterval(liveTimer); liveTimer = null; $('live').textContent = 'Start live traffic'; $('live').setAttribute('aria-pressed', false); }
$('live').onclick = () => {
  if (liveTimer) return stopLive();
  const mix = ['benign', 'benign', 'benign', 'sqli', 'xss', 'traversal', 'command', 'ssrf'];
  liveTimer = setInterval(() => { if (!document.hidden) api('demo', { kind: mix[Math.floor(Math.random() * mix.length)] }).catch(e => { stopLive(); if (me) notice(e.message); }); }, 600);
  $('live').textContent = 'Stop live traffic';
  $('live').setAttribute('aria-pressed', true);
};
$('run').onclick = attempt(async () => {
  $('run').disabled = true;
  try {
    const kind = $('scenario').value;
    if (kind === 'mixed') {
      const kinds = ['benign', 'sqli', 'xss', 'benign', 'traversal', 'command', 'ssrf'];
      let refused = 0;
      for (const k of kinds) if ((await api('demo', { kind: k })).status === 403) refused++;
      notice(`${kinds.length} requests sent, ${refused} refused.`);
    } else {
      const r = await api('demo', { kind }), refused = r.statuses.filter(s => s === 403).length, slowed = r.statuses.filter(s => s === 429).length;
      notice(`${r.source} sent ${r.statuses.length} requests. ` + (refused ? `It was banned automatically and its last ${refused} were refused.` : slowed ? `Its last ${slowed} were refused for trying too often.` : 'It was not banned under the current policy.'));
    }
    await refresh();
  } finally { $('run').disabled = false; }
});

// Rules
const LEVELS = { 1: '', 2: 'Only at stricter level 2. ', 3: 'Only at strictest level 3. ' };
async function loadRules() {
  const rules = await api('rules'), admin = me.role === 'admin';
  const change = (path, body, method, message) => attempt(async () => { await api(path, body, method); notice(message); await loadRules(); });
  $('rule-count').textContent = `${rules.length} rules, ${rules.filter(r => r.enabled).length} on. Changes apply at once and are kept.`;
  $('rule-list').replaceChildren(...rules.map(r => {
    const row = el('div', { className: 'row' + (r.enabled ? '' : ' off') }, el('div', {}, el('b', { textContent: r.name }), el('p', { textContent: `${r.category}, adds ${r.score} to the score. ${LEVELS[r.paranoia] || ''}${r.custom ? 'Added by you.' : ''}` })), el('span', { className: 'tag', textContent: r.enabled ? r.id : `${r.id}, off` }));
    if (admin) {
      const path = 'rules/' + r.id, acts = el('div', { className: 'acts' }, el('button', { className: 'quiet small', textContent: r.enabled ? 'Turn off' : 'Turn on', ariaLabel: `Turn ${r.enabled ? 'off' : 'on'} ${r.name}`, onclick: change(path, { enabled: !r.enabled }, 'PUT', `${r.name} is ${r.enabled ? 'off' : 'on'}.`) }));
      if (r.custom) acts.append(el('button', { className: 'quiet small', textContent: 'Delete', ariaLabel: 'Delete ' + r.name, onclick: () => { if (confirm(`Delete ${r.name}?`)) change(path, {}, 'DELETE', `${r.name} is deleted.`)(); } }));
      row.append(acts);
    }
    return row;
  }));
}
$('new-rule').onsubmit = attempt(async event => {
  const v = id => $('r-' + id).value, id = v('id');
  await api('rules', { id, name: v('name'), category: 'Custom', severity: v('severity'), paranoia: 1, operator: 'regex', pattern: v('pattern'), tests: { match: [v('match')], no_match: [v('miss')] } });
  event.target.reset();
  notice(`${id} is active.`);
  await loadRules();
});
for (const [name, value] of [['Ordinary search', 'hoodie'], ['SQL injection', "' OR 1=1 --"], ['Script', '<script>alert(1)</script>'], ['Path traversal', '../../etc/passwd'], ['Internal address', 'http://169.254.169.254/latest/meta-data/']]) $('samples').append(el('button', { type: 'button', className: 'quiet small', textContent: name, onclick: () => { $('payload').value = value; } }));
$('tester').onsubmit = attempt(async () => {
  const r = await api('rules/test', { payload: $('payload').value });
  $('verdict').replaceChildren(el('h2', {}, el('span', { className: 'key ' + (r.blocked ? 'stop' : 'pass') }), r.blocked ? 'This would be blocked' : 'This would get through'), el('p', { className: 'none', textContent: `Score ${r.score}. The default limit is 5.` }), ...r.matches.map(m => el('p', { textContent: `${m.rule_id}: ${m.name}` })));
});

// Accuracy
const ATTACKS = { cmdexe: 'Command injection', sqli: 'SQL injection', traversal: 'Path traversal', xss: 'Cross-site scripting', xxe: 'XML external entity' };
async function loadAccuracy() {
  const { measured, fresh, undecoded, repaired, handmade, earlier } = await api('accuracy');
  const percent = (n, total, digits = 1) => (n / total * 100).toFixed(digits) + '%', number = n => n.toLocaleString();
  const { attacks, normal } = fresh, sum = key => Object.values(attacks).reduce((n, a) => n + a[key], 0), total = sum('total');
  $('accuracy-lede').textContent = `How well the rules tell attacks from normal requests. Measured ${new Date(measured + 'T00:00').toLocaleDateString([], { day: 'numeric', month: 'long', year: 'numeric' })} on requests the rules had never seen. The goals were at least 95% caught and at most 1% wrongly refused.`;
  $('accuracy-figures').replaceChildren(...[
    ['Attacks caught', percent(sum('refused'), total), `${number(sum('refused'))} of ${number(total)}. Coraza: ${percent(sum('coraza'), total)}`],
    ['Normal requests wrongly refused', percent(normal.refused, normal.total, 2), `${number(normal.refused)} of ${number(normal.total)}. Coraza: ${percent(normal.coraza, normal.total)}`],
    ['Caught without decoding first', percent(undecoded, total), 'Shows what undoing disguises adds'],
  ].map(([label, value, detail]) => el('div', {}, el('dt', { textContent: label }), el('dd', { textContent: value }), el('dd', { className: 'detail', textContent: detail }))));
  const rate = (label, n, of, then) => {
    const bar = el('div', { className: 'bar rate' }, el('span', { textContent: label }), el('span', {}, el('b', { textContent: percent(n, of, n / of < .1 ? 2 : 1) }), ` ${number(n)} of ${number(of)}`));
    const chart = svg('svg', then === undefined ? { 'aria-hidden': true } : { role: 'img', 'aria-label': `Coraza caught ${percent(then, of)}` }, svg('rect', { class: 'track', y: 4, width: '100%', height: 6, rx: 3 }), svg('rect', { class: 'fill', y: 4, width: percent(n, of), height: 6, rx: 3 }));
    if (then !== undefined) { bar.title = `Coraza: ${percent(then, of)}`; chart.append(svg('rect', { class: 'then', x: percent(then, of), width: 2, height: 14 })); }
    bar.append(chart);
    return bar;
  };
  $('accuracy-attacks').replaceChildren(...Object.entries(attacks).sort((a, b) => b[1].total - a[1].total).map(([kind, a]) => rate(ATTACKS[kind] || kind, a.refused, a.total, a.coraza)));
  $('accuracy-normal').replaceChildren(rate('GateKeep', normal.refused, normal.total), rate('Coraza with the OWASP rules, untuned', normal.coraza, normal.total));
  $('accuracy-aside').textContent = `${number(normal.refused - repaired)} of GateKeep's came from one fault, since repaired: a site that states its content type twice. With the repair the same requests give ${percent(repaired, normal.total, 2)}, but that needs new data to confirm.`;
  $('accuracy-hard').replaceChildren(rate('Innocent text wrongly refused', handmade.normal.refused, handmade.normal.total), rate('Internal address attacks caught', handmade.ssrf.refused, handmade.ssrf.total));
  $('accuracy-earlier').textContent = `An earlier version of the rules caught ${percent(earlier.holdout.refused, earlier.holdout.total)} of attacks held back from the collection it was improved on, and ${percent(earlier.independent.refused, earlier.independent.total)} from another project's list.`;
}

// Alerts
async function loadAlerts() {
  const levels = { critical: 'Critical', high: 'High', medium: 'Medium' }, time = t => new Date(t).toLocaleString([], { hour12: false });
  const list = await api('alerts');
  $('alert-list').replaceChildren(...list.map(a => el('div', { className: 'row' }, el('div', {}, el('b', { textContent: a.message[0].toUpperCase() + a.message.slice(1) }),
    el('p', { textContent: [a.source === 'all' ? 'Many addresses' : `From ${a.source}`, a.route && `route ${a.route}`, a.mitre && `MITRE ${a.mitre}`, a.simulated && 'simulated', a.count > 1 && `seen ${a.count} times, last ${time(a.last)}`].filter(Boolean).join(', ') })),
    el('span', { className: 'severity ' + a.severity, textContent: levels[a.severity] || a.severity }), el('span', { className: 'tag', textContent: time(a.time) }))));
  if (!list.length) $('alert-list').append(el('p', { className: 'none', textContent: 'No alerts yet. Run an attack on the overview to see one.' }));
}

// Known threats
async function loadThreats() {
  const { total, indicators } = await api('iocs'), kinds = { ip: 'Address', user_agent: 'Tool', path: 'Path' }, day = t => new Date(t).toLocaleDateString();
  $('ioc-count').textContent = total > indicators.length ? `${total.toLocaleString()} active; the newest ${indicators.length} are shown` : `${total} active`;
  $('ioc-list').replaceChildren(...indicators.map(i => {
    const row = el('div', { className: 'row' }, el('div', {}, el('b', { textContent: i.value.replace(/\/(32|128)$/, '') }), el('p', { textContent: `${kinds[i.type]}${i.note ? ' from ' + i.note : ''}. Added by ${i.by}, until ${day(i.expires)}` })), el('span', { className: 'tag', textContent: i.action === 'block' ? 'Refuse and alert' : 'Only alert' }));
    if (rank[me.role] >= 2) row.append(el('button', { className: 'quiet small', textContent: 'Remove', ariaLabel: 'Remove ' + i.value, onclick: attempt(async () => { await api('iocs', { remove: i.value }); notice(`${i.value} is off the list.`); await loadThreats(); }) }));
    return row;
  }));
  if (!total) $('ioc-list').append(el('p', { className: 'none', textContent: 'The list is empty.' }));
}
$('new-ioc').onsubmit = attempt(async event => {
  const r = await api('iocs', { text: $('i-text').value, action: $('i-action').value, note: $('i-note').value.trim(), days: Number($('i-days').value) });
  event.target.reset();
  notice(`${r.added} added.` + (r.skipped ? ` ${r.skipped} skipped. Line ${r.problems[0].line}: ${r.problems[0].reason}.` : ''));
  await loadThreats();
});

// Bans, routes, people and audit
async function loadBans() {
  const bans = await api('bans');
  $('ban-list').replaceChildren(...bans.map(b => {
    const row = el('div', { className: 'row' }, el('div', {}, el('b', { textContent: b.ip }), el('p', { textContent: `${b.reason[0].toUpperCase()}${b.reason.slice(1)}, until ${new Date(b.until).toLocaleTimeString([], { hour12: false })}` })));
    if (rank[me.role] >= 2) row.append(el('button', { className: 'quiet small', textContent: 'Lift ban', onclick: attempt(async () => { await api('bans', { ip: b.ip, remove: true }); notice(`${b.ip} is no longer banned.`); await loadBans(); }) }));
    return row;
  }));
  if (!bans.length) $('ban-list').append(el('p', { className: 'none', textContent: 'Nobody is banned right now.' }));
}
$('ban-form').onsubmit = attempt(async () => { const ip = $('ban-ip').value.trim(); await api('bans', { ip }); $('ban-ip').value = ''; notice(`${ip} is banned for 15 minutes.`); await loadBans(); });
const picker = (label, options, value) => { const s = el('select', { ariaLabel: label }, ...options.map(([v, textContent]) => el('option', { value: v, textContent }))); s.value = value; return s; };
async function loadRoutes() {
  const modes = [['block', 'Block attacks'], ['detect', 'Only record attacks'], ['off', 'No inspection']];
  $('route-list').replaceChildren(...(await api('routes')).map(r => {
    const row = el('div', { className: 'row' }, el('div', {}, el('b', { textContent: r.prefix }), el('p', { textContent: `${r.name}. ${r.auth === 'required' ? 'API key or token required' : 'Open to anyone'}, up to ${r.capacity} requests at once then ${r.refill} per second.` })));
    if (me.role === 'admin') {
      const mode = picker('Firewall mode for ' + r.name, modes, r.mode), limit = el('input', { type: 'number', min: 1, max: 100, required: true, value: r.threshold, ariaLabel: 'Score that blocks a request on ' + r.name, title: 'Score that blocks a request' });
      row.append(el('form', { onsubmit: attempt(async () => { await api('routes/policy', { route: r.name, mode: mode.value, threshold: Number(limit.value) }); notice(`${r.prefix} now uses: ${mode.selectedOptions[0].textContent.toLowerCase()}, limit ${limit.value}.`); await loadRoutes(); }) }, mode, el('label', {}, 'Block at score', limit), el('button', { className: 'quiet', textContent: 'Apply' })));
    } else row.append(el('span', { className: 'tag', textContent: `${modes.find(m => m[0] === r.mode)[1]}, limit ${r.threshold}` }));
    return row;
  }));
}
async function loadPeople() {
  const people = await api('users'), waiting = people.filter(p => !p.approved);
  $('pending-count').hidden = !waiting.length;
  $('pending-count').textContent = waiting.length;
  if ($('people-list').contains(document.activeElement)) return; // do not interrupt a choice
  const roles = [['viewer', 'Viewer'], ['analyst', 'Analyst'], ['admin', 'Admin']];
  const change = (body, message) => attempt(async () => { await api('users', typeof body === 'function' ? body() : body); notice(message); document.activeElement?.blur(); await loadPeople(); });
  $('people-list').replaceChildren(...[...waiting, ...people.filter(p => p.approved)].map(p => {
    const when = p.created ? new Date(p.created).toLocaleDateString() : '';
    const row = el('div', { className: 'row' + (p.approved ? '' : ' waiting') }, el('div', {}, el('b', { textContent: p.name + (p.name === me.user ? ' (you)' : '') }), el('p', { textContent: p.approved ? (p.source === 'signup' ? `Signed up ${when}` : 'Set in the configuration file') : `Asked for access ${when}` })));
    if (p.source !== 'signup') row.append(el('span', { className: 'tag', textContent: roles.find(r => r[0] === p.role)[1] }));
    else {
      const role = picker('Role for ' + p.name, roles, p.role);
      row.append(el('div', { className: 'acts' }, role, el('button', { className: p.approved ? 'quiet' : 'primary', textContent: p.approved ? 'Save role' : 'Approve', onclick: change(() => ({ name: p.name, role: role.value }), p.approved ? `${p.name}'s role is saved.` : `${p.name} can sign in now.`) }),
        el('button', { className: 'quiet', textContent: p.approved ? 'Remove' : 'Decline', onclick: () => { if (confirm(`${p.approved ? 'Remove' : 'Decline'} ${p.name}?`)) change({ name: p.name, remove: true }, `${p.name} is removed.`)(); } })));
    }
    return row;
  }));
}
async function loadAudit() {
  const names = { login: 'signed in', login_failed: 'failed to sign in', signup: 'asked for access', ban: 'banned', unban: 'lifted the ban on', route_policy: 'changed the policy of', user_approve: 'approved', user_role: 'changed the role of', user_remove: 'removed', rule_create: 'added the rule', rule_update: 'changed the rule', rule_delete: 'deleted the rule', config_reload: 'reloaded the', ioc_add: 'added', ioc_remove: 'took off the threat list:' };
  const plain = v => v && Object.entries(v).filter(([k]) => k !== 'ip').map(([k, x]) => `${k} ${k === 'until' ? new Date(x).toLocaleTimeString([], { hour12: false }) : typeof x === 'object' ? 'edited' : x}`).join(', ');
  const list = await api('audit');
  $('audit-list').replaceChildren(...list.reverse().map(a => {
    const who = a.actor === 'system:detector' ? 'GateKeep' : a.actor === 'unknown' ? 'Someone' : a.actor, what = names[a.action] || a.action;
    const sentence = a.action.startsWith('login') ? `${what} from ${a.target}` : a.action === 'signup' ? what : `${what} ${a.target}`;
    return el('div', { className: 'row' }, el('div', {}, el('b', { textContent: who }), ' ' + sentence, el('p', { textContent: a.action === 'user_approve' ? `As ${a.after.role}` : a.before && a.after ? `From ${plain(a.before)} to ${plain(a.after)}` : plain(a.after) || '' })), el('span', { className: 'tag', textContent: new Date(a.time).toLocaleString([], { hour12: false }) }));
  }));
  if (!list.length) $('audit-list').append(el('p', { className: 'none', textContent: 'Nothing recorded yet.' }));
}

// About
all('[data-about]').forEach(b => b.onclick = () => {
  all('[data-about]').forEach(x => x.setAttribute('aria-pressed', x === b));
  for (const part of ['does', 'how']) $('about-' + part).hidden = part !== b.dataset.about;
});
let walk = 0;
all('[data-follow]').forEach(b => b.onclick = async () => {
  const mine = ++walk, last = Number(b.dataset.follow), steps = [...all('#journey li')], attack = last < steps.length;
  steps.forEach(s => { s.className = ''; });
  $('journey-result').textContent = attack ? 'Following a request with a hidden database command…' : 'Following a search for a hoodie…';
  for (const step of steps.slice(0, last)) {
    if (!calm) await new Promise(done => setTimeout(done, 450));
    if (mine !== walk) return; // another one was started
    step.className = attack && step === steps[last - 1] ? 'stopped' : 'passed';
  }
  $('journey-result').textContent = attack ? 'Refused at step 5. Your API never saw it.' : 'Passed every check and reached your API.';
});

setTheme(theme());
api('signup/status').then(s => { if (!s.open) { $('signup-intro').textContent = 'Sign-up is turned off here. Ask an admin for an account.'; all('#signup input,#signup .primary').forEach(e => { e.disabled = true; }); } }).catch(() => {});
api('session').then(enter, () => leave());
