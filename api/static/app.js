/* =========================================================================
   NETTADS - dashboard client v5
   - Live Threat Feed (streaming console)
   - Protocol / Severity / Direction mini-panels
   - Range filter, notifications, SPA, charts (in-palette)
   ========================================================================= */

const MAX_ROWS = 100;
const MAX_FEED = 80;
const INTERNAL_RE = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|fe80:|::1)/i;
const MCAST_RE    = /^(224\.|225\.|226\.|227\.|228\.|229\.|23\d\.|ff02:|.*\.255)$/i;

function themeColors(){
  const g = getComputedStyle(document.documentElement);
  return {
    accent:   g.getPropertyValue('--accent').trim()   || '#c79a4a',
    accent2:  g.getPropertyValue('--accent-2').trim() || '#a37a2a',
    text:     g.getPropertyValue('--text').trim(),
    dim:      g.getPropertyValue('--text-mute').trim(),
    stroke:   g.getPropertyValue('--stroke').trim(),
    live:     g.getPropertyValue('--live').trim(),
    danger:   g.getPropertyValue('--danger').trim(),
    warn:     g.getPropertyValue('--warn').trim(),
    info:     g.getPropertyValue('--info').trim(),
  };
}
function palette(){
  const c = themeColors();
  return [c.accent, c.info, c.live, c.warn, c.danger, c.accent2, '#7a6a52'];
}

/* ---------- Theme ------------------------------------------------------- */
const root = document.documentElement;
const themeBtn = document.getElementById('themeBtn');
function applyTheme(t){
  root.setAttribute('data-theme', t);
  localStorage.setItem('nettads-theme', t);
  if (window.__charts_ready) retintCharts();
}
themeBtn.addEventListener('click', () =>
  applyTheme(root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark')
);
applyTheme(localStorage.getItem('nettads-theme') || 'dark');

/* ---------- Helpers ---------------------------------------------------- */
function fmtTime(iso){ return iso ? iso.slice(11,19) : '—'; }
function chip(text, cls){ return `<span class="chip chip-${cls}"><span class="dot"></span>${text}</span>`; }
function isInternal(ip){ return ip && INTERNAL_RE.test(ip); }
function isMulticast(ip){ return ip && MCAST_RE.test(ip); }

Chart.defaults.font.family = "Inter, sans-serif";
Chart.defaults.font.size = 12;

let currentRange = 60;

/* ---------- Charts ----------------------------------------------------- */
const chartTime = new Chart(document.getElementById('chart_time'), {
  type:'line',
  data:{labels:[], datasets:[{
    label:'alerts/min', data:[],
    borderColor: themeColors().accent,
    backgroundColor: ctx => {
      const {chart} = ctx; const {ctx:c, chartArea} = chart;
      if(!chartArea) return 'rgba(199,154,74,.15)';
      const g = c.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
      g.addColorStop(0, 'rgba(199,154,74,.32)');
      g.addColorStop(1, 'rgba(199,154,74,0)');
      return g;
    },
    borderWidth:2.2, fill:true, tension:.35, pointRadius:0, pointHoverRadius:4,
  }]},
  options:{
    responsive:true, maintainAspectRatio:false,
    plugins:{legend:{display:false}},
    scales:{
      x:{ticks:{color:themeColors().dim, maxRotation:0, autoSkip:true, maxTicksLimit:10}, grid:{display:false}},
      y:{beginAtZero:true, ticks:{color:themeColors().dim, precision:0}, grid:{color:themeColors().stroke}}
    }
  }
});

const chartTypes = new Chart(document.getElementById('chart_types'), {
  type:'doughnut',
  data:{labels:[], datasets:[{data:[], backgroundColor: palette(), borderWidth:0, hoverOffset:6}]},
  options:{responsive:true, maintainAspectRatio:false, cutout:'70%', plugins:{legend:{display:false}}}
});

const chartProto = new Chart(document.getElementById('chart_proto'), {
  type:'bar',
  data:{ labels:['TCP','UDP','ICMP'], datasets:[{
    label:'connections', data:[0,0,0],
    backgroundColor:[themeColors().accent, themeColors().info, themeColors().live],
    borderRadius:6, borderSkipped:false, barThickness:22
  }]},
  options:{
    indexAxis:'y',
    responsive:true, maintainAspectRatio:false,
    plugins:{ legend:{display:false},
      tooltip:{ callbacks:{ label: c => ` ${c.parsed.x} connections` }}},
    scales:{
      x:{beginAtZero:true, ticks:{color:themeColors().dim, precision:0}, grid:{color:themeColors().stroke}},
      y:{ticks:{color:themeColors().text, font:{weight:600}}, grid:{display:false}}
    }
  }
});

const chartSev = new Chart(document.getElementById('chart_sev_spark'), {
  type:'line',
  data:{
    labels: Array.from({length:30}, (_,i)=>i),
    datasets: [
      { label:'Critical', data:new Array(30).fill(0), borderColor: 'rgba(155,42,42,0)',
        backgroundColor:'rgba(155,42,42,.55)', fill:true, tension:.4, pointRadius:0, stack:'s' },
      { label:'Warning',  data:new Array(30).fill(0), borderColor: 'rgba(217,168,66,0)',
        backgroundColor:'rgba(217,168,66,.55)', fill:true, tension:.4, pointRadius:0, stack:'s' },
      { label:'Notice',   data:new Array(30).fill(0), borderColor: 'rgba(106,147,174,0)',
        backgroundColor:'rgba(106,147,174,.55)', fill:true, tension:.4, pointRadius:0, stack:'s' },
    ]
  },
  options:{
    responsive:true, maintainAspectRatio:false,
    plugins:{legend:{display:false}, tooltip:{enabled:false}},
    scales:{x:{display:false, stacked:true}, y:{display:false, stacked:true}}
  }
});

let chartTop, chartTypes2, chartRadar;
function ensureNetworkCharts(){
  if (chartTop) return;
  chartTop = new Chart(document.getElementById('chart_top'), {
    type:'bar',
    data:{labels:[], datasets:[{label:'alerts', data:[], backgroundColor: themeColors().accent}]},
    options:{indexAxis:'y', responsive:true, maintainAspectRatio:false, plugins:{legend:{display:false}},
      scales:{x:{beginAtZero:true, ticks:{color:themeColors().dim, precision:0}, grid:{color:themeColors().stroke}},
              y:{ticks:{color:themeColors().text}, grid:{display:false}}}}
  });
  chartTypes2 = new Chart(document.getElementById('chart_types2'), {
    type:'bar',
    data:{labels:[], datasets:[{label:'count', data:[], backgroundColor: palette()}]},
    options:{responsive:true, maintainAspectRatio:false, plugins:{legend:{display:false}},
      scales:{x:{ticks:{color:themeColors().dim}, grid:{display:false}},
              y:{beginAtZero:true, ticks:{color:themeColors().dim, precision:0}, grid:{color:themeColors().stroke}}}}
  });
}

  const radarEl = document.getElementById('chart_radar');
  if (radarEl && !chartRadar){
    chartRadar = new Chart(radarEl, {
      type:'radar',
      data:{
        labels:['TCP load','UDP load','Critical','Warning','Internal','External'],
        datasets:[{
          label:'Current window (normalised)', data:[0,0,0,0,0,0],
          borderColor: themeColors().accent,
          backgroundColor: 'rgba(199,154,74,.22)',
          pointBackgroundColor: themeColors().accent,
          pointBorderColor: themeColors().accent,
          borderWidth:2
        }]
      },
      options:{
        responsive:true, maintainAspectRatio:false,
        plugins:{legend:{display:false}},
        scales:{ r:{
          angleLines:{color: themeColors().stroke},
          grid:{color: themeColors().stroke},
          pointLabels:{color: themeColors().text, font:{size:12, weight:'600'}},
          ticks:{display:false, beginAtZero:true, max:100}
        }}
      }
    });
  }

window.__charts_ready = true;
function retintCharts(){
  const c = themeColors();
  for (const ch of [chartTime, chartTypes, chartProto, chartSev, chartTop, chartTypes2, chartRadar]){
    if (!ch) continue;
    if (ch.options.scales?.x?.ticks) ch.options.scales.x.ticks.color = c.dim;
    if (ch.options.scales?.y?.ticks) ch.options.scales.y.ticks.color = c.dim;
    if (ch.options.scales?.y?.grid)  ch.options.scales.y.grid.color  = c.stroke;
    if (ch.options.plugins?.legend?.labels) ch.options.plugins.legend.labels.color = c.dim;
  }
  chartTime.data.datasets[0].borderColor = c.accent;
  chartTypes.data.datasets[0].backgroundColor = palette();
  chartProto.data.datasets[0].backgroundColor = palette();
  chartSev.data.datasets[0].backgroundColor = [c.danger, c.warn, c.info];
  if (chartTop)    chartTop.data.datasets[0].backgroundColor = c.accent;
  if (chartTypes2) chartTypes2.data.datasets[0].backgroundColor = palette();
  [chartTime, chartTypes, chartProto, chartSev, chartTop, chartTypes2].forEach(ch => ch?.update('none'));
}
retintCharts();

/* ---------- Row builders ---------------------------------------------- */
function alertRow(a, isNew=false){
  const tr = document.createElement('tr');
  if (isNew) tr.className='new';
  const p = a.rf_attack_prob, ifs = a.iforest_score;
  const sev = p >= .9 ? 'critical' : p >= .7 ? 'warn' : 'info';
  const sevLabel = p >= .9 ? 'Critical' : p >= .7 ? 'Warning' : 'Notice';
  tr.innerHTML = `
    <td>${chip(sevLabel, sev)}</td>
    <td><strong>${a.rf_attack_type || 'anomaly'}</strong><div class="muted">${a.reason ?? ''}</div></td>
    <td class="mono">${a.src_ip ?? ''} → ${a.dst_ip ?? ''}</td>
    <td class="mono">${a.dst_port ?? '-'} / ${a.proto ?? '-'}</td>
    <td>${p   != null ? chip(p.toFixed(2), sev) : '—'}</td>
    <td>${ifs != null ? chip(ifs.toFixed(2), ifs>=.85?'warn':'info') : '—'}</td>
    <td class="mono muted">${fmtTime(a.when_utc)}</td>
    <td><div class="row-actions"><button class="icon-mini" title="Inspect"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg></button></div></td>`;
  return tr;
}
function alertFullRow(a){
  const tr = document.createElement('tr');
  const p = a.rf_attack_prob;
  const sev = p >= .9 ? 'critical' : p >= .7 ? 'warn' : 'info';
  const sevLabel = p >= .9 ? 'Critical' : p >= .7 ? 'Warning' : 'Notice';
  tr.innerHTML = `
    <td>${chip(sevLabel, sev)}</td>
    <td><strong>${a.rf_attack_type || 'anomaly'}</strong></td>
    <td class="mono">${a.src_ip ?? ''} → ${a.dst_ip ?? ''}</td>
    <td class="mono">${a.dst_port ?? '-'} / ${a.proto ?? '-'}</td>
    <td>${p != null ? chip(p.toFixed(2), sev) : '—'}</td>
    <td>${a.iforest_score != null ? chip(a.iforest_score.toFixed(2), a.iforest_score>=.85?'warn':'info') : '—'}</td>
    <td class="muted">${a.reason ?? ''}</td>
    <td class="mono muted">${fmtTime(a.when_utc)}</td>`;
  return tr;
}
function connRow(c){
  const tr = document.createElement('tr');
  const verdict = c.is_alert ? chip('Alert', 'critical') : chip('Benign', 'ok');
  const p = c.rf_attack_prob;
  tr.innerHTML = `
    <td>${verdict}</td>
    <td class="mono">${c.src_ip ?? ''} → ${c.dst_ip ?? ''}</td>
    <td class="mono">${c.dst_port ?? '-'} / ${c.proto ?? '-'}</td>
    <td>${c.service ?? '—'}</td>
    <td class="mono">${c.conn_state ?? '—'}</td>
    <td class="mono">${(c.orig_bytes ?? 0)|0} / ${(c.resp_bytes ?? 0)|0}</td>
    <td>${p != null ? chip(p.toFixed(2), p>=.7?'warn':'ok') : '—'}</td>
    <td class="mono muted">${fmtTime(c.when_utc)}</td>`;
  return tr;
}

/* ---------- Mini-panel data sources (compute from /api/connections) --- */
async function refreshMiniPanels(){
  try{
    const rows = await (await fetch('/api/connections?limit=300')).json();
    const proto = {tcp:0, udp:0, icmp:0};
    const sev   = {crit:0, warn:0, info:0};
    const dir   = {internal:0, external:0, mcast:0};
    // 30-bucket sparkline (last 30 alerts split by severity)
    const spark = { crit:new Array(30).fill(0), warn:new Array(30).fill(0), info:new Array(30).fill(0) };
    let idx = 29;

    rows.forEach(c => {
      const p = (c.proto || '').toLowerCase();
      if (proto[p] != null) proto[p]++;
      const prob = c.rf_attack_prob ?? 0;
      if (c.is_alert){
        let bucket = 'info';
        if      (prob >= .9) bucket = 'crit';
        else if (prob >= .7) bucket = 'warn';
        sev[bucket]++;
        if (idx >= 0){ spark[bucket][idx] += 1; idx--; }
      }
      const d = c.dst_ip, s = c.src_ip;
      if (isMulticast(d))                       dir.mcast++;
      else if (isInternal(d) && isInternal(s))  dir.internal++;
      else                                      dir.external++;
    });

    // Protocol bar
    chartProto.data.datasets[0].data = [proto.tcp, proto.udp, proto.icmp];
    chartProto.update('none');

    // Severity stats
    const totalSev = sev.crit + sev.warn + sev.info || 1;
    document.getElementById('sev_crit').textContent = sev.crit;
    document.getElementById('sev_warn').textContent = sev.warn;
    document.getElementById('sev_info').textContent = sev.info;
    document.getElementById('sev_crit_bar').style.width = (sev.crit/totalSev*100).toFixed(0)+'%';
    document.getElementById('sev_warn_bar').style.width = (sev.warn/totalSev*100).toFixed(0)+'%';
    document.getElementById('sev_info_bar').style.width = (sev.info/totalSev*100).toFixed(0)+'%';
    chartSev.data.datasets[0].data = spark.crit;
    chartSev.data.datasets[1].data = spark.warn;
    chartSev.data.datasets[2].data = spark.info;
    chartSev.update('none');

    // Direction
    const totalDir = dir.internal + dir.external + dir.mcast || 1;
    document.getElementById('dir_internal').textContent = dir.internal;
    document.getElementById('dir_external').textContent = dir.external;
    document.getElementById('dir_mcast').textContent    = dir.mcast;
    document.getElementById('dir_internal_bar').style.width = (dir.internal/totalDir*100).toFixed(0)+'%';
    document.getElementById('dir_external_bar').style.width = (dir.external/totalDir*100).toFixed(0)+'%';
    document.getElementById('dir_mcast_bar').style.width    = (dir.mcast/totalDir*100).toFixed(0)+'%';

    // Radar (Network tab)
    if (chartRadar){
      // Normalise counts so the radar isn't dominated by one bucket
      const vals = [proto.tcp, proto.udp, sev.crit*3, sev.warn*3, dir.internal, dir.external];
      const max  = Math.max(...vals, 1);
      chartRadar.data.datasets[0].data = vals.map(v => Math.round(v/max*100));
      chartRadar.update('none');
    }
  }catch(e){ console.warn('mini refresh', e); }
}

/* ---------- Data loading ---------------------------------------------- */
async function refreshStats(){
  try{
    const s = await (await fetch('/api/stats?range_minutes=' + currentRange)).json();
    document.getElementById('kpi_conn').textContent    = s.total_connections.toLocaleString();
    document.getElementById('kpi_alerts').textContent  = s.total_alerts.toLocaleString();
    document.getElementById('kpi_sources').textContent = (s.top_talkers?.length || 0).toString();
    document.getElementById('trend_conn').textContent  = `${s.alerts_in_range}/${currentRange}m`;
    document.getElementById('trend_alerts').textContent= `+${s.alerts_in_range} in ${currentRange}m`;
    document.getElementById('live_tag').textContent    = (s.top_talkers?.length || 0) + ' sources';

    chartTime.data.labels = s.alerts_per_minute.map(p=>p.minute);
    chartTime.data.datasets[0].data = s.alerts_per_minute.map(p=>p.count);
    chartTime.update('none');

    const labels = s.attack_type_breakdown.map(p=>p.type || 'unknown');
    const values = s.attack_type_breakdown.map(p=>p.count);
    const pal = palette();
    chartTypes.data.labels = labels;
    chartTypes.data.datasets[0].data = values;
    chartTypes.data.datasets[0].backgroundColor = pal;
    chartTypes.update('none');

    const total = values.reduce((a,b)=>a+b,0) || 1;
    document.getElementById('legend_types').innerHTML = labels.map((l,i)=>`
      <li><span class="sw" style="background:${pal[i%pal.length]}"></span>
          <span>${l}</span><span class="count">${((values[i]/total)*100).toFixed(1)}%</span></li>`).join('');

    const conf = Math.min(100, Math.round((s.alerts_in_range / Math.max(1,s.total_connections))*100 + 60));
    document.getElementById('confBar').style.width = conf + '%';
    document.getElementById('confTag').textContent = conf>85 ? 'Excellent' : conf>70 ? 'Good' : 'Fair';

    if (chartTop){
      chartTop.data.labels = s.top_talkers.map(t=>t.src_ip);
      chartTop.data.datasets[0].data = s.top_talkers.map(t=>t.count);
      chartTop.update('none');
      chartTypes2.data.labels = labels;
      chartTypes2.data.datasets[0].data = values;
      chartTypes2.data.datasets[0].backgroundColor = pal;
      chartTypes2.update('none');
    }

    document.getElementById('badgeAlerts').textContent = Math.min(unreadCount, 99);
  }catch(e){ console.error('stats error', e); }
}

async function fillOverviewTable(){
  const rows = await (await fetch('/api/alerts?limit=15')).json();
  const tbody = document.querySelector('#tbl_overview tbody');
  tbody.innerHTML = '';
  rows.forEach(a => tbody.appendChild(alertRow(a)));
}
async function fillAlertsView(){
  const rows = await (await fetch('/api/alerts?limit=200')).json();
  const tbody = document.querySelector('#tbl_alerts tbody');
  tbody.innerHTML = '';
  rows.forEach(a => tbody.appendChild(alertFullRow(a)));
}
async function fillConnectionsView(){
  const rows = await (await fetch('/api/connections?limit=200')).json();
  const tbody = document.querySelector('#tbl_connections tbody');
  tbody.innerHTML = '';
  rows.forEach(c => tbody.appendChild(connRow(c)));
}

/* ---------- Time-range filter ------------------------------------------ */
document.querySelectorAll('.seg').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('.seg').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    currentRange = parseInt(btn.dataset.range, 10) || 60;
    refreshStats();
  });
});

/* ---------- Live threat feed ------------------------------------------ */
const feedEl = document.getElementById('feed');
const feedStatus = document.getElementById('feedStatus');
function feedEmpty(){
  feedEl.innerHTML = `<div class="empty">Waiting for live events… click <strong>Start Monitoring</strong> to begin streaming.</div>`;
}
feedEmpty();
function feedPush(a){
  if (feedEl.querySelector('.empty')) feedEl.innerHTML = '';
  const sev = a.rf_attack_prob >= .9 ? 'crit' : a.rf_attack_prob >= .7 ? 'warn' : 'info';
  const sevLbl = sev === 'crit' ? 'CRITICAL' : sev === 'warn' ? 'WARNING' : 'NOTICE';
  const line = document.createElement('div');
  line.className = 'line';
  line.innerHTML = `
    <span class="ts">${fmtTime(a.when_utc)}</span>
    <span class="sev ${sev}">${sevLbl}</span>
    <span class="ip">${a.src_ip} → ${a.dst_ip}:${a.dst_port}</span>
    <span class="meta">[${a.proto}/${a.conn_state || '-'}] ${a.rf_attack_type || 'anomaly'} · RF=${(a.rf_attack_prob??0).toFixed(2)}</span>`;
  feedEl.prepend(line);
  while (feedEl.children.length > MAX_FEED) feedEl.removeChild(feedEl.lastChild);
}

/* ---------- Notifications dropdown ------------------------------------ */
let unreadCount = 0;
const recentAlerts = [];
function renderNotifications(){
  const list = document.getElementById('notifList');
  if (!recentAlerts.length){
    list.innerHTML = `<div class="notif-empty">No alerts yet. Click <strong>Start Monitoring</strong> to begin.</div>`;
    return;
  }
  list.innerHTML = recentAlerts.slice(0, 8).map(a => {
    const crit = a.rf_attack_prob >= .9 ? 'crit' : '';
    return `<div class="notif-item ${crit}">
      <div class="nd"></div>
      <div>
        <div class="notif-text"><strong>${a.rf_attack_type || 'anomaly'}</strong> ·
          ${a.src_ip} → ${a.dst_ip}:${a.dst_port}</div>
        <div class="notif-time">${fmtTime(a.when_utc)} · ${a.reason || ''}</div>
      </div></div>`;
  }).join('');
}
const notifWrap  = document.getElementById('notifWrap');
const notifBtn   = document.getElementById('notifBtn');
const notifClear = document.getElementById('notifClear');
notifBtn.addEventListener('click', e=>{
  e.stopPropagation();
  notifWrap.classList.toggle('open');
  if (notifWrap.classList.contains('open')){
    unreadCount = 0;
    document.getElementById('badgeAlerts').textContent = '0';
    renderNotifications();
  }
});
document.addEventListener('click', e=>{ if (!notifWrap.contains(e.target)) notifWrap.classList.remove('open'); });
notifClear.addEventListener('click', ()=>{ unreadCount = 0; document.getElementById('badgeAlerts').textContent = '0'; });
(async ()=>{ try{
  const seed = await (await fetch('/api/alerts?limit=8')).json();
  seed.forEach(a => recentAlerts.push(a));
  renderNotifications();
} catch(e){} })();

/* ---------- SPA view switching --------------------------------------- */
const views = document.querySelectorAll('.view');
const navItems = document.querySelectorAll('.nav-item[data-view]');
function showView(name){
  views.forEach(v => v.classList.toggle('active', v.dataset.view === name));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.view === name));
  document.getElementById('crumbPage').textContent = ({
    overview:'Overview', alerts:'Alerts', connections:'Connections',
    network:'Network', models:'Models'
  })[name] || name;
  if (name === 'alerts')      fillAlertsView();
  if (name === 'connections') fillConnectionsView();
  if (name === 'network'){ ensureNetworkCharts(); refreshStats(); }
}
navItems.forEach(n => n.addEventListener('click', e => { e.preventDefault(); showView(n.dataset.view); }));
document.querySelectorAll('[data-goto]').forEach(a =>
  a.addEventListener('click', e => { e.preventDefault(); showView(a.dataset.goto); })
);

/* ---------- WebSocket -------------------------------------------------- */
function openWS(){
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/ws/alerts`);
  const pill = document.getElementById('status');
  const label = pill.querySelector('.status-text');
  ws.onopen  = ()=>{ pill.classList.add('live'); pill.classList.remove('off'); label.textContent = 'Live';
                     feedStatus.classList.add('live'); feedStatus.querySelector('span:last-child').textContent = 'streaming'; };
  ws.onclose = ()=>{ pill.classList.remove('live'); pill.classList.add('off'); label.textContent = 'Reconnecting…';
                     feedStatus.classList.remove('live'); feedStatus.querySelector('span:last-child').textContent = 'paused';
                     setTimeout(openWS, 2000); };
  ws.onmessage = (ev)=>{
    const a = JSON.parse(ev.data);
    feedPush(a);

    const overviewBody = document.querySelector('#tbl_overview tbody');
    overviewBody.prepend(alertRow(a, true));
    while (overviewBody.rows.length > 6) overviewBody.deleteRow(-1);

    const alertsBody = document.querySelector('#tbl_alerts tbody');
    if (alertsBody && alertsBody.rows.length){
      alertsBody.prepend(alertFullRow(a));
      while (alertsBody.rows.length > MAX_ROWS) alertsBody.deleteRow(-1);
    }

    recentAlerts.unshift(a);
    if (recentAlerts.length > 50) recentAlerts.length = 50;
    unreadCount = Math.min(unreadCount + 1, 99);
    document.getElementById('badgeAlerts').textContent = unreadCount;
    renderNotifications();

    refreshStats();
    refreshMiniPanels();
  };
  setInterval(()=>{ try{ ws.readyState===1 && ws.send('ping'); }catch(e){} }, 25000);
}

/* ---------- Pipeline control buttons ---------------------------------- */
const btnStart   = document.getElementById('btnStart');
const btnStop    = document.getElementById('btnStop');
const btnRefresh = document.getElementById('btnRefresh');
async function pipelineStatus(){
  try{
    const s = await (await fetch('/api/pipeline/status')).json();
    const running = s.zeek_running && s.monitor_running;
    btnStart.disabled = running;
    btnStop.disabled  = !running;
    document.getElementById('sensor_tag').textContent = running ? 'Live' : 'Idle';
    if (running){
      const h = Math.floor(s.zeek_uptime_s/3600),
            m = Math.floor((s.zeek_uptime_s%3600)/60),
            sec = s.zeek_uptime_s%60;
      document.getElementById('kpi_uptime').textContent = `${h}h ${m}m ${sec}s`;
    } else {
      document.getElementById('kpi_uptime').textContent = '—';
    }
  }catch(e){ console.warn('pipeline status failed', e); }
}
async function pipelineStart(){
  btnStart.disabled = true;
  try{
    const r = await fetch('/api/pipeline/start', {method:'POST'});
    const j = await r.json();
    if (!j.ok) alert('Could not start pipeline:\n' + (j.error || 'unknown error'));
  }catch(e){ alert('Start failed: ' + e); }
  finally{ await pipelineStatus(); refreshStats(); }
}
async function pipelineStop(){
  btnStop.disabled = true;
  try{ await fetch('/api/pipeline/stop', {method:'POST'}); }
  catch(e){ alert('Stop failed: ' + e); }
  finally{ await pipelineStatus(); }
}
btnStart.addEventListener('click',   pipelineStart);
btnStop.addEventListener('click',    pipelineStop);
btnRefresh.addEventListener('click', () => { refreshStats(); fillOverviewTable(); refreshMiniPanels(); });

/* ---------- Boot ------------------------------------------------------- */
refreshStats();
fillOverviewTable();
refreshMiniPanels();
openWS();
pipelineStatus();
setInterval(refreshStats, 5000);
setInterval(refreshMiniPanels, 7000);
setInterval(pipelineStatus, 4000);