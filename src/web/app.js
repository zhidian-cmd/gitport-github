/* GitPort GitHub 工作台前端: 状态轮询 + 连通性探针 + 日志增量 + 规则/池/设置管理；开关一律由状态对象 S 驱动，不解析按钮文字（双击/慢响应下会串状态）。 */
const $ = id => document.getElementById(id);

/* toast（2026-10-18 补：此前函数定义丢失，toast 调用抛 ReferenceError 被 copyText 的 try/catch 静默吞掉） */
let toastTimer = null;
function toast(msg) {
  const el = $('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}
let logSeq = 0;
let S = { running: false, mitm: false, port: 7810 };

const titles = {
  overview: '概览',
  logs:     '日志',
  download: '下载',
  mirrors:  '镜像',
  settings: '设置',
};

async function copyText(t) {
  if (!t) return;
  // 壳内 window.ipc 由 wry 注入、Rust 直写剪贴板（WebView2 的 clipboard API/execCommand 会权限假成功）；浏览器无 ipc 才走网页 API。
  if (window.ipc) {
    try { window.ipc.postMessage('copy:' + t); toast('已复制'); }
    catch (e) { toast('复制失败'); }
    return;
  }
  let ok = false;
  try { await navigator.clipboard.writeText(t); ok = true; } catch (e) {}
  if (!ok) {
    try {
      const ta = document.createElement('textarea');
      ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.focus(); ta.select();
      ok = document.execCommand('copy'); ta.remove();
    } catch (e) {}
  }
  toast(ok ? '已复制' : '复制失败, 请手动选中复制');
}

/* hash 路由 */
function route() {
  if ((location.hash || '#overview') === '#mirrors') refreshSettings();
  if ((location.hash || '#overview') === '#download') refreshDownload();
  const view = (location.hash || '#overview').slice(1);
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const el = $('view-' + view);
  if (el) el.classList.add('active');
  document.querySelectorAll('.item').forEach(a => a.classList.toggle('active', a.dataset.view === view));
  $('pageTitle').textContent = titles[view] || titles.overview;
}
window.onhashchange = route;

/* ---------- 状态轮询 ---------- */
function badge(id, on, onText, offText) {
  const b = $(id);
  b.textContent = on ? onText : offText;
  b.classList.toggle('on', on);
}
async function refreshStatus() {
  let s;
  try { s = await (await fetch('/api/status')).json(); } catch (e) { return; }
  S = { running: s.running, mitm: s.mitm, port: s.port };

  $('dot').classList.toggle('on', s.running);
  $('footState').textContent = s.running ? '运行中' : '已停止';
  $('footState').style.color = s.running ? 'var(--green)' : '';
  $('footPort').textContent = '127.0.0.1:' + s.port;
  if (s.version) $('footVer').textContent = 'v' + s.version;
  $('addr').textContent = '127.0.0.1:' + s.port;

  badge('bMitm', s.mitm, 'MITM 开', 'MITM 关');
  $('sDomains').textContent = '分流域名 ' + s.domainCount + ' 个';

  $('mitmBtn').className = 'btn ' + (s.mitm ? 'danger' : 'primary');
  $('mitmBtn').textContent = s.mitm ? '关闭' : '开启';

  /* 串发候选总数：概览只留一个数；明细页已删（显示不全且无操作价值） */
  const total = s.poolTotal || 0;
  $('sPoolCount').textContent = total;
  $('sPoolCount').style.color = total ? 'var(--green)' : '';
}

/* ---------- 日志增量 ---------- */
/* 日志行着色：按关键字分级（纯前端，零额外请求） */
function logTone(l) {
  // 顺序即优先级：降级类（冷却/垫底/拦截）先判黄——红先判则黄永远走不到（2026-10-18 实测只看到红绿）。
  if (/冷却|垫底|降权|拦截|假页|退化|注入/.test(l)) return 'warn';
  if (/失败|错误|全灭|超时|拒绝|状态 [45]\d\d/.test(l)) return 'err';
  // 后台动作（建造/换 IP/通道生命周期）：压暗，不与「用通道」这条主线争注意力。
  if (/\[建连\]|\[串发\]|\[会话通道\]/.test(l)) return 'bg';
  if (/via |握手|复用连接|新连接|已解密|成功|已保存/.test(l)) return 'ok';
  return '';
}

/* 只认这一种链接：release-assets 的资产下载地址（/github-production-release-asset/ 后面
   挂一长串 SAS 签名查询串）。命中就把 URL 的中间折掉——头留到「?」为止（域名+完整路径），
   尾留最后一个查询参数；不看字数，不匹配的行一律原样显示。 */
const SIGNED_ASSET =
  /(?:https?:\/\/)?release-assets\.githubusercontent\.com\/github-production-release-asset\/\S+/g;

function foldOne(u) {
  const q = u.indexOf('?');
  if (q < 0) return u;
  const amp = u.lastIndexOf('&');
  if (amp <= q) return u; // 只有一个参数，折了也没变化
  return u.slice(0, q + 1) + '…(省略 ' + (amp - q - 1) + ' 字)…' + u.slice(amp);
}

function foldLine(s) {
  return s.replace(SIGNED_ASSET, foldOne);
}

async function refreshLogs() {
  let d;
  try { d = await (await fetch('/api/logs?after=' + logSeq)).json(); } catch (e) { return; }
  if (d.logs.length) {
    const lines = d.logs.map(x => x[1]);
    const box = $('logsBox');
    const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 4;
    const frag = document.createDocumentFragment();
    for (const l of lines) {
      const row = document.createElement('div');
      row.className = 'lg ' + logTone(l);
      const m = l.match(/^\[(\d\d:\d\d:\d\d)\] ([\s\S]*)$/);
      const ts = document.createElement('span');
      ts.className = 'lt';
      ts.textContent = m ? '[' + m[1] + ']' : '';
      const msg = document.createElement('span');
      msg.className = 'lm';
      const full = m ? m[2] : l;
      // 只折叠行内那种带签名超长查询串的 URL，其余行无论多长都原样显示（不整行截断）。
      const folded = foldLine(full);
      if (folded !== full) {
        msg.dataset.full = full;
        msg.textContent = folded;
        const more = document.createElement('span');
        more.className = 'lg-more';
        more.textContent = '展开';
        more.onclick = () => {
          const open = msg.dataset.open === '1';
          msg.textContent = open ? folded : full;
          more.textContent = open ? '展开' : '收起';
          msg.dataset.open = open ? '' : '1';
        };
        row.append(ts, msg, more);
      } else {
        msg.textContent = full;
        row.append(ts, msg);
      }
      frag.appendChild(row);
    }
    box.appendChild(frag);
    while (box.childElementCount > 400) box.removeChild(box.firstChild);
    if ($('autoScroll').checked && atBottom) box.scrollTop = box.scrollHeight;
  }
  logSeq = d.latest;
}

// 复制全部：折叠行取 dataset.full 的完整文本，未折叠行取 textContent。
function copyAllLogs() {
  const box = $('logsBox');
  const text = Array.from(box.children).map(row => {
    const msg = row.querySelector('.lm');
    if (!msg) return row.textContent;
    const ts = row.querySelector('.lt');
    return (ts ? ts.textContent : '') + (msg.dataset.full || msg.textContent);
  }).join('\n');
  copyText(text);
}

async function clearLogs() {
  try { await fetch('/api/logs/clear', { method: 'POST' }); } catch (e) { return; }
  document.getElementById('logsBox').textContent = '';
}

/* ---------- 开关 ---------- */
async function postJSON(url, body) {
  return (await fetch(url, {method:'POST', headers:{'Content-Type':'application/json','X-GitPort-Request':'1'}, body: JSON.stringify(body || {})})).json();
}

/* ---------- 孤岛下载器 ---------- */
let dlTimer = null;
function fmtBytes(n) {
  if (n < 1024) return n + 'B';
  if (n < 1048576) return (n / 1024).toFixed(1) + 'KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + 'MB';
  return (n / 1073741824).toFixed(2) + 'GB';
}
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function refreshDownload() {
  let s;
  try { s = await (await fetch('/api/download')).json(); } catch (e) { return; }
  const box = $('dlProgress');
  dlButton(s && s.running);
  // 轮询自管：running 即起，非 running 即停——按钮/弹窗/启动各路调用都通用。
  if (!s || !s.running) {
    if (s && (s.stage === '失败' || s.stage === '已取消')) {
      // 规则 B：失败/取消留着不藏——原因可见到下一次下载；终态不再变，停轮询。
      if (box) box.style.display = 'block';
      renderDl(s);
      clearInterval(dlTimer);
      dlTimer = null;
      return;
    }
    // 空闲/完成：消失即成功，面板隐藏、轮询停。
    if (box) box.style.display = 'none';
    clearInterval(dlTimer);
    dlTimer = null;
    return;
  }
  if (box) box.style.display = 'block';
  if (s.url && !$('dlUrl').value) $('dlUrl').value = s.url; // 浏览器转交：地址自动回填
  renderDl(s);
  if (!dlTimer) dlTimer = setInterval(refreshDownload, 250);
}

/* 开始/取消同体按钮：运行中变红色「取消」，其余时候是绿色「开始下载」。 */
function dlButton(running) {
  const b = $('dlStart');
  b.textContent = running ? '取消' : '开始下载';
  b.classList.toggle('danger', running);
  b.classList.toggle('primary', !running);
}

function renderDl(s) {
  $('dlBar').style.width = (s.percent || 0) + '%';
  $('dlPercent').textContent = (s.percent || 0).toFixed(1) + '%';
  $('dlStage').textContent = '状态: ' + (s.stage || '') + (s.error ? ' · ' + s.error : '');
  $('dlSize').textContent = fmtBytes(s.done || 0) + ' / ' + fmtBytes(s.total || 0)
    + (s.speed ? ' · ' + fmtBytes(s.speed) + '/s' : '');
  const chans = s.channels || [];
  $('dlChannels').innerHTML = chans.map(c =>
    '<div class="meta">' + esc(c.label) + ' — ' + fmtBytes(c.done || 0) + (c.alive ? ' · 进行中' : ' · 已停') + '</div>'
  ).join('');
}
// 选择保存文件夹：后端弹系统目录选择框，回填绝对路径。
$('dlPick').onclick = async () => {
  const msg = $('dlMsg');
  msg.textContent = '选择中…';
  try {
    const r = await postJSON('/api/download/pick-folder', {});
    if (r.ok && r.path) { $('dlPath').value = r.path; msg.textContent = ''; }
    else if (r.canceled) msg.textContent = '';
    else msg.textContent = '选择失败';
  } catch (e) { msg.textContent = '选择失败: ' + e; }
};

$('dlStart').onclick = async () => {
  // 运行中同一颗按钮 = 取消。
  if ($('dlStart').classList.contains('danger')) {
    try { await postJSON('/api/download/cancel', {}); } catch (e) {}
    refreshDownload();
    return;
  }
  const url = $('dlUrl').value.trim();
  const path = $('dlPath').value.trim();
  const thr = parseInt($('dlThreads') && $('dlThreads').value, 10);
  const msg = $('dlMsg');
  if (!url || !path) { msg.textContent = '请填写 URL 和保存文件夹'; return; }
  msg.textContent = '启动中…';
  const body = {url, path};
  if (thr > 0) body.threads = thr; // 留空 = 自动，不覆盖已存值
  let r;
  try { r = await postJSON('/api/download', body); } catch (e) { msg.textContent = '请求失败: ' + e; return; }
  if (!r.ok) { msg.textContent = '失败: ' + (r.error || ''); return; }
  msg.textContent = '已启动';
  refreshDownload(); // 轮询自管：running 即起，非 running 即停
};

/* URL 框悬停 ×：一键清空并聚焦，方便贴下一条。 */
$('dlUrlClear').onclick = () => { $('dlUrl').value = ''; $('dlUrl').focus(); };

/* 线程数下拉（8/16/32，禁手输）：选中即保存；旧档缺值或不在档位上落成 16。 */
{
  const sel = $('dlThreads');
  for (const v of [8, 16, 32]) sel.add(new Option(String(v), String(v)));
  sel.onchange = async () => {
    const threads = parseInt(sel.value, 10) || 16;
    try { await postJSON('/api/settings/downloadThreads', {threads}); }
    catch (e) { toast('线程数保存失败: ' + e); }
  };
}

async function toggleMitm(on) {
  const r = await postJSON('/api/mitm', {on});
  if (!r.ok) alert('操作失败: ' + (r.error || ''));
  else toast(on ? 'MITM 已开启, 重启浏览器后生效' : 'MITM 已关闭');
  refreshStatus();
}
$('mitmBtn').onclick = () => toggleMitm(!S.mitm);

// poolRefresh 已移除: 串发模式按 routes.json 演化, 无换血刷新

/* ---------- 设置页 ---------- */
function applySettings(s) {
  $('swAutostart').checked = s.autostart;
  $('swTray').checked = s.closeToTray;
  $('swGh').checked = s.githubPAC !== false; // 旧版无此键时维持缺省(开)
  if ($('swDlPopup')) $('swDlPopup').checked = s.downloadPopup !== false; // 旧版无此键时维持缺省(开)
  if ($('swDlHide')) $('swDlHide').checked = s.downloadDoneHideWindow === true;
}
function applyMirrors(s) {
  MIRRORS = (s.workerMirrors || []).map(w => ({url: w.url, on: !!w.on, invalid: !!w.invalid}));
  // 下载区回填上次的保存目录与线程数。
  if ($('dlPath') && s.downloadPath) $('dlPath').value = s.downloadPath;
  if ($('dlThreads')) {
    const allowed = ['8', '16', '32'];
    if (allowed.includes(String(s.downloadThreads))) {
      $('dlThreads').value = String(s.downloadThreads);
    } else {
      // 旧档 0(自动) 或档位外的值：落成 16 并存盘，一次性迁移。
      $('dlThreads').value = '16';
      postJSON('/api/settings/downloadThreads', {threads: 16});
    }
  }
  renderMirrors();
}
/* 一次 /api/settings 喂两边：开关回显 + 镜像列表（启动与切页都不再拉两次） */
async function refreshSettings() {
  let s;
  try { s = await (await fetch('/api/settings')).json(); } catch (e) { return; }
  applySettings(s);
  applyMirrors(s);
}
/* 开关乐观翻转：失败只回滚本开关，不再整页重拉 */
async function setSetting(path, on, el) {
  const r = await postJSON(path, {on});
  if (!r.ok) { el.checked = !on; alert('设置失败: ' + (r.error || '')); }
}
$('swAutostart').onchange = e => setSetting('/api/settings/autostart', e.target.checked, e.target);
$('swTray').onchange = e => setSetting('/api/settings/closeToTray', e.target.checked, e.target);
$('swGh').onchange = e => setSetting('/api/settings/githubPAC', e.target.checked, e.target);
if ($('swDlPopup')) $('swDlPopup').onchange = e => setSetting('/api/settings/downloadPopup', e.target.checked, e.target);
if ($('swDlHide')) $('swDlHide').onchange = e => setSetting('/api/settings/downloadDoneHide', e.target.checked, e.target);

/* ---------- 自定义镜像注册表 ----------
   settings.json 永久记录全部网址（点垃圾桶才彻底消失）；
   启动/关闭只增删 routes.json 镜像链成员，注册表不受影响。 */
let MIRRORS = [];
const TRASH_SVG = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14M10 11v6M14 11v6"/></svg>';

function renderMirrors() {
  $('mirrorRows').innerHTML = MIRRORS.length
    ? MIRRORS.map((m, i) => mirrorRow(m, i)).join('')
    : '<div>暂无镜像</div>';
}

function mirrorRow(m, i) {
  const toggle = m.on ? '关闭' : '启动';
  const cls = m.on ? 'btn sm' : 'btn sm primary';
  // 用法试探没过：标红且不进链。地址本身可能没问题（镜像挂了/用法不在已知家族里），
  // 所以留着让用户改或删，不替他清掉。
  return '<div class="mirror-row">' +
    '<input type="text" class="text-input' + (m.invalid ? ' invalid' : '') + '" value="' + esc(m.url) + '" data-idx="' + i + '" placeholder="https://your-worker.example.com" spellcheck="false" autocomplete="off"' +
    (m.invalid ? ' title="不可用"' : '') + '>' +
    '<button class="' + cls + '" data-act="toggle" data-idx="' + i + '">' + toggle + '</button>' +
    '<button class="icon-btn" data-act="del" data-idx="' + i + '" title="删除">' + TRASH_SVG + '</button>' +
    '</div>';
}

async function commitMirrors(opts = {}) {
  // 合并模式(启停/编辑/删除)：先拉最新清单把服务端新增条目并入本地（防旧页面覆盖新收编条目、双窗口下别家新增也保得住）；drop=本次被删 URL，合并时跳过防刚删的被补回。
  const { merge = true, drop = null } = opts;
  if (merge) {
    try {
      const s = await (await fetch('/api/settings')).json();
      for (const l of (s.workerMirrors || [])) {
        if (drop && l.url === drop) continue;
        if (!MIRRORS.some(m => m.url === l.url)) MIRRORS.push({url: l.url, on: !!l.on});
      }
    } catch (e) { /* 拉取失败按本地状态提交 */ }
  }
  const mirrors = MIRRORS.filter(m => m.url).map(m => ({url: m.url, on: !!m.on}));
  let r;
  try { r = await postJSON('/api/settings/workerMirrors', {mirrors}); }
  catch (e) { alert('保存失败: ' + e); return; }
  if (!r.ok) { alert('保存失败: ' + (r.error || '')); }
  MIRRORS = (r.workerMirrors || []).map(w => ({url: w.url, on: !!w.on, invalid: !!w.invalid}));
  renderMirrors();
}

$('mirrorAdd').onclick = () => {
  MIRRORS.push({url: '', on: false});
  renderMirrors();
  const inputs = $('mirrorRows').querySelectorAll('input[data-idx]');
  if (inputs.length) inputs[inputs.length - 1].focus();
};

$('mirrorRows').addEventListener('click', async e => {
  const btn = e.target.closest('button[data-act]');
  if (!btn) return;
  const idx = +btn.dataset.idx;
  const row = MIRRORS[idx];
  if (!row) return;
  if (btn.dataset.act === 'toggle') {
    const input = $('mirrorRows').querySelector('input[data-idx="' + idx + '"]');
    const url = (input ? input.value : row.url).trim();
    if (!url) { toast('请先填入镜像地址'); return; }
    row.url = url;
    row.on = !row.on;
    await commitMirrors();
  } else if (btn.dataset.act === 'del') {
    const url = row.url;
    MIRRORS.splice(idx, 1);
    await commitMirrors({ merge: true, drop: url });
    toast('已彻底删除');
  }
});

$('mirrorRows').addEventListener('input', e => {
  // 只认文本框: trust checkbox 同样带 data-idx, 但没有 url 语义
  if (e.target.matches('input[type="text"][data-idx]')) {
    const idx = +e.target.dataset.idx;
    if (MIRRORS[idx]) MIRRORS[idx].url = e.target.value;
  }
});

/* ---------- IP 串发测速 ---------- */
// 点击 → 通道池驱动搭建机器人在全部 IP 上串发建通道（TCP+TLS，建完即断）→ 建连耗时写排序基线（routes.json）+ 清空游标（settings.json）→ 结果回显。
// 串发顺序此后由「latency 升序 + 同 IP 互避防串」接管，游标由运行时成功驻留自然重建。
async function runProbe(btn) {
  const box = $('probeResult');
  btn.disabled = true;
  box.style.display = 'block';
  try {
    const r = await fetch('/api/probe', {method: 'POST', headers: {'Content-Type': 'application/json','X-GitPort-Request':'1'}, body: '{}'});
    const text = await r.text();
    box.textContent = text;
    toast('IP 测速已在后台开始');
    refreshLogs();
    // 后台任务完成前轮询状态；完成后把测速报告（逐 IP 延迟 + 汇总）回显出来
    const timer = setInterval(async () => {
      try {
        const st = await (await fetch('/api/probe')).json();
        if (st.running) { box.textContent = '测速中…'; return; }
        clearInterval(timer);
        box.textContent = st.report || 'IP 测速完成';
        toast('IP 测速完成');
        refreshLogs();
      } catch (e) { /* 网络抖动继续轮询 */ }
    }, 1500);
  } catch (e) {
    box.textContent = '测速启动失败: ' + e;
  }
  btn.disabled = false; // 测速已后台化，按钮立即恢复（防重入在服务端）
}
$('probeBtn').onclick = () => runProbe($('probeBtn'));

/* ---------- 启动 ---------- */
route(); refreshStatus(); refreshLogs(); refreshSettings(); refreshDownload();
// 页面在后台(挂托盘/切走)时完全停轮询 —— 后台零请求
setInterval(() => { if (!document.hidden) refreshStatus(); }, 2000);
setInterval(() => { if (!document.hidden) refreshLogs(); }, 2000);
