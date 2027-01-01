'use strict';
// Only UI convenience; every operation remains server-validated.

// ─── 1. Theme (auto / light / dark, localStorage, strict-CSP safe) ───
{
  const KEY = 'chezhi-cloud-theme';
  const root = document.documentElement;
  const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const read = () => {
    try {
      const v = localStorage.getItem(KEY);
      return v === 'light' || v === 'dark' || v === 'auto' ? v : 'auto';
    } catch (_) { return 'auto'; }
  };
  const write = (v) => { try { localStorage.setItem(KEY, v); } catch (_) {} };
  const labelMap = { auto: '跟随系统', light: '浅色', dark: '深色' };
  const iconMap = { auto: '◐', light: '☀', dark: '☾' };
  const buttons = Array.from(document.querySelectorAll('[data-theme-toggle]'));
  const choices = Array.from(document.querySelectorAll('[data-theme-set]'));

  const apply = (mode) => {
    const effective = mode === 'auto' ? (media && media.matches ? 'dark' : 'light') : mode;
    root.dataset.themeMode = mode;
    root.dataset.theme = effective;
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', effective === 'dark' ? '#000000' : '#F5F5F7');
    buttons.forEach(btn => {
      const icon = btn.querySelector('[data-theme-icon]');
      const lbl = btn.querySelector('[data-theme-label]');
      if (icon) icon.textContent = iconMap[mode];
      if (lbl) lbl.textContent = labelMap[mode];
      btn.setAttribute('aria-label', '切换主题，当前：' + labelMap[mode]);
      btn.title = '切换主题（当前：' + labelMap[mode] + '）';
    });
    choices.forEach(c => c.setAttribute('aria-pressed', String(c.dataset.themeSet === mode)));
  };

  const reducedMotion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  const resolveEffective = (mode) => mode === 'auto' ? (media && media.matches ? 'dark' : 'light') : mode;
  const getOrigin = (e, fallbackEl) => {
    if (e && e.detail !== 0 && Number.isFinite(e.clientX) && Number.isFinite(e.clientY)) {
      return { x: e.clientX, y: e.clientY };
    }
    const rect = fallbackEl && fallbackEl.getBoundingClientRect ? fallbackEl.getBoundingClientRect() : null;
    if (rect && rect.width && rect.height) {
      return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    }
    return { x: window.innerWidth / 2, y: window.innerHeight / 2 };
  };
  const switchTheme = (nextMode, e, fallbackEl) => {
    const prevEffective = root.dataset.theme;
    const nextEffective = resolveEffective(nextMode);
    current = nextMode;
    const commit = () => { write(nextMode); apply(nextMode); };
    if (
      prevEffective === nextEffective ||
      typeof document.startViewTransition !== 'function' ||
      (reducedMotion && reducedMotion.matches)
    ) {
      commit();
      return;
    }
    const { x, y } = getOrigin(e, fallbackEl);
    const endRadius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y)
    );
    root.dataset.themeSwitching = 'yes';
    let transition;
    try {
      transition = document.startViewTransition(commit);
    } catch (_) {
      delete root.dataset.themeSwitching;
      commit();
      return;
    }
    transition.ready.then(() => {
      try {
        document.documentElement.animate(
          {
            clipPath: [
              `circle(0px at ${x}px ${y}px)`,
              `circle(${endRadius}px at ${x}px ${y}px)`
            ]
          },
          {
            duration: 480,
            easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
            pseudoElement: '::view-transition-new(root)'
          }
        );
      } catch (_) {}
    }).catch(() => {});
    transition.finished.finally(() => {
      delete root.dataset.themeSwitching;
    }).catch(() => {});
  };

  let current = read();
  apply(current);
  if (media) {
    const onChange = () => { if (current === 'auto') apply('auto'); };
    if (media.addEventListener) media.addEventListener('change', onChange);
    else if (media.addListener) media.addListener(onChange);
  }
  const order = ['auto', 'light', 'dark'];
  buttons.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const next = order[(order.indexOf(current) + 1) % order.length];
      switchTheme(next, e, btn);
    });
  });
  choices.forEach(c => {
    c.addEventListener('click', (e) => {
      const next = c.dataset.themeSet;
      if (!order.includes(next)) return;
      const pal = document.getElementById('command-palette');
      if (pal && pal.open) pal.close();
      switchTheme(next, e, buttons[0] || c);
    });
  });
}

// ─── 1b. Collapsible Desktop Sidebar (56px icon rail, localStorage) ───
{
  const KEY = 'chezhi-cloud-sidebar';
  const root = document.documentElement;
  const toggle = document.getElementById('sidebar-toggle');
  const read = () => {
    try { return localStorage.getItem(KEY) === 'collapsed' ? 'collapsed' : 'expanded'; }
    catch (_) { return 'expanded'; }
  };
  const write = (v) => { try { localStorage.setItem(KEY, v); } catch (_) {} };
  const apply = (state) => {
    const collapsed = state === 'collapsed';
    root.dataset.sidebar = collapsed ? 'collapsed' : 'expanded';
    if (toggle) {
      const label = collapsed ? '展开侧边栏' : '收起侧边栏';
      toggle.setAttribute('aria-expanded', String(!collapsed));
      toggle.setAttribute('aria-label', label);
      toggle.title = label;
    }
  };
  let current = read();
  apply(current);
  if (toggle) {
    toggle.addEventListener('click', () => {
      current = current === 'collapsed' ? 'expanded' : 'collapsed';
      write(current);
      apply(current);
    });
  }
}

// ─── 2. Command Palette (⌘K / Ctrl K) + platform shortcut & `/` search ───
{
  const plat = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '');
  const isApple = /Mac|iPhone|iPad|iPod/i.test(plat);
  document.querySelectorAll('.cmd-trigger kbd').forEach(el => {
    el.textContent = isApple ? '⌘K' : 'Ctrl K';
  });
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
    const tag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
    if (['input', 'textarea', 'select'].includes(tag) || document.activeElement?.isContentEditable) return;
    if (document.querySelector('dialog[open]')) return;
    const search = document.getElementById('q') || document.getElementById('oq');
    if (search) { e.preventDefault(); search.focus(); search.select(); }
  });
  const palette = document.getElementById('command-palette');
  const input = document.getElementById('command-search');
  const list = document.getElementById('command-list');
  const triggers = Array.from(document.querySelectorAll('[data-open-command]'));
  const closeBtn = document.getElementById('command-close');
  if (palette && input && list && typeof palette.showModal === 'function') {
    const items = Array.from(list.querySelectorAll('.cmd-item'));
    let activeIdx = 0;
    let lastTrigger = null;

    const visibleItems = () => items.filter(el => !el.hidden);
    const syncActive = () => {
      const vis = visibleItems();
      if (!vis.length) { activeIdx = -1; return; }
      activeIdx = Math.max(0, Math.min(activeIdx, vis.length - 1));
      items.forEach(el => el.dataset.active = 'no');
      vis[activeIdx].dataset.active = 'yes';
      vis[activeIdx].scrollIntoView({ block: 'nearest' });
    };
    const filter = () => {
      const q = input.value.trim().toLowerCase();
      let any = false;
      items.forEach(el => {
        const hay = ((el.dataset.keywords || '') + ' ' + el.textContent).toLowerCase();
        const show = !q || hay.includes(q);
        el.hidden = !show;
        if (show) any = true;
      });
      const empty = document.getElementById('command-empty');
      if (empty) empty.hidden = any;
      activeIdx = 0;
      syncActive();
    };
    const open = (trigger) => {
      if (palette.open) return;
      lastTrigger = trigger || document.activeElement;
      input.value = '';
      filter();
      palette.showModal();
      input.focus();
    };
    triggers.forEach(btn => btn.addEventListener('click', () => open(btn)));
    if (closeBtn) closeBtn.addEventListener('click', () => palette.close());
    palette.addEventListener('click', e => { if (e.target === palette) palette.close(); });
    palette.addEventListener('close', () => {
      const target = lastTrigger;
      lastTrigger = null;
      if (target && typeof target.focus === 'function') target.focus();
    });
    input.addEventListener('input', filter);
    input.addEventListener('keydown', e => {
      const vis = visibleItems();
      if (e.key === 'Escape') {
        e.preventDefault(); palette.close();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault(); activeIdx = vis.length ? (activeIdx + 1) % vis.length : -1; syncActive();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault(); activeIdx = vis.length ? (activeIdx - 1 + vis.length) % vis.length : -1; syncActive();
      } else if (e.key === 'Enter' && activeIdx >= 0 && vis[activeIdx]) {
        e.preventDefault(); vis[activeIdx].click();
      }
    });
    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (palette.open) palette.close(); else open(triggers[0]);
      }
    });
  }
}

// ─── 3. Issue form: preset / days / price / live ticket preview ───
const preset = document.getElementById('preset');
const days = document.getElementById('days');
const price = document.getElementById('amount');
const quantity = document.getElementById('quantity');
const total = document.getElementById('amount-total');
const saleRef = document.getElementById('sale_ref');
const channelSelect = document.getElementById('channel');

if (preset && days) {
  const daysField = document.getElementById('days-field');
  const sync = () => {
    const isCustom = preset.value === 'custom';
    days.disabled = !isCustom;
    if (daysField) daysField.hidden = !isCustom;
  };
  preset.addEventListener('change', sync); sync();
}

const syncTicket = () => {
  const tkPlan = document.getElementById('ticket-plan');
  const tkDays = document.getElementById('ticket-days');
  const tkQty = document.getElementById('ticket-qty');
  const tkChannel = document.getElementById('ticket-channel');
  const tkRef = document.getElementById('ticket-ref');
  const tkBytes = document.getElementById('ticket-ref-bytes');
  const tkUnit = document.getElementById('ticket-unit');
  const tkTotal = document.getElementById('ticket-total');
  const tkState = document.getElementById('ticket-state');
  const counter = document.getElementById('sale-ref-counter');

  let byteLen = 0;
  if (saleRef && typeof TextEncoder === 'function') {
    byteLen = new TextEncoder().encode(saleRef.value.trim()).length;
  } else if (saleRef) {
    byteLen = saleRef.value.trim().length;
  }
  if (counter) {
    counter.textContent = byteLen + ' / 80 字节';
    counter.dataset.over = byteLen > 80 ? 'yes' : 'no';
  }
  if (!tkTotal) return;

  if (tkPlan && preset) {
    tkPlan.textContent = preset.selectedOptions[0] ? preset.selectedOptions[0].textContent : '—';
  }
  if (tkDays && preset && days) {
    const d = preset.value === 'custom' ? Number(days.value) : Number(preset.value);
    tkDays.textContent = !Number.isFinite(d) || d < 0 ? '—' : (d === 0 ? '不限期（永久）' : d + ' 天');
  }
  if (tkQty && quantity) {
    const n = Number(quantity.value);
    tkQty.textContent = Number.isInteger(n) && n >= 1 && n <= 100 ? n + ' 张' : '—';
  }
  if (tkChannel && channelSelect) {
    const opt = channelSelect.selectedOptions[0];
    tkChannel.textContent = opt && opt.value ? opt.textContent : '待选择';
  }
  if (tkRef && saleRef) {
    const v = saleRef.value.trim();
    tkRef.textContent = v || '待填写订单编号';
    tkRef.classList.toggle('muted', !v);
  }
  if (tkBytes) tkBytes.textContent = byteLen + ' / 80 字节';
  if (tkUnit && price) {
    const m = price.value.match(/^(\d+)(?:\.(\d{1,2}))?$/);
    tkUnit.textContent = m && Number(price.value) <= 1000000 ? '¥' + m[1] + '.' + (m[2] || '').padEnd(2, '0') : '—';
  }
  if (total) tkTotal.textContent = total.textContent;
  const revRef = document.getElementById('review-ref');
  const revQty = document.getElementById('review-qty');
  const revTot = document.getElementById('review-total');
  if (revRef && saleRef) revRef.textContent = saleRef.value.trim() || '待填';
  if (revQty && tkQty) revQty.textContent = tkQty.textContent;
  if (revTot && total) revTot.textContent = total.textContent;
  if (tkState) {
    const ready = Boolean(saleRef && saleRef.value.trim() && byteLen <= 80 && channelSelect && channelSelect.value && total && total.textContent !== '—');
    tkState.textContent = ready ? '待二次确认' : '草稿预览';
    tkState.className = ready ? 'pill 已激活' : 'pill';
  }
};

if (price && quantity && total) {
  const update = () => {
    const m = price.value.match(/^(\d+)(?:\.(\d{1,2}))?$/);
    const n = Number(quantity.value);
    if (!m || !Number.isInteger(n) || n < 1 || n > 100 || Number(m[1]) > 1000000 || Number(price.value) > 1000000) {
      total.textContent = '—';
    } else {
      const cents = (Number(m[1]) * 100 + Number((m[2] || '').padEnd(2, '0'))) * n;
      total.textContent = '¥' + Math.floor(cents / 100) + '.' + String(cents % 100).padStart(2, '0');
    }
    syncTicket();
  };
  price.addEventListener('input', update);
  quantity.addEventListener('input', update);
  if (preset) preset.addEventListener('change', syncTicket);
  if (days) days.addEventListener('input', syncTicket);
  if (channelSelect) channelSelect.addEventListener('change', syncTicket);
  if (saleRef) saleRef.addEventListener('input', syncTicket);
  update();
}

if (saleRef && typeof TextEncoder === 'function') {
  const encoder = new TextEncoder();
  const validate = () => {
    saleRef.setCustomValidity(encoder.encode(saleRef.value.trim()).length > 80 ? '订单编号最多 80 个 UTF-8 字节，请缩短。' : '');
    syncTicket();
  };
  saleRef.addEventListener('input', validate);
  validate();
}

// Apply a reference price when changing a preset; the operator may override it.
if (preset && price) {
  const suggest = () => {
    if (preset.value !== 'custom') {
      const p = preset.selectedOptions[0]?.dataset.price;
      price.value = p || '0.00';
      price.dispatchEvent(new Event('input'));
    }
  };
  preset.addEventListener('change', suggest);
  if (preset.dataset.retained !== 'yes') suggest();
}

// ─── 4. Copy issued keys ───
const result = document.querySelector('#issue-result textarea');
const copy = document.getElementById('copy-keys');
const feedback = document.getElementById('copy-feedback');
if (copy && result && feedback) {
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(result.value.trim()); feedback.textContent = '已复制'; }
    catch (_) { result.focus(); result.select(); feedback.textContent = '已选中，请按 Ctrl+C 复制'; }
  });
}

// ─── 5. Batch selection on cards view ───
const all = document.getElementById('select-all');
const items = Array.from(document.querySelectorAll('input[name="ids"][form="batch"]'));
const count = document.getElementById('selected-count');
if (all && count) {
  const batch = document.getElementById('batch');
  const clear = document.getElementById('clear-selection');
  const selectBound = document.getElementById('select-bound');
  const bound = items.filter(x => x.dataset.canUnbind === 'yes');
  const buttons = Array.from(batch.querySelectorAll('button[name="action"]'));
  const confirmation = batch.querySelector('[name="confirm_batch"]');
  const sync = (selectionChanged = false) => {
    const n = items.filter(x => x.checked).length;
    const ineligible = n - bound.filter(x => x.checked).length;
    count.textContent = '已选 ' + n + ' 项' + (ineligible ? '（' + ineligible + ' 项未绑定，不可解绑）' : '');
    all.checked = items.length > 0 && n === items.length;
    all.indeterminate = n > 0 && n < items.length;
    all.disabled = items.length === 0;
    if (selectionChanged && confirmation) confirmation.checked = false;
    items.forEach(x => { const row = x.closest('tr'); if (row) row.dataset.selected = x.checked ? 'yes' : 'no'; });
    buttons.forEach(b => { b.disabled = n === 0 || (b.value === 'batch-unbind' && ineligible > 0); });
    if (clear) { clear.hidden = n === 0; clear.disabled = n === 0; }
  };
  all.addEventListener('change', () => { items.forEach(x => x.checked = all.checked); sync(true); });
  items.forEach(x => x.addEventListener('change', () => sync(true)));
  if (selectBound && bound.length) {
    selectBound.hidden = false;
    selectBound.addEventListener('click', () => { items.forEach(x => x.checked = x.dataset.canUnbind === 'yes'); sync(true); });
  }
  if (clear) clear.addEventListener('click', () => { items.forEach(x => x.checked = false); sync(true); all.focus(); });
  sync();
}

// ─── 6. Overview: trend bars + smooth SVG area chart ───
document.querySelectorAll('.trend-bar').forEach(el => {
  const n = Number(el.dataset.height);
  if (Number.isFinite(n) && n >= 0 && n <= 100) el.style.height = n + '%';
});

document.querySelectorAll('[data-trend-chart]').forEach(container => {
  const dayEls = Array.from(container.querySelectorAll('.trend-day'));
  if (dayEls.length < 2) return;
  const points = dayEls.map(el => ({
    label: (el.querySelector('span')?.textContent || '').trim(),
    value: Number((el.querySelector('strong')?.textContent || '0').trim()) || 0
  }));
  const maxVal = Math.max(1, ...points.map(p => p.value));
  const ns = 'http://www.w3.org/2000/svg';
  const W = 560, H = 176, padL = 26, padR = 26, padT = 24, padB = 30;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const coords = points.map((p, i) => ({
    x: padL + (i / (points.length - 1)) * plotW,
    y: padT + plotH - (p.value / maxVal) * plotH,
    label: p.label,
    value: p.value
  }));

  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('class', 'trend-svg');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', '近七日发卡数量平滑趋势图');

  const defs = document.createElementNS(ns, 'defs');
  const grad = document.createElementNS(ns, 'linearGradient');
  grad.setAttribute('id', 'cz-trend-grad');
  grad.setAttribute('x1', '0'); grad.setAttribute('y1', '0');
  grad.setAttribute('x2', '0'); grad.setAttribute('y2', '1');
  const s1 = document.createElementNS(ns, 'stop');
  s1.setAttribute('offset', '0%'); s1.setAttribute('stop-color', 'var(--blue)'); s1.setAttribute('stop-opacity', '0.28');
  const s2 = document.createElementNS(ns, 'stop');
  s2.setAttribute('offset', '100%'); s2.setAttribute('stop-color', 'var(--blue)'); s2.setAttribute('stop-opacity', '0.01');
  grad.append(s1, s2); defs.appendChild(grad); svg.appendChild(defs);

  // Grid lines
  for (let g = 0; g <= 2; g++) {
    const gy = padT + (g / 2) * plotH;
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', padL); line.setAttribute('x2', W - padR);
    line.setAttribute('y1', gy); line.setAttribute('y2', gy);
    line.setAttribute('stroke', 'var(--line)');
    line.setAttribute('stroke-dasharray', g === 2 ? 'none' : '3 4');
    svg.appendChild(line);
  }

  // Smooth cubic path
  let lineD = `M ${coords[0].x} ${coords[0].y}`;
  for (let i = 1; i < coords.length; i++) {
    const prev = coords[i - 1], curr = coords[i];
    const cx = (prev.x + curr.x) / 2;
    lineD += ` C ${cx} ${prev.y}, ${cx} ${curr.y}, ${curr.x} ${curr.y}`;
  }
  const areaD = `${lineD} L ${coords[coords.length - 1].x} ${padT + plotH} L ${coords[0].x} ${padT + plotH} Z`;

  const area = document.createElementNS(ns, 'path');
  area.setAttribute('d', areaD); area.setAttribute('fill', 'url(#cz-trend-grad)');
  svg.appendChild(area);

  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', lineD); path.setAttribute('fill', 'none');
  path.setAttribute('stroke', 'var(--blue)'); path.setAttribute('stroke-width', '2.5');
  path.setAttribute('stroke-linecap', 'round'); path.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(path);

  coords.forEach(c => {
    const dot = document.createElementNS(ns, 'circle');
    dot.setAttribute('cx', c.x); dot.setAttribute('cy', c.y); dot.setAttribute('r', '4');
    dot.setAttribute('fill', 'var(--surface-solid)');
    dot.setAttribute('stroke', 'var(--blue)'); dot.setAttribute('stroke-width', '2.2');
    svg.appendChild(dot);

    const val = document.createElementNS(ns, 'text');
    val.setAttribute('x', c.x); val.setAttribute('y', Math.max(12, c.y - 10));
    val.setAttribute('text-anchor', 'middle'); val.setAttribute('class', 'trend-svg-val');
    val.textContent = String(c.value);
    svg.appendChild(val);

    const lbl = document.createElementNS(ns, 'text');
    lbl.setAttribute('x', c.x); lbl.setAttribute('y', H - 8);
    lbl.setAttribute('text-anchor', 'middle'); lbl.setAttribute('class', 'trend-svg-label');
    lbl.textContent = c.label;
    svg.appendChild(lbl);
  });

  const mount = container.querySelector('[data-trend-svg-mount]');
  if (mount) {
    mount.textContent = '';
    mount.appendChild(svg);
    container.dataset.chartEnhanced = 'yes';
  }
});

// ─── 7. Horizontal segmented distribution bar (and legacy ring compat) ───
document.querySelectorAll('[data-status-bar]').forEach(bar => {
  const total = Number(bar.dataset.total);
  const keys = ['active', 'unused', 'unbound', 'expired', 'revoked'];
  const labels = { active: '已激活', unused: '未激活', unbound: '已解绑', expired: '已过期', revoked: '已吊销' };
  const counts = keys.map(k => Number(bar.dataset[k]));
  const note = bar.parentElement?.querySelector('[data-bar-note]');
  if (!Number.isSafeInteger(total) || total < 0 || counts.some(n => !Number.isSafeInteger(n) || n < 0) || counts.reduce((a, b) => a + b, 0) !== total) {
    if (note) note.textContent = '统计待核对';
    return;
  }
  bar.textContent = '';
  if (total === 0) {
    if (note) note.textContent = '暂无卡密';
    bar.dataset.chartState = 'empty';
    return;
  }
  keys.forEach((k, i) => {
    if (!counts[i]) return;
    const seg = document.createElement('span');
    seg.className = 'seg-slice seg-' + k;
    seg.style.width = (counts[i] / total * 100) + '%';
    const pct = ((counts[i] / total) * 100).toFixed(1).replace(/\.0$/, '');
    seg.title = labels[k] + ' ' + counts[i] + ' 张（' + pct + '%）';
    seg.setAttribute('aria-label', seg.title);
    bar.appendChild(seg);
  });
  bar.dataset.chartState = 'ready';
});

document.querySelectorAll('[data-status-ring]').forEach(ring => {
  const total = Number(ring.dataset.total);
  const counts = ['active', 'unused', 'unbound', 'expired', 'revoked'].map(k => Number(ring.dataset[k]));
  const note = ring.querySelector('[data-ring-note]');
  if (!Number.isSafeInteger(total) || total < 0 || counts.some(n => !Number.isSafeInteger(n) || n < 0) || counts.reduce((a, b) => a + b, 0) !== total) {
    if (note) note.textContent = '统计待核对';
    return;
  }
  if (total === 0) { if (note) note.textContent = '暂无卡密'; ring.dataset.chartState = 'empty'; return; }
  const colors = ['#248A3D', '#8E8E93', '#0071E3', '#C97A00', '#D70015'];
  let cumulative = 0;
  const stops = [];
  counts.forEach((n, i) => {
    if (!n) return;
    const start = cumulative / total * 100;
    cumulative += n;
    stops.push(colors[i] + ' ' + start + '% ' + (cumulative / total * 100) + '%');
  });
  ring.style.background = 'conic-gradient(' + stops.join(',') + ')';
  ring.dataset.chartState = 'ready';
});

// ─── 8. Cards view: Inspector Drawer (server-projected expiry badges only) ───
{
  // Count only authoritative server-projected rows (data-expiring-soon="yes");
  // never compute expiry from browser clock or parse Beijing-time text.
  const soonHint = document.getElementById('expiring-soon-count');
  if (soonHint) {
    const soonCount = document.querySelectorAll('.card-list tbody tr[data-expiring-soon="yes"]').length;
    if (soonCount > 0) {
      soonHint.textContent = '本页 ' + soonCount + ' 张';
      soonHint.hidden = false;
    } else {
      soonHint.textContent = '';
      soonHint.hidden = true;
    }
  }

  // Frosted right Inspector Sheet
  const inspector = document.getElementById('card-inspector');
  const inspClose = document.getElementById('inspector-close');
  const inspBody = document.getElementById('inspector-body');
  const inspActions = document.getElementById('inspector-actions');
  const inspTitle = document.getElementById('inspector-title');
  const inspSubtitle = document.getElementById('inspector-subtitle');

  if (inspector && inspBody && inspActions && typeof inspector.showModal === 'function') {
    const openForRow = (row) => {
      const cells = row.querySelectorAll('td');
      if (cells.length < 10) return;
      const getText = (td) => {
        const clone = td.cloneNode(true);
        clone.querySelectorAll('.card-mobile-label,.expiring-tag').forEach(n => n.remove());
        return clone.textContent.trim();
      };
      const prefix = getText(cells[1]);
      const planText = getText(cells[2]);
      const orderRef = getText(cells[3]);
      const payText = getText(cells[4]);
      const statusText = (cells[5].querySelector('.pill')?.textContent || '').trim();
      const created = getText(cells[6]);
      const activated = getText(cells[7]);
      const expires = getText(cells[8]);
      const soonTag = cells[8].querySelector('.expiring-tag')?.textContent || '';

      if (inspTitle) inspTitle.textContent = prefix;
      if (inspSubtitle) {
        inspSubtitle.textContent = statusText || '卡密详情';
        inspSubtitle.className = 'pill ' + statusText;
      }

      inspBody.textContent = '';
      const dl = document.createElement('dl');
      dl.className = 'inset-list inspector-list';
      const addRow = (k, v, opts = {}) => {
        const wrap = document.createElement('div');
        const dt = document.createElement('dt'); dt.textContent = k;
        const dd = document.createElement('dd');
        if (opts.mono) dd.className = 'mono';
        if (opts.href) {
          const a = document.createElement('a');
          a.href = opts.href; a.textContent = v || '—';
          dd.appendChild(a);
        } else {
          dd.textContent = v || '—';
        }
        if (opts.badge) {
          const b = document.createElement('span');
          b.className = 'expiring-tag'; b.textContent = opts.badge;
          dd.appendChild(b);
        }
        wrap.append(dt, dd);
        dl.appendChild(wrap);
      };
      const orderUrl = row.dataset.orderUrl || row.querySelector('[data-inspect-card]')?.dataset.orderUrl || '';
      const deviceSummary = row.dataset.deviceSummary || '';
      const bindingState = row.dataset.bindingState || '';
      const recoveryState = row.dataset.recoveryState || '';
      const bindingLabel =
        bindingState === 'bound' ? '已绑定' :
        bindingState === 'unbound' ? '已解绑' :
        bindingState === 'never_bound' ? '从未绑定' : '';
      addRow('套餐', planText);
      addRow('订单编号', orderRef, { mono: true, href: orderRef ? '/?view=cards&order_ref=' + encodeURIComponent(orderRef) : '' });
      addRow('付款 / 单价', payText);
      if (bindingLabel) addRow('绑定状态', bindingLabel);
      if (deviceSummary) addRow('设备摘要', deviceSummary, { mono: true });
      addRow('生成时间', created, { mono: true });
      addRow('激活时间', activated, { mono: true });
      addRow('到期时间', expires, { mono: true, badge: soonTag });
      inspBody.appendChild(dl);

      // Clear any previous reveal modal state when switching inspected cards.
      if (typeof window.__czClearReveal === 'function') window.__czClearReveal();

      // Mirror real row actions via native button click delegation (preserves CSRF & confirm-dialog).
      inspActions.textContent = '';
      if (bindingState === 'bound' || statusText === '已激活') {
        const guide = document.createElement('p');
        guide.className = 'inspector-hint';
        guide.textContent = '解绑释放设备绑定、不延长原有效期；用户可在客户端用同一卡密重新激活。';
        inspActions.appendChild(guide);
      } else if (bindingState === 'unbound' || statusText === '已解绑') {
        const guide = document.createElement('p');
        guide.className = 'inspector-hint';
        guide.textContent = '当前已解绑且不延长原有效期；用户可在客户端用同一卡密重新激活。';
        inspActions.appendChild(guide);
      }
      if (orderUrl) {
        const oa = document.createElement('a');
        oa.className = 'button secondary'; oa.href = orderUrl; oa.textContent = '查看原订单';
        inspActions.appendChild(oa);
      }
      const revealBtn = row.querySelector('.card-recovery-form button[name="confirmed"]');
      if (revealBtn) {
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'button'; b.textContent = '查看完整卡密';
        b.addEventListener('click', () => { inspector.close(); revealBtn.click(); });
        inspActions.appendChild(b);
      } else {
        const p = document.createElement('p');
        p.className = 'inspector-hint';
        p.textContent =
          recoveryState === 'forbidden' ? '权限不足（仅主管理员可查看完整卡密）。' :
          recoveryState === 'disabled' ? '当前环境未启用卡密密封库，无法恢复完整卡密明文。' :
          recoveryState === 'missing' ? '历史卡签发时未启用密封备份，无可用记录，无法恢复明文。' :
          recoveryState === 'unavailable' ? '密封状态暂不可核验，请稍后重试。' :
          (document.body.dataset.role && document.body.dataset.role !== 'owner')
            ? '权限不足（仅主管理员可查看完整卡密）。'
            : '当前环境未启用卡密密封库，无法恢复完整卡密明文。';
        inspActions.appendChild(p);
      }
      const unbindBtn = row.querySelector('button[name="action"][value="unbind"]');
      if (unbindBtn) {
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'button secondary'; b.textContent = '解绑设备';
        b.addEventListener('click', () => { inspector.close(); unbindBtn.click(); });
        inspActions.appendChild(b);
      }
      const offlineLink = row.querySelector('a[href*="view=offline-activation"]');
      if (offlineLink) {
        const a = document.createElement('a');
        a.className = 'button secondary'; a.href = offlineLink.getAttribute('href'); a.textContent = '离线签发';
        inspActions.appendChild(a);
      }
      const revokeBtn = row.querySelector('button[name="action"][value="revoke"]');
      if (revokeBtn) {
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'button danger'; b.textContent = '吊销卡密';
        b.addEventListener('click', () => { inspector.close(); revokeBtn.click(); });
        inspActions.appendChild(b);
      }
      if (!inspActions.children.length) {
        const p = document.createElement('p');
        p.className = 'caption'; p.textContent = '当前角色或卡密状态无可执行操作。';
        inspActions.appendChild(p);
      }

      if (!inspector.open) inspector.showModal();
      if (inspClose) inspClose.focus();
    };

    document.addEventListener('click', e => {
      const btn = e.target.closest('[data-inspect-card]');
      if (btn) {
        const row = btn.closest('tr');
        if (row) openForRow(row);
      }
    });
    if (inspClose) inspClose.addEventListener('click', () => inspector.close());
    inspector.addEventListener('click', e => { if (e.target === inspector) inspector.close(); });
    // Auto-open matching card Inspector strictly by exact full card_id from server projection.
    const cardListEl = document.querySelector('.card-list[data-inspector-card-id]');
    const inspectorCardID = cardListEl ? (cardListEl.dataset.inspectorCardId || '').trim() : '';
    if (inspectorCardID) {
      const targetRow = Array.from(document.querySelectorAll('.card-list tbody tr[data-card-id]')).find(
        tr => tr.dataset.cardId === inspectorCardID
      );
      if (targetRow) openForRow(targetRow);
    }
  }
}

// ─── 9. Destructive action confirmation dialog (with batch target list) ───
const dialog = document.getElementById('confirm-dialog');
if (dialog && typeof dialog.showModal === 'function') {
  const titleEl = document.getElementById('confirm-title');
  const textEl = document.getElementById('confirm-text');
  const wrapEl = document.getElementById('confirm-targets-wrap');
  const countEl = document.getElementById('confirm-targets-count');
  const listEl = document.getElementById('confirm-targets');
  const okEl = document.getElementById('confirm-ok');
  const cancelEl = document.getElementById('confirm-cancel');
  let pending = null, approved = null;
  const readBatchSelected = (form) => {
    const boxes = Array.from(document.querySelectorAll('input[name="ids"][form="' + (form.id || 'batch') + '"]:checked'));
    return boxes.map(box => {
      const row = box.closest('tr');
      const prefixCell = row && row.querySelector('.card-prefix');
      let prefix = box.value.slice(0, 8);
      if (prefixCell) {
        const clone = prefixCell.cloneNode(true);
        clone.querySelectorAll('.card-mobile-label').forEach(n => n.remove());
        prefix = clone.textContent.trim() || prefix;
      }
      return { id: box.value, prefix };
    });
  };
  document.addEventListener('submit', e => {
    const b = e.submitter;
    if (!b || !['revoke', 'unbind', 'batch-revoke', 'batch-unbind', 'member-disable', 'member-reset', 'member-role'].includes(b.value)) return;
    if (approved === b) { approved = null; return; }
    e.preventDefault();
    if (dialog.open) return;
    const isBatch = b.value === 'batch-revoke' || b.value === 'batch-unbind';
    const isRevoke = b.value.includes('revoke');
    let expectedIds = null;
    if (listEl) listEl.textContent = '';
    if (isBatch) {
      const selected = readBatchSelected(e.target);
      if (!selected.length) return;
      expectedIds = selected.map(s => s.id);
      if (titleEl) titleEl.textContent = isRevoke ? '批量吊销确认' : '批量解绑确认';
      if (textEl) textEl.textContent = isRevoke
        ? '即将吊销当前页选中的 ' + selected.length + ' 张卡密，吊销后授权不可恢复，请核对目标前缀。'
        : '即将解绑当前页选中的 ' + selected.length + ' 张卡密（不延长有效期），请核对目标前缀。';
      if (countEl) countEl.textContent = selected.length + ' 张';
      if (listEl) {
        selected.forEach(item => {
          const pill = document.createElement('span');
          pill.className = 'confirm-target-pill';
          pill.setAttribute('role', 'listitem');
          pill.textContent = item.prefix;
          listEl.appendChild(pill);
        });
      }
      if (wrapEl) wrapEl.hidden = false;
      if (okEl) {
        okEl.textContent = (isRevoke ? '吊销 ' : '解绑 ') + selected.length + ' 张卡密';
        okEl.className = isRevoke ? 'danger' : 'button';
      }
    } else {
      if (wrapEl) wrapEl.hidden = true;
      if (titleEl) titleEl.textContent = '确认操作';
      if (textEl) textEl.textContent = isRevoke
        ? '吊销后授权不可恢复，请确认所选卡密。'
        : b.value.startsWith('member-')
          ? '此操作将使该成员当前登录会话失效，是否继续？'
          : '解绑不会延长有效期，请确认所选卡密。';
      if (okEl) {
        okEl.textContent = '确认';
        okEl.className = isRevoke ? 'danger' : 'button';
      }
    }
    pending = { form: e.target, button: b, expectedIds };
    dialog.showModal();
    if (cancelEl) cancelEl.focus();
  });
  if (cancelEl) cancelEl.addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => {
    pending = null;
    if (listEl) listEl.textContent = '';
    if (wrapEl) wrapEl.hidden = true;
  });
  if (okEl) okEl.addEventListener('click', () => {
    if (!pending) return;
    const { form, button, expectedIds } = pending;
    if (expectedIds) {
      const actualIds = readBatchSelected(form).map(s => s.id);
      const same = actualIds.length === expectedIds.length && actualIds.every((id, i) => id === expectedIds[i]);
      if (!same) {
        if (textEl) textEl.textContent = '选中项已发生变化，已取消提交。请重新核对所选卡密。';
        pending = null;
        return;
      }
    }
    pending = null;
    dialog.close();
    approved = button;
    try { form.requestSubmit(button); } finally { approved = null; }
  });
}

// ─── 10. Audit semantic highlighting & safe one-click ID copy ───
document.querySelectorAll('.audit-table tbody td:nth-child(3) .adaptive-value').forEach(el => {
  const txt = el.textContent.trim();
  if (txt.includes('吊销') || txt.includes('停用')) el.dataset.auditTone = 'danger';
  else if (txt.includes('生成') || txt.includes('启用') || txt.includes('签发')) el.dataset.auditTone = 'ok';
  else if (txt.includes('查看') || txt.includes('导出') || txt.includes('备份') || txt.includes('密码')) el.dataset.auditTone = 'warn';
  else if (txt.includes('解绑') || txt.includes('重置') || txt.includes('更新')) el.dataset.auditTone = 'info';
});
document.querySelectorAll('.audit-table tbody td:nth-child(4) .adaptive-value').forEach(el => {
  const idText = el.textContent.trim();
  if (!idText || idText === '—' || !navigator.clipboard) return;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'audit-copy-btn';
  btn.textContent = '复制';
  btn.setAttribute('aria-label', '复制关联记录 ' + idText);
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(idText);
      btn.textContent = '已复制';
      setTimeout(() => { btn.textContent = '复制'; }, 1500);
    } catch (_) {}
  });
  el.appendChild(btn);
});

// ─── 11. Offline request local .czrequest import ───
{
  const form = document.getElementById('offline-preview-form');
  const card = document.getElementById('card');
  const request = document.getElementById('request');
  const file = document.getElementById('offline-file');
  const drop = document.getElementById('offline-drop');
  const status = document.getElementById('offline-file-status');
  const submit = document.getElementById('offline-preview-submit');
  if (form && card && request && file && drop && status && submit) {
    const selected = location.hash.match(/^#card=([0-9a-f]{24})$/);
    if (selected) card.value = selected[1];
    drop.hidden = false;
    let generation = 0;
    const importFile = async (files) => {
      const current = ++generation;
      request.value = '';
      submit.disabled = true;
      request.readOnly = true;
      status.textContent = '正在读取申请文件…';
      try {
        if (files.length !== 1) throw new Error('invalid selection');
        const item = files[0];
        if (!/\.czrequest$/i.test(item.name) || item.size < 468 || item.size > 1024) throw new Error('invalid file');
        const text = (await item.text()).trim();
        if (!/^[0-9a-f]{468}$/.test(text)) throw new Error('invalid format');
        if (current !== generation) return;
        request.value = text;
        status.textContent = '已读取 ' + item.name + '，请核对卡密后继续。';
      } catch (_) {
        if (current !== generation) return;
        status.textContent = '无法读取有效的 .czrequest 文件，请重新选择或粘贴申请码。';
        file.value = '';
      } finally {
        if (current === generation) { request.readOnly = false; submit.disabled = false; }
      }
    };
    file.addEventListener('change', () => { void importFile(file.files); });
    drop.addEventListener('dragover', e => { e.preventDefault(); drop.dataset.drag = 'yes'; });
    drop.addEventListener('dragleave', () => { delete drop.dataset.drag; });
    drop.addEventListener('drop', e => { e.preventDefault(); delete drop.dataset.drag; file.value = ''; void importFile(e.dataTransfer.files); });
    request.addEventListener('input', () => { file.value = ''; status.textContent = '已手动编辑申请码，请核对后继续。'; });
  }
}

// ─── 12. Mobile navigation & collapsible filter progressive enhancement ───
{
  const toggle = document.getElementById('mobile-nav-toggle');
  const navigation = document.getElementById('admin-navigation');
  if (toggle && navigation) {
    const narrow = window.matchMedia('(max-width:720px)');
    const setExpanded = (expanded) => {
      navigation.dataset.collapsed = expanded ? 'no' : 'yes';
      toggle.setAttribute('aria-expanded', String(expanded));
      toggle.textContent = expanded ? '收起' : '菜单';
    };
    const adapt = () => { toggle.hidden = !narrow.matches; setExpanded(!narrow.matches); };
    toggle.addEventListener('click', () => setExpanded(toggle.getAttribute('aria-expanded') !== 'true'));
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && narrow.matches && navigation.dataset.collapsed === 'no' && !document.querySelector('dialog[open]')) {
        e.preventDefault(); setExpanded(false); toggle.focus();
      }
    });
    if (narrow.addEventListener) narrow.addEventListener('change', adapt);
    else narrow.addListener(adapt);
    adapt();
  }
  const fold = document.querySelector('[data-mobile-filter-fold]');
  if (fold) {
    const narrow = window.matchMedia('(max-width:720px)');
    const adaptFold = () => { fold.open = !narrow.matches; };
    if (narrow.addEventListener) narrow.addEventListener('change', adaptFold);
    else narrow.addListener(adaptFold);
    adaptFold();
  }
}

// ─── 13. Local section tabs (hash-based, no JS fallback keeps all visible) ───
document.querySelectorAll('[data-section-tabs]').forEach(nav => {
  const links = Array.from(nav.querySelectorAll('a[href^="#"]'));
  const allLink = links.find(a => a.hash.endsWith('-all'));
  const entries = links.map(a => ({ link: a, panel: document.getElementById(a.hash.slice(1)) })).filter(x => x.panel);
  if (!entries.length) return;
  const choose = () => {
    const hash = location.hash;
    const selected = entries.find(x => x.link.hash === hash);
    const main = nav.closest('main');
    const error = main && main.querySelector('.error,[role="alert"],[aria-label="成员登录凭据"]');
    const errorEntry = error ? entries.find(x => x.panel.contains(error)) : null;
    const all = (allLink && hash === allLink.hash) || (!selected && Boolean(error) && !errorEntry);
    const active = all ? null : (selected || errorEntry || entries[0]);
    entries.forEach(({ link, panel }) => {
      if (active && panel !== active.panel) panel.dataset.sectionHidden = 'true';
      else delete panel.dataset.sectionHidden;
      if (active && link === active.link) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
    if (allLink) {
      if (all) allLink.setAttribute('aria-current', 'true');
      else allLink.removeAttribute('aria-current');
    }
  };
  nav.addEventListener('click', event => {
    const link = event.target.closest('a[href^="#"]');
    if (!link || !links.includes(link) || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (location.hash !== link.hash) history.pushState(null, '', link.hash);
    choose();
  });
  window.addEventListener('hashchange', choose);
  window.addEventListener('popstate', choose);
  if (!location.hash && nav.classList.contains('ops-tabs') && new URLSearchParams(location.search).has('ops_hours')) {
    history.replaceState(null, '', '#ops-events');
  }
  choose();
});

// Direct release history URL opens its channel tab
{
  const nav = document.querySelector('[data-section-tabs][aria-label="版本管理分类"]');
  const selected = new URLSearchParams(location.search).get('history');
  if (nav && !location.hash && ['stable', 'internal'].includes(selected)) {
    history.replaceState(null, '', '#release-' + selected);
    window.dispatchEvent(new Event('hashchange'));
  }
}

// ─── 14. Single-open card action menus ───
document.querySelectorAll('.card-action-menu').forEach(menu => {
  menu.addEventListener('toggle', () => {
    if (menu.open) document.querySelectorAll('.card-action-menu[open]').forEach(other => {
      if (other !== menu) other.open = false;
    });
  });
  menu.addEventListener('keydown', event => {
    if (event.key === 'Escape' && menu.open && !document.getElementById('confirm-dialog')?.open) {
      event.preventDefault(); menu.open = false; menu.querySelector('summary')?.focus();
    }
  });
});

// ─── 15. Dedicated reveal page memory hygiene ───
{
  const value = document.getElementById('revealed-card');
  const button = document.getElementById('copy-revealed-card');
  const status = document.getElementById('reveal-copy-status');
  if (value && button && status) {
    const clear = () => { value.value = ''; value.textContent = ''; button.disabled = true; status.textContent = '卡密已隐藏，请返回列表重新查看。'; };
    window.addEventListener('pagehide', clear);
    window.addEventListener('pageshow', e => { if (e.persisted) clear(); });
    button.addEventListener('click', async () => {
      if (!value.value) return;
      try { await navigator.clipboard.writeText(value.value); status.textContent = '已复制，请妥善保管。'; }
      catch (_) { if (value.value) { value.focus(); value.select(); status.textContent = '已选中，请按 Ctrl+C 复制。'; } }
    });
  }
}

// ─── 16. Isolated owner-only reveal modal (2-step confirm, same-origin POST) ───
{
  const dialog = document.getElementById('card-reveal-dialog');
  const value = document.getElementById('card-reveal-value');
  const wrap = document.getElementById('card-reveal-value-wrap');
  const note = document.getElementById('card-reveal-note');
  const confirmBox = document.getElementById('card-reveal-confirm-box');
  const confirmBtn = document.getElementById('card-reveal-confirm');
  const metaBox = document.getElementById('card-reveal-meta');
  const prefixEl = document.getElementById('card-reveal-prefix');
  const copy = document.getElementById('card-reveal-copy');
  const close = document.getElementById('card-reveal-close');
  if (dialog && value && wrap && note && copy && close && typeof dialog.showModal === 'function' && typeof fetch === 'function' && typeof AbortController === 'function') {
    let generation = 0, pending = null, pendingForm = null, copyTimer = null, lastTrigger = null;
    const resetCopyLabel = () => {
      if (copyTimer) { clearTimeout(copyTimer); copyTimer = null; }
      copy.textContent = '一键复制';
    };
    const erase = () => {
      ++generation;
      if (pending) { pending.abort(); pending = null; }
      pendingForm = null;
      resetCopyLabel();
      value.value = '';
      value.textContent = '';
      wrap.hidden = true;
      copy.hidden = true;
      copy.disabled = true;
      if (confirmBtn) { confirmBtn.hidden = false; confirmBtn.disabled = false; }
      if (confirmBox) confirmBox.hidden = false;
      if (metaBox) metaBox.hidden = true;
      if (prefixEl) prefixEl.textContent = '—';
      note.hidden = true;
      note.textContent = '';
      close.textContent = '取消';
    };
    const dismiss = () => {
      const returnTo = lastTrigger;
      lastTrigger = null;
      erase();
      if (dialog.open) dialog.close();
      if (returnTo && typeof returnTo.focus === 'function') returnTo.focus();
    };
    window.__czClearReveal = dismiss;

    close.addEventListener('click', dismiss);
    dialog.addEventListener('click', e => { if (e.target === dialog) dismiss(); });
    dialog.addEventListener('cancel', e => { e.preventDefault(); dismiss(); });
    dialog.addEventListener('close', () => { if (!dialog.open) erase(); });
    window.addEventListener('beforeunload', erase);
    window.addEventListener('pagehide', dismiss);
    window.addEventListener('pageshow', e => { if (e.persisted) dismiss(); });

    const executeReveal = async () => {
      if (!pendingForm || !dialog.open) return;
      const form = pendingForm;
      pendingForm = null;
      const current = ++generation;
      const controller = new AbortController();
      pending = controller;
      if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.hidden = true; }
      if (confirmBox) confirmBox.hidden = true;
      close.textContent = '关闭';
      note.hidden = false;
      note.textContent = '正在核验并记录安全审计日志…';
      try {
        const body = new URLSearchParams(new FormData(form));
        body.set('confirmed', 'yes');
        const response = await fetch('/?view=card-reveal', {
          method: 'POST', body, credentials: 'same-origin', cache: 'no-store',
          redirect: 'error', referrerPolicy: 'no-referrer',
          headers: { Accept: 'application/json' }, signal: controller.signal
        });
        if (current !== generation || !dialog.open) return;
        if (!response.ok) {
          note.textContent =
            response.status === 404 || response.status === 409 ? '该卡签发时未启用密封备份或无可用记录，无法恢复明文。' :
            response.status === 403 || response.status === 401 ? '权限不足或登录已失效，请重新登录。' :
            response.status === 503 ? '卡密查看服务暂不可用，请稍后重试。' :
            '无法查看完整卡密，请稍后重试。';
          return;
        }
        if (!(response.headers.get('content-type') || '').startsWith('application/json')) throw new Error('invalid response type');
        const data = await response.json();
        if (current !== generation || !dialog.open) return;
        if (!data || typeof data.card !== 'string' || !/^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}(-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}){4}$/.test(data.card)) {
          throw new Error('invalid card response');
        }
        value.value = data.card;
        wrap.hidden = false;
        copy.hidden = false;
        copy.disabled = false;
        note.textContent = '已通过核验，请妥善保管并尽快关闭。';
      } catch (_) {
        if (current === generation && dialog.open) {
          note.textContent = '网络异常或响应校验失败，请稍后重试。';
        }
      } finally {
        if (current === generation) pending = null;
      }
    };

    if (confirmBtn) confirmBtn.addEventListener('click', () => { void executeReveal(); });

    document.addEventListener('submit', e => {
      const form = e.target, button = e.submitter;
      if (!form.matches('.card-recovery-form') || !button || button.name !== 'confirmed' || button.value !== 'yes') return;
      if (form.getAttribute('action') !== '/?view=card-reveal' || form.method.toLowerCase() !== 'post') return;
      e.preventDefault();
      if (dialog.open) return;
      document.querySelectorAll('.card-action-menu[open]').forEach(m => { m.open = false; });
      erase();
      pendingForm = form;
      const row = form.closest('tr');
      const prefixCell = row && row.querySelector('.card-prefix');
      if (prefixEl && prefixCell) {
        const clone = prefixCell.cloneNode(true);
        clone.querySelectorAll('.card-mobile-label').forEach(n => n.remove());
        prefixEl.textContent = clone.textContent.trim() || '—';
        if (metaBox) metaBox.hidden = false;
      }
      dialog.showModal();
      // Default focus on Cancel to prevent accidental double-Enter audit reveals.
      close.focus();
      lastTrigger = (button && button.offsetParent) ? button : (row && row.querySelector('[data-inspect-card]')) || button;
    });

    copy.addEventListener('click', async () => {
      if (!dialog.open || !value.value || copy.disabled) return;
      const current = generation;
      try {
        await navigator.clipboard.writeText(value.value);
        if (current === generation && dialog.open) {
          note.textContent = '已复制，请妥善保管。';
          copy.textContent = '已复制';
          if (copyTimer) clearTimeout(copyTimer);
          copyTimer = setTimeout(() => { if (current === generation && dialog.open) copy.textContent = '一键复制'; }, 2000);
        }
      } catch (_) {
        if (current === generation && dialog.open && value.value) {
          value.focus(); value.select();
          note.textContent = '已选中，请按 Ctrl+C 复制。';
        }
      }
    });
  }
}
