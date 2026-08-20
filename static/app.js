/* ---------- Apple-style scroll reveal (see apple-style-website skill) ---------- */
function initScrollReveal(selector = '.reveal', options = {}) {
  const els = document.querySelectorAll(selector);
  if (!els.length) return;

  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    els.forEach((el) => el.classList.add('is-visible'));
    return;
  }

  const io = new IntersectionObserver(
    (entries, observer) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const delay = Number(entry.target.dataset.revealDelay) || 0;
        setTimeout(() => entry.target.classList.add('is-visible'), delay);
        observer.unobserve(entry.target);
      });
    },
    { threshold: 0.15, rootMargin: '0px 0px -10% 0px', ...options }
  );

  els.forEach((el) => io.observe(el));
}

/* ---------- KeyGuard dashboard ---------- */
document.addEventListener('DOMContentLoaded', () => {
  initScrollReveal();

  const scanBtn = document.getElementById('scanBtn');
  const exportBtn = document.getElementById('exportBtn');
  const resultsEl = document.getElementById('results');
  const summaryBanner = document.getElementById('summaryBanner');
  const sectionsGrid = document.getElementById('sectionsGrid');
  const adminNotice = document.getElementById('adminNotice');

  const SEVERITY_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const RISK_COPY = {
    clear: { title: 'No signs of keylogging activity', icon: iconCheck },
    low: { title: 'A few low-severity items to review', icon: iconWarning },
    medium: { title: 'Suspicious activity found', icon: iconWarning },
    high: { title: 'High-risk indicators detected', icon: iconWarning },
  };
  const SEVERITY_ORDER = ['high', 'medium', 'low', 'info'];

  let hasScanned = false;

  scanBtn.addEventListener('click', runScan);
  exportBtn.addEventListener('click', () => {
    window.location.href = '/api/export';
  });

  async function runScan() {
    setLoading(true);
    try {
      const res = await fetch('/api/scan');
      if (!res.ok) throw new Error(`Scan request failed (HTTP ${res.status})`);
      const data = await res.json();
      renderResults(data);
      exportBtn.disabled = false;
      hasScanned = true;
    } catch (err) {
      renderError(err);
    } finally {
      setLoading(false);
    }
  }

  function setLoading(isLoading) {
    scanBtn.disabled = isLoading;
    scanBtn.classList.toggle('is-loading', isLoading);
    scanBtn.querySelector('.btn-label').textContent = isLoading
      ? 'Scanning…'
      : (hasScanned ? 'Rescan' : 'Run Scan');
  }

  function renderResults(data) {
    resultsEl.hidden = false;

    if (data.platform === 'Windows' && !data.is_admin) {
      adminNotice.hidden = false;
      adminNotice.textContent =
        'Running without Administrator privileges — some registry and network checks were limited. ' +
        'Right-click KeyGuard and choose "Run as administrator" for full coverage.';
    } else {
      adminNotice.hidden = true;
    }

    const risk = data.overall_risk || 'clear';
    const copy = RISK_COPY[risk] || RISK_COPY.clear;
    const counts = data.counts || {};
    const total = (counts.high || 0) + (counts.medium || 0) + (counts.low || 0);

    summaryBanner.className = `summary-banner risk-${risk}`;
    summaryBanner.innerHTML = `
      <div class="summary-banner__icon">${copy.icon()}</div>
      <div>
        <div class="summary-banner__title">${copy.title}</div>
        <div class="summary-banner__meta">
          ${total} finding${total === 1 ? '' : 's'} · scanned ${formatTime(data.scanned_at)}
          ${data.platform !== 'Windows' ? ` · running on ${escapeHtml(data.platform)} (Windows-only checks skipped)` : ''}
        </div>
      </div>
    `;

    sectionsGrid.innerHTML = '';
    const labels = data.section_labels || {};
    Object.keys(data.sections || {}).forEach((key) => {
      sectionsGrid.appendChild(buildSectionCard(labels[key] || key, data.sections[key]));
    });

    resultsEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderError(err) {
    resultsEl.hidden = false;
    summaryBanner.className = 'summary-banner risk-high';
    summaryBanner.innerHTML = `
      <div class="summary-banner__icon">${iconWarning()}</div>
      <div>
        <div class="summary-banner__title">Scan didn't complete</div>
        <div class="summary-banner__meta">${escapeHtml(err.message)}</div>
      </div>
    `;
    sectionsGrid.innerHTML = '';
  }

  function buildSectionCard(label, findings) {
    const card = document.createElement('div');
    card.className = 'section-card';

    const unavailable = !Array.isArray(findings);
    let pillHtml;
    if (unavailable) {
      pillHtml = `<span class="section-card__pill pill-info">Skipped</span>`;
    } else if (findings.length) {
      const worst = worstSeverity(findings);
      pillHtml = `<span class="section-card__pill pill-${worst}">${findings.length} ${SEVERITY_LABEL[worst]}${findings.length === 1 ? '' : 's'}</span>`;
    } else {
      pillHtml = `<span class="section-card__pill pill-clear">Clear</span>`;
    }

    const header = document.createElement('button');
    header.type = 'button';
    header.className = 'section-card__header';
    header.innerHTML = `
      <span class="section-card__title">${escapeHtml(label)}</span>
      ${pillHtml}
      <svg class="section-card__chevron" width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path d="M9 6l6 6-6 6" stroke="#86868b" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    `;
    header.addEventListener('click', () => card.classList.toggle('is-open'));

    const body = document.createElement('div');
    body.className = 'section-card__body';
    body.innerHTML = renderFindingsHtml(unavailable, findings);

    card.appendChild(header);
    card.appendChild(body);
    return card;
  }

  function renderFindingsHtml(unavailable, findings) {
    if (unavailable) {
      return `<div class="finding__unavailable">${escapeHtml(findings.reason || 'Not available in this environment.')}</div>`;
    }
    if (!findings.length) {
      return `<div class="finding__empty">No findings in this category.</div>`;
    }
    return findings.map((f) => `
      <div class="finding">
        <div class="finding__head">
          <span class="finding__name">${escapeHtml(f.name || f.process || f.task_name || f.file || 'Item')}</span>
          <span class="finding__badge pill-${f.severity}">${SEVERITY_LABEL[f.severity] || f.severity}</span>
        </div>
        ${f.reason ? `<div class="finding__reason">${escapeHtml(f.reason)}</div>` : ''}
        ${renderFindingMeta(f)}
      </div>
    `).join('');
  }

  function renderFindingMeta(f) {
    const parts = [];
    if (f.path) parts.push(f.path);
    if (f.location) parts.push(f.location);
    if (f.value !== undefined && f.value !== null && f.value !== '') parts.push(String(f.value));
    if (f.folder) parts.push(f.folder);
    if (f.registry_key) parts.push(f.registry_key);
    if (f.remote_address) parts.push(`→ ${f.remote_address}`);
    if (f.module) parts.push(f.module);
    if (f.action) parts.push(f.action);
    if (f.pid !== undefined) parts.push(`PID ${f.pid}`);
    if (!parts.length) return '';
    return `<div class="finding__meta">${escapeHtml(parts.join(' · '))}</div>`;
  }

  function worstSeverity(findings) {
    for (const s of SEVERITY_ORDER) {
      if (findings.some((f) => f.severity === s)) return s;
    }
    return 'info';
  }

  function formatTime(iso) {
    try {
      return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    } catch {
      return iso;
    }
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = String(str);
    return div.innerHTML;
  }

  function iconCheck() {
    return `<svg width="26" height="26" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="10" stroke="currentColor" stroke-width="1.6"/>
      <path d="M8 12.5l2.5 2.5L16 9" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`;
  }

  function iconWarning() {
    return `<svg width="26" height="26" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 4l9 16H3L12 4Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
      <path d="M12 10v4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
      <circle cx="12" cy="17" r="0.9" fill="currentColor"/>
    </svg>`;
  }
});
