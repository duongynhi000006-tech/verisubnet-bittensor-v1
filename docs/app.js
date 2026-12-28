(function () {
  'use strict';

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function bindTabs() {
    const buttons = document.querySelectorAll('.tab-btn');
    const panels = document.querySelectorAll('.view-panel');
    buttons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        const target = btn.getAttribute('data-tab');
        buttons.forEach(function (b) {
          const on = b === btn;
          b.classList.toggle('active', on);
          b.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        panels.forEach(function (p) {
          p.classList.toggle('active', p.id === 'view-' + target);
        });
      });
    });
  }

  function renderOverview(data) {
    const k = data.kpis;
    document.getElementById('kpi-rules').textContent = k.rules_total + ' Rules';
    document.getElementById('kpi-finney').textContent = k.finney_findings_total.toLocaleString('en-US');
    document.getElementById('kpi-finney-sub').textContent =
      k.finney_critical + ' CRIT / ' + k.finney_high + ' HIGH / ' + k.finney_moderate + ' MOD (SN61=0)';
    document.getElementById('kpi-mask').textContent = k.provenance_mask_hex + ' / ' + k.ast_hazards_count;
    document.getElementById('kpi-u16').textContent = k.peak_u16_drift_subnet + ': ' + k.peak_u16_drift_ulp + ' ULP';
    document.getElementById('kpi-patch').textContent = k.workspace_vuln_findings + ' -> 0';
    document.getElementById('kpi-tests').textContent = k.cumulative_unit_tests + ' / ' + k.cumulative_unit_tests;

    const dBody = document.getElementById('domains-tbody');
    clearNode(dBody);
    data.domains.forEach(function (d) {
      const tr = el('tr');
      tr.appendChild(el('td', '', d.short));
      const tdR = el('td');
      tdR.appendChild(el('code', '', d.range));
      tr.appendChild(tdR);
      tr.appendChild(el('td', '', d.attacks_blocked + '/' + d.attacks_tested));
      tr.appendChild(el('td', '', d.unprotected_exposure_tao + ' TAO'));
      tr.appendChild(el('td', '', String(d.finney_findings)));
      dBody.appendChild(tr);
    });

    const bars = document.getElementById('u16-bars');
    clearNode(bars);
    const maxDrift = Math.max(1, data.flagship_u16_subnets[0].raw_u16_drift);
    data.flagship_u16_subnets.slice(0, 10).forEach(function (s) {
      const row = el('div', 'bar-row');
      row.appendChild(el('span', '', s.subnet + ' (' + s.name + ')'));
      const track = el('div', 'bar-track');
      const fill = el('div', s.raw_u16_drift >= 10 ? 'bar-fill bar-fill-peak' : 'bar-fill');
      fill.setAttribute('data-pct', String(Math.round((s.raw_u16_drift / maxDrift) * 100)));
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el('span', '', s.raw_u16_drift + ' -> 0'));
      bars.appendChild(row);
    });

    // Apply width via CSS custom-free class buckets (zero inline style attr!)
    bars.querySelectorAll('.bar-fill').forEach(function (bf) {
      const pct = Number(bf.getAttribute('data-pct') || '0');
      bf.classList.add('w-' + Math.min(100, Math.max(10, Math.round(pct / 5) * 5)));
    });

    const cGrid = document.getElementById('custody-grid');
    clearNode(cGrid);
    const h = data.core_artifact_hashes;
    const entries = [
      ['LIVE Core Commit (main)', data.live_core_commit],
      ['Core SHA256SUMS.txt (486 files)', h.core_sha256sums_sha256],
      ['deterministic_core_sha256', h.deterministic_core_sha256],
      ['V9.0 Real-API Report SHA-256', h.report_sha256],
      ['Finney 200-Rule SARIF SHA-256', h.finney_sarif_sha256],
      ['Autofix Unified Patch SHA-256', h.patch_sha256]
    ];
    entries.forEach(function (pair) {
      const item = el('div', 'meta-item');
      item.appendChild(el('span', 'meta-k', pair[0]));
      item.appendChild(el('code', 'meta-v', pair[1]));
      cGrid.appendChild(item);
    });
  }

  function renderCatalog(data) {
    const tbody = document.getElementById('catalog-tbody');
    const countPill = document.getElementById('catalog-count');
    const searchEl = document.getElementById('cat-search');
    const sevEl = document.getElementById('cat-sev');
    const scopeEl = document.getElementById('cat-scope');

    function draw() {
      const q = (searchEl.value || '').trim().toLowerCase();
      const sev = sevEl.value;
      const scope = scopeEl.value;
      const filtered = data.catalog_200.filter(function (r) {
        if (sev !== 'ALL' && r.severity !== sev) return false;
        if (scope === 'V90' && !r.is_v90) return false;
        if (scope === 'PRIOR' && r.is_v90) return false;
        if (q) {
          const hay = (r.id + ' ' + r.name + ' ' + r.cwe + ' ' + r.short).toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }
        return true;
      });
      countPill.textContent = filtered.length + ' / ' + data.catalog_200.length + ' rules';
      clearNode(tbody);
      filtered.forEach(function (r) {
        const tr = el('tr');
        const tdId = el('td');
        tdId.appendChild(el('code', '', r.id));
        tr.appendChild(tdId);
        const tdName = el('td');
        tdName.appendChild(el('strong', '', r.name));
        tdName.appendChild(el('span', 'rule-sub', r.short));
        tr.appendChild(tdName);
        const tdSev = el('td');
        tdSev.appendChild(el('span', 'sev-tag sev-' + r.severity, r.severity));
        tr.appendChild(tdSev);
        const tdCwe = el('td');
        tdCwe.appendChild(el('code', '', r.cwe));
        tr.appendChild(tdCwe);
        tr.appendChild(el('td', '', String(r.finney_count)));
        tbody.appendChild(tr);
      });
    }

    searchEl.addEventListener('input', draw);
    sevEl.addEventListener('change', draw);
    scopeEl.addEventListener('change', draw);
    draw();
  }

  function renderAstLab(data) {
    const bGrid = document.getElementById('bit-grid');
    clearNode(bGrid);
    data.provenance_bits.forEach(function (b) {
      const card = el('article', b.non_bypassable ? 'bit-card bit-locked' : 'bit-card');
      const tag = 'BIT ' + b.bit + ' (' + b.hex + ')' + (b.non_bypassable ? ' [NON-BYPASSABLE]' : '');
      card.appendChild(el('span', 'bit-tag', tag));
      card.appendChild(el('code', 'bit-const', b.constant));
      card.appendChild(el('p', 'bit-desc', b.description));
      bGrid.appendChild(card);
    });

    const hGrid = document.getElementById('hazard-grid');
    clearNode(hGrid);
    data.ast_hazards.forEach(function (hz, idx) {
      const card = el('article', 'hazard-card');
      const head = el('div', 'hazard-head');
      head.appendChild(el('span', 'hazard-title', (idx + 1) + '. ' + hz.title));
      head.appendChild(el('span', 'pill pill-violet', hz.cwe + ' | ' + hz.finney_findings + ' Finney'));
      card.appendChild(head);
      card.appendChild(el('code', 'hazard-id', hz.id + '  (' + hz.rules.join(', ') + ')'));
      card.appendChild(el('p', 'hazard-sum', hz.summary));
      card.appendChild(el('pre', 'code-box code-bad', 'BLOCKED: ' + hz.bad));
      card.appendChild(el('pre', 'code-box code-good', 'GUARDED: ' + hz.good));
      hGrid.appendChild(card);
    });
  }

  function renderFinneyExplorer(data) {
    const tbody = document.getElementById('finney-tbody');
    const countPill = document.getElementById('finney-count');
    const searchEl = document.getElementById('fin-search');
    const domEl = document.getElementById('fin-domain');

    function draw() {
      const q = (searchEl.value || '').trim().toLowerCase();
      const dom = domEl.value;
      const filtered = data.finney_v90_findings.filter(function (f) {
        if (dom !== 'ALL' && f.domain !== dom) return false;
        if (q) {
          const hay = (f.subnet + ' ' + f.subnet_name + ' ' + f.rule_id + ' ' + f.rule_name + ' ' + f.evidence).toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }
        return true;
      });
      countPill.textContent = filtered.length + ' / ' + data.finney_v90_findings.length + ' findings';
      clearNode(tbody);
      filtered.slice(0, 120).forEach(function (f) {
        const tr = el('tr');
        tr.appendChild(el('td', '', f.subnet + ' (' + f.subnet_name + ')'));
        const tdR = el('td');
        tdR.appendChild(el('code', '', f.rule_id));
        tr.appendChild(tdR);
        const tdS = el('td');
        tdS.appendChild(el('span', 'sev-tag sev-' + f.severity, f.severity));
        tr.appendChild(tdS);
        tr.appendChild(el('td', '', f.exposed_tao + ' TAO'));
        tr.appendChild(el('td', '', f.evidence));
        tbody.appendChild(tr);
      });
    }

    searchEl.addEventListener('input', draw);
    domEl.addEventListener('change', draw);
    draw();
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindTabs();
    fetch('data/verisubnet_v90_portal_data.json')
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
      })
      .then(function (data) {
        renderOverview(data);
        renderCatalog(data);
        renderAstLab(data);
        renderFinneyExplorer(data);
      })
      .catch(function (err) {
        document.getElementById('kpi-rules').textContent = 'LOAD ERR';
        console.error('Portal load failed:', err);
      });
  });
})();
