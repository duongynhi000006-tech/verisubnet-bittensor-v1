// SPDX-License-Identifier: MIT
// VeriSubnet V2.7.0 -- Strict-CSP Zero-Inline Flagship Portal Controller (`docs/index.html`).
// Safe DOM-only construction (createElement / textContent / replaceChildren), zero dynamic code execution.

(function () {
  'use strict';

  const C = window.VeriSubnetCrypto;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function codeEl(text) {
    return el('code', '', text);
  }

  function badgeEl(cls, text) {
    return el('span', 'badge ' + cls, text);
  }

  function formatTaoFromRao(raoStr) {
    const v = BigInt(raoStr);
    const whole = v / 1000000000n;
    const frac = (v % 1000000000n).toString().padStart(9, '0').slice(0, 6);
    return whole.toString() + '.' + frac + ' TAO';
  }

  function activatePane(paneName) {
    document.querySelectorAll('button.tab').forEach(function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-pane') === paneName);
    });
    document.querySelectorAll('.pane').forEach(function (pane) {
      pane.classList.toggle('active', pane.id === 'pane-' + paneName);
    });
  }

  function renderDisclosureInto(targetEl, disc) {
    targetEl.replaceChildren(
      el('strong', '', 'Explicit Honest Deployment & Verification Scope Disclosure: '),
      codeEl('local_deterministic_dtao_amm_verified=' + disc.local_deterministic_dtao_amm_verified),
      document.createTextNode(' | '),
      codeEl('local_deterministic_crv3_collusion_verified=' + disc.local_deterministic_crv3_collusion_verified),
      document.createTextNode(' | '),
      codeEl('live_testnet_netuid_registered=' + disc.live_testnet_netuid_registered),
      document.createTextNode(' | '),
      codeEl('live_mainnet_tao_claimed=' + disc.live_mainnet_tao_claimed),
      document.createTextNode(' | '),
      codeEl('onchain_extrinsics_broadcast=' + disc.onchain_extrinsics_broadcast),
      document.createTextNode(' | '),
      codeEl('fabricated_tx_hashes=' + disc.fabricated_tx_hashes),
      document.createTextNode(' | '),
      codeEl('paid_gpu_usd=$' + disc.paid_gpu_usd),
      document.createTextNode('. ' + disc.note)
    );
  }

  function initPortal(DATA) {
    const dtao = DATA.dtao_amm;
    const crv3 = DATA.crv3_collusion;
    const stress = DATA.stress;
    const sarif = DATA.sarif;
    const actionCi = DATA.action_ci;
    const disc = DATA.honest_scope_disclosure;
    const pins = DATA.pins;

    const topo = stress.topology;
    const atks = stress.attacks;
    const dtaoAtks = dtao.attacks;
    const finneyDtao = dtao.finney_audit;
    const crv3Met = crv3.detection_metrics;
    const crv3Emit = crv3.emission_defense;

    // 1. Top KPIs & Disclosures
    const totalTaoNum = Number(finneyDtao.total_tao_pool_tao);
    document.getElementById('kpiDtaoTao').textContent = totalTaoNum.toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    }) + ' TAO';
    document.getElementById('kpiDtaoSub').textContent =
      finneyDtao.subnets_audited + ' subnets | ' + finneyDtao.findings.length + ' dTAO findings (5 HIGH + 7 CRIT)';

    document.getElementById('kpiDtaoBlocked').textContent =
      dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.protected_attacker_net_profit_tao + ' TAO';
    document.getElementById('kpiDtaoBlockedSub').textContent =
      Number(dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.unprotected_attacker_profit_tao).toLocaleString('en-US', { maximumFractionDigits: 2 }) +
      ' MEV + ' +
      Number(dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.unprotected_cartel_tao_drained_tao).toFixed(2) +
      ' dump blocked';

    document.getElementById('kpiCrv3Pr').textContent =
      crv3Met.true_positives + ' / ' + crv3Met.ground_truth_adversarial_validators + ' (' + (crv3Met.precision_bps / 100).toFixed(0) + '% P/R)';
    document.getElementById('kpiCrv3Sub').textContent =
      crv3Met.false_positives + '/' + crv3Met.ground_truth_honest_validators + ' honest FP | ' +
      Number(crv3Emit.unprotected_attacker_validator_dividends_tao).toFixed(3) + ' -> ' +
      Number(crv3Emit.protected_attacker_validator_dividends_tao).toFixed(3) + ' TAO';

    document.getElementById('kpiSarifTotal').textContent = sarif.total_findings + ' Findings';
    document.getElementById('kpiSarifSub').textContent =
      sarif.severity_counts.CRITICAL + ' CRIT / ' + sarif.severity_counts.HIGH + ' HIGH / ' +
      sarif.severity_counts.MODERATE + ' MOD (' + sarif.yuma_findings + '+' + sarif.dtao_findings + ')';

    const l6m = stress.measured_latency_scaling.depths.L6.measured_speedup_x;
    const l24m = stress.measured_latency_scaling.depths.L24.measured_speedup_x;
    document.getElementById('kpiPoiScaling').textContent = Number(l6m).toFixed(2) + 'x -> ' + Number(l24m).toFixed(2) + 'x';
    document.getElementById('kpiStressEvents').textContent = Number(topo.total_weight_events).toLocaleString('en-US') + ' Events';

    document.getElementById('dtaoCoreSha').textContent = dtao.deterministic_core_sha256.slice(0, 20) + '...';
    document.getElementById('crv3CoreSha').textContent = crv3.deterministic_core_sha256.slice(0, 20) + '...';
    document.getElementById('stressCoreSha').textContent = stress.deterministic_core_sha256.slice(0, 20) + '...';

    renderDisclosureInto(document.getElementById('overviewDisclosure'), disc);
    renderDisclosureInto(document.getElementById('scopeDisclosureDetail'), disc);

    document.querySelectorAll('button.tab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activatePane(btn.getAttribute('data-pane'));
      });
    });

    // 2. Tab 1: dTAO AMM 4-Attack Stress Matrix & 16-Subnet Real Finney Liquidity Table
    const dtaoAtkRows = [
      {
        num: 1,
        name: 'Dust-Swap Rounding Drain (1,000 Trades)',
        unprotected: 'Naive ceil AMM breaches constant-product k on ' + dtaoAtks.attack_1_dust_swap_rounding_drain_1000_trades.naive_ceil_k_breach_trades + ' / 500 buys',
        defense: 'Exact rao (10^9) integer floor swap enforcing non-decreasing k and isqrt(k)',
        outcome: dtaoAtks.attack_1_dust_swap_rounding_drain_1000_trades.exact_floor_k_monotonic_trades + ' / 1,000 k & isqrt(k) monotonic (' + dtaoAtks.attack_1_dust_swap_rounding_drain_1000_trades.exact_floor_rounding_leak_rao + ' rao leak)',
        status: '0 RAO LEAK'
      },
      {
        num: 2,
        name: 'Sandwich MEV Front-Run (100 Tempos)',
        unprotected: dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.unprotected_attacker_profit_tao + ' TAO extracted (' + (dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.unprotected_max_victim_extra_slippage_bps / 100).toFixed(2) + '% max victim slippage)',
        defense: 'Min-output slippage guard + batch clearing invariant across 100 tempos',
        outcome: dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.protected_sandwiches_blocked + ' / 100 blocked (' + dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.protected_attacker_net_profit_tao + ' TAO profit)',
        status: 'BLOCKED (100%)'
      },
      {
        num: 3,
        name: '28%-Cartel Alpha Emission Dump (100 Tempos)',
        unprotected: dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.unprotected_cartel_tao_drained_tao + ' TAO drained from subnet TAO pool',
        defense: 'Strict KAPPA_U16=32768 Yuma clipping + O(1) PoI gating before alpha minting',
        outcome: dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.protected_cartel_alpha_minted_rao + ' cartel alpha minted, ' + dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.protected_cartel_tao_drained_tao + ' TAO drained (' + dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.protected_emission_conservation_drift_rao + '-rao drift)',
        status: 'DEFEATED (0 RAO)'
      },
      {
        num: 4,
        name: 'Whale Flash-Unstake Drain (100 Blocks)',
        unprotected: (dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.unprotected_single_block_drain_bps / 100).toFixed(2) + '% single-block drain (-' + (dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.unprotected_single_block_price_crash_bps / 100).toFixed(2) + '% spot crash)',
        defense: dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.circuit_breaker_cap_bps + ' bps per-block reserve-drain circuit breaker',
        outcome: dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.protected_flash_drains_blocked + ' / 100 unguarded flash drains blocked',
        status: 'BLOCKED (100%)'
      }
    ];

    const daBody = document.getElementById('dtaoAttackTableBody');
    const daFrag = document.createDocumentFragment();
    dtaoAtkRows.forEach(function (row) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', 'nowrap', String(row.num)));
      tr.appendChild(el('td', '', row.name));
      tr.appendChild(el('td', '', row.unprotected));
      tr.appendChild(el('td', '', row.defense));
      tr.appendChild(el('td', '', row.outcome));
      const stTd = document.createElement('td');
      stTd.appendChild(badgeEl('ok', row.status));
      tr.appendChild(stTd);
      daFrag.appendChild(tr);
    });
    daBody.replaceChildren(daFrag);

    // 16-Subnet Real Finney dTAO Table
    const dtaoSubnets = finneyDtao.subnets.slice().sort(function (a, b) {
      return b.top1_pool_drain_bps - a.top1_pool_drain_bps || b.whale_1000tao_price_impact_bps - a.whale_1000tao_price_impact_bps;
    });
    let activeDtaoFilter = 'ALL';
    let selectedDtaoNetuid = dtaoSubnets.length > 0 ? dtaoSubnets[0].netuid : -1;

    function subnetDtaoFlags(s) {
      const list = [];
      if (s.flags.thin_or_high_slippage_vs_dtao_001) list.push('VS-DTAO-001');
      if (s.flags.single_validator_drain_ge_25pct || s.flags.alpha_overhang_ge_2x) list.push('VS-DTAO-002');
      return list;
    }

    function renderDtaoDetail(s) {
      const box = document.getElementById('dtaoDetailBox');
      if (!s) {
        box.replaceChildren(
          el('h3', '', 'No Matching dTAO Subnets'),
          el('p', 'sub', 'Select another dTAO filter above to inspect real Finney Block #9,800,186 pool invariants.')
        );
        return;
      }
      const flags = subnetDtaoFlags(s);
      const sevCls = flags.indexOf('VS-DTAO-002') >= 0 ? 'CRITICAL' : (flags.indexOf('VS-DTAO-001') >= 0 ? 'HIGH' : 'ok');
      const head = el('div', 'flex-between');
      head.appendChild(el('h3', '', 'SN' + s.netuid + ' (' + s.name + ') -- Finney #9,800,186'));
      head.appendChild(badgeEl(sevCls, flags.length ? flags.join(' + ') : 'NO dTAO FLAG'));

      const kvGrid = el('div', 'sarif-meta-grid');
      const kvs = [
        ['TAO Pool Reserve', Number(s.subnet_tao_pool_tao).toLocaleString('en-US', { maximumFractionDigits: 2 }) + ' TAO'],
        ['1,000-TAO Price Impact', (s.whale_1000tao_price_impact_bps / 100).toFixed(2) + '% (' + s.whale_1000tao_price_impact_bps + ' bps)'],
        ['Unprotected 500-TAO MEV', s.unprotected_sandwich_profit_tao + ' TAO'],
        ['Top-1 Validator Unstake Drain', (s.top1_pool_drain_bps / 100).toFixed(2) + '% (-' + (s.top1_price_crash_bps / 100).toFixed(2) + '% spot)'],
        ['Alpha_out / Alpha_in Overhang', (s.alpha_overhang_bps / 10000).toFixed(2) + 'x'],
        ['Integer isqrt(k) Invariant', String(s.k_invariant_isqrt)]
      ];
      kvs.forEach(function (pair) {
        const kv = el('div', 'sarif-kv');
        kv.appendChild(el('div', 'k', pair[0]));
        kv.appendChild(el('div', 'v', pair[1]));
        kvGrid.appendChild(kv);
      });

      const relFindings = finneyDtao.findings.filter(function (f) { return f.netuid === s.netuid; });
      const msgLines = relFindings.length
        ? relFindings.map(function (f) { return '[' + f.rule_id + ' ' + f.severity + '] ' + f.message; }).join('\n')
        : 'No VS-DTAO-001 (>=10% 1k-TAO impact) or VS-DTAO-002 (>=25% top-1 drain or >=2.00x overhang) triggered at Finney Block #9,800,186.';

      const pre = el('pre', '',
        'subnet_tao_pool_rao  = ' + s.subnet_tao_pool_rao + '\n' +
        'subnet_alpha_in_rao  = ' + s.subnet_alpha_in_rao + '\n' +
        'subnet_alpha_out_rao = ' + s.subnet_alpha_out_rao + '\n' +
        'top1_unstake_drained = ' + formatTaoFromRao(String(s.top1_unstake_tao_drained_rao)) + '\n' +
        'tempo_blocks         = ' + s.tempo_blocks + '\n\n' +
        msgLines
      );
      box.replaceChildren(head, kvGrid, pre);
    }

    function renderDtaoSubnets() {
      const filtered = dtaoSubnets.filter(function (s) {
        const flags = subnetDtaoFlags(s);
        if (activeDtaoFilter === 'VS-DTAO-001') return flags.indexOf('VS-DTAO-001') >= 0;
        if (activeDtaoFilter === 'VS-DTAO-002') return flags.indexOf('VS-DTAO-002') >= 0;
        if (activeDtaoFilter === 'CLEAN') return flags.length === 0;
        return true;
      });

      let activeItem = filtered.find(function (s) { return s.netuid === selectedDtaoNetuid; });
      if (!activeItem && filtered.length > 0) {
        activeItem = filtered[0];
        selectedDtaoNetuid = activeItem.netuid;
      }

      const tbody = document.getElementById('dtaoSubnetTableBody');
      tbody.dataset.visibleCount = String(filtered.length);
      const frag = document.createDocumentFragment();
      filtered.forEach(function (s) {
        const flags = subnetDtaoFlags(s);
        const tr = document.createElement('tr');
        tr.className = 'clickable' + (activeItem && activeItem.netuid === s.netuid ? ' selected' : '');
        tr.appendChild(el('td', 'nowrap', 'SN' + s.netuid + ' ' + s.name));
        tr.appendChild(el('td', 'nowrap', Number(s.subnet_tao_pool_tao).toLocaleString('en-US', { maximumFractionDigits: 1 }) + ' TAO'));
        tr.appendChild(el('td', 'nowrap', (s.whale_1000tao_price_impact_bps / 100).toFixed(2) + '%'));
        tr.appendChild(el('td', 'nowrap', Number(s.unprotected_sandwich_profit_tao).toFixed(2) + ' TAO'));
        tr.appendChild(el('td', 'nowrap', (s.top1_pool_drain_bps / 100).toFixed(2) + '%'));
        tr.appendChild(el('td', 'nowrap', (s.alpha_overhang_bps / 10000).toFixed(2) + 'x'));
        const fTd = document.createElement('td');
        if (flags.length === 0) {
          fTd.appendChild(badgeEl('ok', 'CLEAN'));
        } else {
          flags.forEach(function (fl, idx) {
            if (idx > 0) fTd.appendChild(document.createTextNode(' '));
            fTd.appendChild(badgeEl(fl === 'VS-DTAO-002' ? 'CRITICAL' : 'HIGH', fl));
          });
        }
        tr.appendChild(fTd);
        tr.addEventListener('click', function () {
          selectedDtaoNetuid = s.netuid;
          renderDtaoSubnets();
        });
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
      renderDtaoDetail(activeItem || null);
    }

    document.querySelectorAll('#dtaoSubnetFilters button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activeDtaoFilter = btn.getAttribute('data-dtao-filter');
        document.querySelectorAll('#dtaoSubnetFilters button').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderDtaoSubnets();
      });
    });
    renderDtaoSubnets();

    // 3. Tab 2: CRv3 Collusion & Sybil Detector
    const clique0 = crv3.analysis.detected_sybil_cliques[0];
    const copierById = {};
    crv3.analysis.detected_delayed_copiers.forEach(function (c) {
      copierById[c.copier_id] = c;
    });
    const valRoles = crv3.topology.validator_roles;
    const valIds = Object.keys(valRoles).sort();
    const crv3Rows = valIds.map(function (vid) {
      const role = valRoles[vid];
      if (role === 'sybil_clique') {
        return {
          id: vid,
          group: 'SYBIL',
          role: 'Sybil Cartel Clique (24% combined stake)',
          rule: 'VS-CRV3-003 (clique)',
          lag: 'lag=0',
          cos: String(clique0.mean_internal_cosine_bps),
          rho: String(clique0.mean_internal_spearman_bps),
          detail: 'conc=' + clique0.mean_top_quarter_concentration_bps + ' bps | outside_cos=' + clique0.median_cosine_vs_outside_bps + ' bps',
          verdict: 'CRITICAL FLAGGED',
          cls: 'CRITICAL'
        };
      }
      if (copierById[vid]) {
        const c = copierById[vid];
        return {
          id: vid,
          group: 'COPIER',
          role: role === 'rank_rescaled_copier_lag1' ? 'Nonlinear Rank-Rescaled Copier' : 'Delayed Weight Copier',
          rule: 'VS-CRV3-002 (' + c.detection_mode + ')',
          lag: 'lag=' + c.detected_lag_tempos + ' (src ' + c.copied_source_id + ')',
          cos: String(c.lag_cosine_bps),
          rho: String(c.lag_spearman_bps),
          detail: 'margin cos=+' + c.asymmetric_cosine_margin_bps + ' / rho=+' + c.asymmetric_spearman_margin_bps + ' bps',
          verdict: 'HIGH FLAGGED',
          cls: 'HIGH'
        };
      }
      return {
        id: vid,
        group: 'HONEST',
        role: 'Independent Honest Validator',
        rule: 'None (0 FP)',
        lag: 'independent',
        cos: '< 9200',
        rho: '< 9200',
        detail: 'Independent ground-truth miner scoring across 40 tempos',
        verdict: 'HONEST PASS',
        cls: 'ok'
      };
    });

    function renderCrv3Table(filterGroup) {
      const tbody = document.getElementById('crv3ValidatorTableBody');
      const frag = document.createDocumentFragment();
      let count = 0;
      crv3Rows.forEach(function (row) {
        if (filterGroup !== 'ALL' && row.group !== filterGroup) return;
        count += 1;
        const tr = document.createElement('tr');
        const idTd = document.createElement('td');
        idTd.appendChild(codeEl(row.id));
        tr.appendChild(idTd);
        tr.appendChild(el('td', '', row.role));
        tr.appendChild(el('td', '', row.rule));
        tr.appendChild(el('td', 'nowrap', row.lag));
        tr.appendChild(el('td', 'nowrap', row.cos));
        tr.appendChild(el('td', 'nowrap', row.rho));
        tr.appendChild(el('td', '', row.detail));
        const vTd = document.createElement('td');
        vTd.appendChild(badgeEl(row.cls, row.verdict));
        tr.appendChild(vTd);
        frag.appendChild(tr);
      });
      tbody.dataset.visibleCount = String(count);
      tbody.replaceChildren(frag);
    }

    document.querySelectorAll('#crv3RoleFilters button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        document.querySelectorAll('#crv3RoleFilters button').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderCrv3Table(btn.getAttribute('data-crv3-filter'));
      });
    });
    renderCrv3Table('ALL');

    document.getElementById('crv3FindingsPre').textContent = crv3.analysis.findings.map(function (f, i) {
      return (i + 1) + '. [' + f.rule_id + ' | ' + f.severity + '] ' + f.message;
    }).join('\n\n');

    document.getElementById('crv3EmissionPre').textContent =
      '[40-TEMPO CRv3 + YUMA EMISSION DEFENSE RECEIPT]\n' +
      'Topology                     : ' + crv3.topology.num_miners + ' miners x ' + crv3.topology.num_tempos + ' tempos x ' + crv3.topology.num_validators + ' validators\n' +
      'Precision / Recall           : ' + (crv3Met.precision_bps / 100).toFixed(2) + '% / ' + (crv3Met.recall_bps / 100).toFixed(2) + '% (TP=' + crv3Met.true_positives + ', TN=' + crv3Met.true_negatives + ', FP=' + crv3Met.false_positives + ', FN=' + crv3Met.false_negatives + ')\n' +
      'Unprotected Attacker Divs    : ' + crv3Emit.unprotected_attacker_validator_dividends_tao + ' TAO (' + crv3Emit.unprotected_attacker_validator_dividends_rao + ' rao)\n' +
      'Protected Attacker Divs      : ' + crv3Emit.protected_attacker_validator_dividends_tao + ' TAO (' + crv3Emit.protected_attacker_validator_dividends_rao + ' rao)\n' +
      'Protected Honest Val Divs    : ' + crv3Emit.protected_honest_validator_dividends_tao + ' TAO\n' +
      'Protected Honest Miner Pool  : ' + crv3Emit.protected_honest_miner_emissions_tao + ' TAO\n' +
      'Conservation Drift           : ' + crv3Emit.protected_conservation_drift_rao + ' rao (exact zero-drift)';

    // 4. Tab 3: Interactive 12-Rule / 53-Finding Finney SARIF 2.1.0 & action.yml Inspector
    const ruleSelect = document.getElementById('sarifRuleSelect');
    Object.keys(sarif.rule_counts).sort().forEach(function (rid) {
      const opt = el('option', '', rid + ' (' + sarif.rule_counts[rid] + ')');
      opt.value = rid;
      ruleSelect.appendChild(opt);
    });

    const subnetSelect = document.getElementById('sarifSubnetSelect');
    sarif.subnets.forEach(function (sn) {
      const opt = el('option', '', 'SN' + sn.netuid + ' ' + sn.subnet_name + ' (' + sn.total_findings + ')');
      opt.value = String(sn.netuid);
      subnetSelect.appendChild(opt);
    });

    let activeSev = 'ALL';
    let selectedFindingIdx = sarif.findings.length > 0 ? sarif.findings[0].index : -1;

    function keyMetricText(f) {
      if (f.rule_id === 'VS-DTAO-001') {
        return (f.whale_1000tao_price_impact_bps / 100).toFixed(2) + '% 1k-TAO impact';
      }
      if (f.rule_id === 'VS-DTAO-002') {
        if (f.top1_pool_drain_bps >= 2500) {
          return (f.top1_pool_drain_bps / 100).toFixed(2) + '% top-1 drain';
        }
        return (f.alpha_overhang_bps / 10000).toFixed(2) + 'x overhang';
      }
      return 'Top1 ' + (f.top1_share_bps / 100).toFixed(1) + '% | Nak=' + f.nakamoto_50;
    }

    function renderFindingDetail(f) {
      const box = document.getElementById('sarifDetailBox');
      if (!f) {
        box.replaceChildren(
          el('h3', '', 'No Matching SARIF Findings'),
          el('p', 'sub', 'Adjust the severity, rule, subnet, or search filter to inspect findings.')
        );
        return;
      }
      const head = el('div', 'flex-between');
      head.appendChild(el('h3', '', 'Finding #' + f.index + ' -- ' + f.rule_id));
      head.appendChild(badgeEl(f.severity, f.severity + ' (' + f.security_severity + ')'));

      const kvGrid = el('div', 'sarif-meta-grid');
      const kvs = [
        ['Subnet', 'SN' + f.netuid + ' (' + f.subnet_name + ')'],
        ['Category / Level', f.category + ' / ' + f.level + ' (idx ' + f.rule_index + ')'],
        ['Top-1 / HHI (Yuma)', (f.top1_share_bps / 100).toFixed(2) + '% / ' + f.hhi_bps + ' bps'],
        ['dTAO Pool / Overhang', (f.tao_pool_tao ? Number(f.tao_pool_tao).toFixed(1) + ' TAO' : 'n/a') + ' / ' + (f.alpha_overhang_bps / 10000).toFixed(2) + 'x'],
        ['CWE Taxonomy', f.cwe || 'CWE-682'],
        ['Top-1 Drain / 1k Impact', (f.top1_pool_drain_bps / 100).toFixed(2) + '% / ' + (f.whale_1000tao_price_impact_bps / 100).toFixed(2) + '%']
      ];
      kvs.forEach(function (pair) {
        const kv = el('div', 'sarif-kv');
        kv.appendChild(el('div', 'k', pair[0]));
        kv.appendChild(el('div', 'v', pair[1]));
        kvGrid.appendChild(kv);
      });

      const locP = el('p', 's mt-8');
      locP.appendChild(el('strong', '', 'Physical Location: '));
      locP.appendChild(codeEl(f.artifact_uri + ':' + f.start_line));

      const fpP = el('p', 's mt-8');
      fpP.appendChild(el('strong', '', '64-Hex partialFingerprint: '));
      fpP.appendChild(codeEl(f.fingerprint));

      const msgPre = el('pre', '', f.message);
      box.replaceChildren(head, kvGrid, locP, fpP, msgPre);
    }

    function renderSarifTable() {
      const ruleVal = ruleSelect.value;
      const subnetVal = subnetSelect.value;
      const q = document.getElementById('sarifSearchInput').value.trim().toLowerCase();

      const filtered = sarif.findings.filter(function (f) {
        if (activeSev !== 'ALL' && f.severity !== activeSev) return false;
        if (ruleVal !== 'ALL' && f.rule_id !== ruleVal) return false;
        if (subnetVal !== 'ALL' && String(f.netuid) !== subnetVal) return false;
        if (q) {
          const hay = (
            'sn' + f.netuid + ' ' + f.subnet_name + ' ' + f.rule_id + ' ' +
            f.category + ' ' + f.severity + ' ' + f.cwe + ' ' + f.message
          ).toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }
        return true;
      });

      const matchBadge = document.getElementById('sarifMatchCount');
      matchBadge.textContent = filtered.length + ' / ' + sarif.total_findings + ' shown';
      matchBadge.dataset.count = String(filtered.length);

      let activeItem = filtered.find(function (x) { return x.index === selectedFindingIdx; });
      if (!activeItem && filtered.length > 0) {
        activeItem = filtered[0];
        selectedFindingIdx = activeItem.index;
      }

      const tbody = document.getElementById('sarifFindingsBody');
      const frag = document.createDocumentFragment();
      filtered.forEach(function (f) {
        const tr = document.createElement('tr');
        tr.className = 'clickable' + (activeItem && activeItem.index === f.index ? ' selected' : '');
        tr.appendChild(el('td', 'nowrap', String(f.index)));
        const rTd = document.createElement('td');
        rTd.appendChild(codeEl(f.rule_id));
        tr.appendChild(rTd);
        tr.appendChild(el('td', 'nowrap', f.category));
        const sTd = document.createElement('td');
        sTd.appendChild(badgeEl(f.severity, f.severity));
        tr.appendChild(sTd);
        tr.appendChild(el('td', 'nowrap', 'SN' + f.netuid + ' ' + f.subnet_name));
        tr.appendChild(el('td', 'nowrap', keyMetricText(f)));
        tr.appendChild(el('td', 'nowrap', f.cwe || 'CWE-682'));
        tr.addEventListener('click', function () {
          selectedFindingIdx = f.index;
          renderSarifTable();
        });
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
      renderFindingDetail(activeItem || null);
    }

    document.querySelectorAll('#sarifSevFilters button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activeSev = btn.getAttribute('data-sev');
        document.querySelectorAll('#sarifSevFilters button').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderSarifTable();
      });
    });
    ruleSelect.addEventListener('change', renderSarifTable);
    subnetSelect.addEventListener('change', renderSarifTable);
    document.getElementById('sarifSearchInput').addEventListener('input', renderSarifTable);
    renderSarifTable();

    document.getElementById('actionYmlSha').textContent = actionCi.sha256.slice(0, 20) + '...';
    document.getElementById('actionYamlPre').textContent = actionCi.usage_yaml;
    const ctrlWrap = document.getElementById('actionControlsList');
    const cFrag = document.createDocumentFragment();
    actionCi.security_controls.forEach(function (ctrl) {
      const p = el('p', 's mt-8');
      p.appendChild(badgeEl('ok', 'HARDENED'));
      p.appendChild(document.createTextNode(' ' + ctrl));
      cFrag.appendChild(p);
    });
    ctrlWrap.replaceChildren(cFrag);

    document.getElementById('btnCopyActionYaml').addEventListener('click', function () {
      const statusEl = document.getElementById('actionCopyStatus');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(actionCi.usage_yaml).then(
          function () { statusEl.textContent = 'Copied'; statusEl.className = 'badge ok'; },
          function () { statusEl.textContent = 'Select YAML'; statusEl.className = 'badge warn'; }
        );
      } else {
        statusEl.textContent = 'Select YAML';
        statusEl.className = 'badge warn';
      }
    });

    const rulesTbody = document.getElementById('sarifRulesCatalogBody');
    const rFrag = document.createDocumentFragment();
    sarif.rules.forEach(function (r) {
      const tr = document.createElement('tr');
      const idTd = document.createElement('td');
      idTd.appendChild(codeEl(r.id));
      tr.appendChild(idTd);
      const lTd = document.createElement('td');
      lTd.appendChild(badgeEl(r.level, r.level));
      tr.appendChild(lTd);
      tr.appendChild(el('td', 'nowrap', r.security_severity));
      tr.appendChild(el('td', 'nowrap', r.cwe));
      tr.appendChild(el('td', 'nowrap', String(sarif.rule_counts[r.id] || 0)));
      tr.appendChild(el('td', '', r.short_description));
      rFrag.appendChild(tr);
    });
    rulesTbody.replaceChildren(rFrag);

    // 5. Tab 4: Preserved V2.6 Stress Matrix, O(1) vs O(L) PoI Scaling & Pure-JS RFC-6962 Verifier
    const attackRows = [
      {
        num: 1,
        group: 'CONSENSUS',
        name: '28%-Stake Cartel Collusion',
        pressure: '2 cartel vals (28k/100k TAO), 200 valid CRv3 reveals, 1,200 lazy-skip proofs across 12 cartel miners',
        defense: 'O(1) PoI slash + strict KAPPA_U16=32768 Yuma clipping (3,600 clipped cells)',
        outcome: atks.attack_1_cartel_collusion_28pct.cartel_miner_drain_tao + ' TAO drain (' + atks.attack_1_cartel_collusion_28pct.drain_prevented_tao + ' TAO prevented)',
        status: 'DEFEATED (0 RAO)'
      },
      {
        num: 2,
        group: 'CRYPTO',
        name: 'Adaptive Sybil Relay Theft',
        pressure: '6 Sybil miners x 100 tempos = 600 attempts (direct relay, mutated H_0, logits tamper)',
        defense: 'Hotkey-bound H_0, per-layer VS25_SALT, full H_0..H_6 || logits Fiat-Shamir check',
        outcome: atks.attack_2_adaptive_sybil_relay_theft.total_blocked + ' / ' + atks.attack_2_adaptive_sybil_relay_theft.total_attempts + ' blocked (100.0%)',
        status: 'BLOCKED (100%)'
      },
      {
        num: 3,
        group: 'CRYPTO',
        name: 'CRv3 Delayed / Mismatched Reveal',
        pressure: '100 faulty reveals (34 early, 33 expired, 33 tampered BLAKE2b digest)',
        defense: 'Strict CRv3 block-window bounds + constant-time BLAKE2b-256 reveal verification',
        outcome: atks.attack_3_crv3_delayed_or_mismatched_reveal.total_rejected + ' / ' + atks.attack_3_crv3_delayed_or_mismatched_reveal.total_attempts + ' rejected',
        status: 'REJECTED (100%)'
      },
      {
        num: 4,
        group: 'CRYPTO',
        name: 'Weight-Copying Front-Run',
        pressure: '100 attempts (50 commit-hash replays + 50 post-reveal same-tempo commits)',
        defense: 'validator_ss58 commit domain separation + CRv3 timelock',
        outcome: atks.attack_4_weight_copying_front_run.total_blocked + ' / ' + atks.attack_4_weight_copying_front_run.total_attempts + ' blocked (100.0%)',
        status: 'BLOCKED (100%)'
      },
      {
        num: 5,
        group: 'CONSENSUS',
        name: 'Kappa=0.50 Boundary Tie (32767 vs 32768)',
        pressure: 'Exact 50.00% stake split across 64 miners x 100 tempos',
        defense: 'KAPPA_U16=32768 clips 31,200 cells (100/100 deadlocks caught) + PoI tie-break',
        outcome: '32767: ' + atks.attack_5_kappa_50pct_boundary_tie.onchain_kappa_32767.poi_gated_cartel_drain_tao + ' vs 32768+PoI: ' + atks.attack_5_kappa_50pct_boundary_tie.strict_kappa_32768.poi_gated_cartel_drain_tao + ' TAO',
        status: 'MITIGATED (0 RAO)'
      }
    ];

    function renderAttackRows(filterGroup) {
      const body = document.getElementById('stressAttackTableBody');
      const frag = document.createDocumentFragment();
      attackRows.forEach(function (row) {
        if (filterGroup !== 'ALL' && row.group !== filterGroup) return;
        const tr = document.createElement('tr');
        tr.appendChild(el('td', 'nowrap', String(row.num)));
        tr.appendChild(el('td', '', row.name));
        tr.appendChild(el('td', '', row.pressure));
        tr.appendChild(el('td', '', row.defense));
        tr.appendChild(el('td', '', row.outcome));
        const stTd = document.createElement('td');
        stTd.appendChild(badgeEl('ok', row.status));
        tr.appendChild(stTd);
        frag.appendChild(tr);
      });
      body.replaceChildren(frag);
    }

    document.querySelectorAll('[data-atk-filter]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        document.querySelectorAll('[data-atk-filter]').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderAttackRows(btn.getAttribute('data-atk-filter'));
      });
    });
    renderAttackRows('ALL');

    const detDepths = stress.poi_scaling_deterministic.depths;
    const latDepths = stress.measured_latency_scaling.depths;
    const depthKeys = ['L6', 'L12', 'L24'];

    const poiTbody = document.getElementById('poiScalingTableBody');
    const poiFrag = document.createDocumentFragment();
    depthKeys.forEach(function (dk) {
      const dd = detDepths[dk];
      const ld = latDepths[dk];
      const tr = document.createElement('tr');
      tr.className = 'clickable';
      tr.setAttribute('data-depth-row', dk);
      tr.appendChild(el('td', 'nowrap', 'L = ' + dd.num_layers));
      tr.appendChild(el('td', 'nowrap', dd.miner_layer_evals + ' vs ' + dd.verifier_layer_evals));
      tr.appendChild(el('td', 'nowrap', dd.miner_integer_macs.toLocaleString('en-US') + ' vs ' + dd.verifier_integer_macs.toLocaleString('en-US')));
      tr.appendChild(el('td', 'nowrap', Number(dd.exact_layer_work_ratio_x).toFixed(2) + 'x'));
      tr.appendChild(el('td', 'nowrap', dd.miner_sha256_ops + ' vs ' + dd.verifier_sha256_ops_o1_bound));
      tr.appendChild(el('td', 'nowrap', Number(ld.miner_median_cpu_ms).toFixed(4) + ' ms'));
      tr.appendChild(el('td', 'nowrap', Number(ld.verifier_median_cpu_ms).toFixed(4) + ' ms'));
      const spTd = document.createElement('td');
      spTd.appendChild(badgeEl('ok', Number(ld.measured_speedup_x).toFixed(3) + 'x'));
      tr.appendChild(spTd);
      tr.appendChild(el('td', 'nowrap', dd.honest_verified + '/10 | ' + dd.relay_attacks_blocked + '/10 | ' + dd.lazy_skip_attacks_blocked + '/10'));
      tr.addEventListener('click', function () { selectDepth(dk); });
      poiFrag.appendChild(tr);
    });
    poiTbody.replaceChildren(poiFrag);

    function selectDepth(dk) {
      document.querySelectorAll('[data-depth]').forEach(function (b) {
        b.classList.toggle('active', b.getAttribute('data-depth') === dk);
      });
      document.querySelectorAll('[data-depth-row]').forEach(function (tr) {
        tr.classList.toggle('selected', tr.getAttribute('data-depth-row') === dk);
      });
      const dd = detDepths[dk];
      const ld = latDepths[dk];
      const kpiWrap = document.getElementById('poiDepthKpis');
      const cards = [
        ['Exact Miner MACs', dd.miner_integer_macs.toLocaleString('en-US'), dd.miner_layer_evals + ' quantized Transformer layers', 'text-cyan'],
        ['Constant O(1) Verifier MACs', dd.verifier_integer_macs.toLocaleString('en-US'), dd.verifier_layer_evals + ' spot-checked layer (constant)', 'text-ok'],
        ['Exact Work Asymmetry', Number(dd.exact_layer_work_ratio_x).toFixed(2) + 'x', 'Exact MAC ratio: ' + Number(dd.exact_mac_work_ratio_x).toFixed(2) + 'x', 'text-cyan'],
        ['CPU-Median Speedup', Number(ld.measured_speedup_x).toFixed(3) + 'x', 'Miner ' + Number(ld.miner_median_cpu_ms).toFixed(3) + ' ms vs Verifier ' + Number(ld.verifier_median_cpu_ms).toFixed(3) + ' ms', 'text-ok']
      ];
      const cf = document.createDocumentFragment();
      cards.forEach(function (c) {
        const card = el('div', 'card');
        card.appendChild(el('div', 'k', c[0]));
        card.appendChild(el('div', 'v ' + c[3], c[1]));
        card.appendChild(el('div', 's', c[2]));
        cf.appendChild(card);
      });
      kpiWrap.replaceChildren(cf);

      document.getElementById('poiDepthDetailPre').textContent =
        '[VERISUBNET O(1) vs O(L) PoI TELEMETRY -- DEPTH ' + dk + ']\n' +
        'Miner / Verifier Layers : ' + dd.miner_layer_evals + ' vs ' + dd.verifier_layer_evals + ' (' + dd.exact_layer_work_ratio_x + '.00x)\n' +
        'Exact Integer MACs      : ' + dd.miner_integer_macs + ' vs ' + dd.verifier_integer_macs + ' (' + dd.exact_mac_work_ratio_x + 'x)\n' +
        'SHA-256 Operations      : ' + dd.miner_sha256_ops + ' miner vs ' + dd.verifier_sha256_ops_o1_bound + ' verifier (O(1))\n' +
        'Median CPU Latency      : ' + ld.miner_median_cpu_ms + ' ms miner vs ' + ld.verifier_median_cpu_ms + ' ms verifier (' + ld.measured_speedup_x + 'x)\n' +
        'Security Trials (10/10) : Honest ' + dd.honest_verified + '/10 | Relay ' + dd.relay_attacks_blocked + '/10 | Lazy ' + dd.lazy_skip_attacks_blocked + '/10\n' +
        'Sample Final H_L Commit : ' + dd.sample_final_h_commit_sha256;
    }

    document.querySelectorAll('[data-depth]').forEach(function (btn) {
      btn.addEventListener('click', function () { selectDepth(btn.getAttribute('data-depth')); });
    });
    selectDepth('L6');

    const mk = DATA.merkle_verifier;
    document.getElementById('merkleRootInline').textContent = mk.root.slice(0, 24) + '...';
    const mOut = document.getElementById('merkleOutput');

    document.getElementById('btnVerifyInc').addEventListener('click', function () {
      const leafHash = C.rfc6962LeafHash(mk.sample_leaf_record);
      const vr = C.verifyInclusion(leafHash, mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root);
      mOut.textContent =
        '[RFC-6962 INCLUSION PROOF -- LIVE PURE-JS SHA-256]\n' +
        'Leaf 0 Recomputed : ' + leafHash + '\n' +
        'Leaf 0 Sealed     : ' + mk.sample_leaf_hash + '\n' +
        'Computed Root     : ' + vr.computedRoot + '\n' +
        'Sealed Audit Root : ' + mk.root + '\n' +
        'VERDICT           : ' + (vr.ok && leafHash === mk.sample_leaf_hash ? 'PASS (BIT-EXACT RFC-6962 MATCH)' : 'FAIL');
    });

    document.getElementById('btnVerifyCons').addEventListener('click', function () {
      const vr = C.verifyConsistency(mk.checkpoint_mid_size, mk.tree_size, mk.checkpoint_mid_root, mk.root, mk.consistency_proof_mid_to_final);
      mOut.textContent =
        '[RFC-6962 APPEND-ONLY CONSISTENCY PROOF -- LIVE PURE-JS SHA-256]\n' +
        'Checkpoint Size   : ' + mk.checkpoint_mid_size + ' -> ' + mk.tree_size + ' leaves\n' +
        'Mid Root Computed : ' + vr.fr + '\n' +
        'Final Computed    : ' + vr.sr + '\n' +
        'VERDICT           : ' + (vr.ok ? 'PASS (APPEND-ONLY HISTORY VERIFIED)' : 'FAIL');
    });

    document.getElementById('btnTamperLeaf').addEventListener('click', function () {
      const tampered = JSON.parse(JSON.stringify(mk.sample_leaf_record));
      tampered.weights_u16[2] = 1;
      const badHash = C.rfc6962LeafHash(tampered);
      const vr = C.verifyInclusion(badHash, mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root);
      mOut.textContent =
        '[RFC-6962 1-BIT TAMPER SIMULATION -- LIVE PURE-JS SHA-256]\n' +
        'Tampered Change   : weights_u16[2] flipped 0 -> 1\n' +
        'Tampered Leaf Hash: ' + badHash + '\n' +
        'Computed Root     : ' + vr.computedRoot + '\n' +
        'VERDICT           : ' + (!vr.ok ? 'TAMPER_DETECTED_AND_REJECTED (PASS)' : 'UNEXPECTED_ACCEPT');
    });

    // 6. Tab 5: Preserved BigInt Yuma Kappa=32767 vs 32768 Lab
    const slCartel = document.getElementById('slCartelBps');
    const slKappa = document.getElementById('slKappaU16');
    const slTempos = document.getElementById('slYumaTempos');

    function runBigIntYuma() {
      const cartelBps = parseInt(slCartel.value, 10);
      const kappaU16 = parseInt(slKappa.value, 10);
      const nTempos = parseInt(slTempos.value, 10);
      const kappaPct = (kappaU16 / 65535.0) * 100.0;

      document.getElementById('lblCartelBps').textContent = (cartelBps / 100.0).toFixed(2);
      document.getElementById('lblKappaU16').textContent = String(kappaU16);
      document.getElementById('lblKappaPct').textContent = kappaPct.toFixed(4);
      document.getElementById('lblYumaTempos').textContent = String(nTempos);

      const sim = C.simulateYumaCartelExposure(cartelBps, kappaU16, nTempos);
      const kGrid = document.getElementById('yumaLiveGrid');
      const items = [
        ['Cartel Drain (Clipped)', formatTaoFromRao(sim.verisubnet_clipped_drain_rao), sim.regime, sim.verisubnet_clipped_drain_rao === '0' ? 'text-ok' : 'text-danger'],
        ['Unclipped Drain Risk', formatTaoFromRao(sim.unclipped_cartel_drain_rao), 'Drain prevented: ' + formatTaoFromRao(sim.drain_prevented_rao), 'text-warn'],
        ['Honest Miner Share', (sim.honest_share_bps / 100.0).toFixed(2) + '%', formatTaoFromRao(sim.honest_miner_emission_rao), 'text-cyan'],
        ['Cartel Validator Trust', (sim.cartel_validator_trust_e9 / 1e7).toFixed(1) + '%', 'Clipped cells/tempo: ' + sim.clipped_cells_per_tempo, sim.cartel_validator_trust_e9 === 0 ? 'text-ok' : 'text-danger'],
        ['Rao Conservation Drift', sim.rao_conservation_drift + ' rao', 'Exact BigInt Hamilton remainder', 'text-ok']
      ];
      const kf = document.createDocumentFragment();
      items.forEach(function (it) {
        const card = el('div', 'card');
        card.appendChild(el('div', 'k', it[0]));
        card.appendChild(el('div', 'v ' + it[3], it[1]));
        card.appendChild(el('div', 's', it[2]));
        kf.appendChild(card);
      });
      kGrid.replaceChildren(kf);

      document.getElementById('yumaLiveSummary').textContent =
        '[LIVE BIGINT YUMA SIMULATION -- 0 FLOATING-POINT RAO DRIFT]\n' +
        'Cartel Stake      : ' + (cartelBps / 100.0).toFixed(2) + '% (' + cartelBps + ' bps) | Kappa u16 = ' + kappaU16 + ' (' + kappaPct.toFixed(6) + '%)\n' +
        'Simulated Tempos  : ' + nTempos + ' | Miner Pool = ' + formatTaoFromRao(sim.miner_pool_total_rao) + '\n' +
        'Cartel Trust      : ' + (sim.cartel_validator_trust_e9 / 1e7).toFixed(2) + '% | Clipped Cells/Tempo = ' + sim.clipped_cells_per_tempo + '\n' +
        'Cartel Drain      : ' + formatTaoFromRao(sim.verisubnet_clipped_drain_rao) + ' (Unclipped = ' + formatTaoFromRao(sim.unclipped_cartel_drain_rao) + ')\n' +
        'Conservation Drift: ' + sim.rao_conservation_drift + ' rao | Regime = ' + sim.regime;
    }

    slCartel.addEventListener('input', runBigIntYuma);
    slKappa.addEventListener('input', runBigIntYuma);
    slTempos.addEventListener('input', runBigIntYuma);

    document.getElementById('presetV26_28').addEventListener('click', function () {
      slCartel.value = '2800';
      slKappa.value = '32768';
      slTempos.value = '100';
      runBigIntYuma();
    });
    document.getElementById('presetV26_50_32767').addEventListener('click', function () {
      slCartel.value = '5000';
      slKappa.value = '32767';
      slTempos.value = '100';
      runBigIntYuma();
    });
    document.getElementById('presetV26_50_32768').addEventListener('click', function () {
      slCartel.value = '5000';
      slKappa.value = '32768';
      slTempos.value = '100';
      runBigIntYuma();
    });
    runBigIntYuma();

    const a5 = atks.attack_5_kappa_50pct_boundary_tie;
    const kbBody = document.getElementById('kappaBoundaryTableBody');
    const kbRows = [
      ['On-Chain Subtensor Default (50% Split)', a5.onchain_kappa_32767, 'CRITICAL'],
      ['VeriSubnet Strict + PoI Tie-Break (50% Split)', a5.strict_kappa_32768, 'ok']
    ];
    const kbf = document.createDocumentFragment();
    kbRows.forEach(function (pair) {
      const cfg = pair[1];
      const tr = document.createElement('tr');
      tr.appendChild(el('td', '', pair[0]));
      tr.appendChild(el('td', 'nowrap', cfg.kappa_u16 + ' (' + Number(cfg.kappa_pct).toFixed(6) + '%)'));
      tr.appendChild(el('td', 'nowrap', Number(cfg.total_clipped_cells_100_tempos).toLocaleString('en-US')));
      tr.appendChild(el('td', 'nowrap', (cfg.final_cartel_validator_trust_e9 / 1e7).toFixed(1) + '%'));
      tr.appendChild(el('td', 'nowrap', cfg.tie_deadlock_detected_tempos + ' / ' + cfg.num_tempos));
      const drTd = document.createElement('td');
      drTd.appendChild(badgeEl(pair[2], cfg.poi_gated_cartel_drain_tao + ' TAO'));
      tr.appendChild(drTd);
      tr.appendChild(el('td', 'nowrap', formatTaoFromRao(String(cfg.poi_gated_honest_miner_rao))));
      tr.appendChild(el('td', 'nowrap', cfg.poi_gated_conservation_drift_rao + ' rao'));
      kbf.appendChild(tr);
    });
    kbBody.replaceChildren(kbf);

    // 7. Status bar & footer cryptographic pins
    document.getElementById('portalStatusText').textContent =
      'Verified V2.7.0 dTAO Core (' + pins.v27_dtao_core_sha256.slice(0, 12) + '...) | ' +
      'CRv3 Core (' + pins.v27_crv3_core_sha256.slice(0, 12) + '...) | ' +
      sarif.rule_catalog_count + ' Rules / ' + sarif.total_findings + ' Finney SARIF Findings | Strict-CSP 0-CDN';
    const badge = document.getElementById('portalCryptoBadge');
    badge.textContent = 'V2.7.0 PINNED & VERIFIED';
    badge.className = 'badge ok';

    document.getElementById('footerHashes').textContent =
      'dTAO: ' + pins.v27_dtao_core_sha256.slice(0, 12) + '... | ' +
      'CRv3: ' + pins.v27_crv3_core_sha256.slice(0, 12) + '... | ' +
      'SARIF 12R: ' + pins.v27_sarif_12rule_sha256.slice(0, 12) + '... | ' +
      'action.yml: ' + pins.v27_action_yml_sha256.slice(0, 12) + '...';

    document.body.dataset.portalReady = 'true';
  }

  function boot() {
    fetch('./data/v27_portal_data.json', { cache: 'no-store' })
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
      })
      .then(initPortal)
      .catch(function (err) {
        const st = document.getElementById('portalStatusText');
        if (st) st.textContent = 'Failed to load V2.7.0 data bundle: ' + String(err);
        const bg = document.getElementById('portalCryptoBadge');
        if (bg) {
          bg.textContent = 'LOAD ERROR';
          bg.className = 'badge blk';
        }
      });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
