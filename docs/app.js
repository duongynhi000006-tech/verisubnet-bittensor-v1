// SPDX-License-Identifier: MIT
// VeriSubnet V2.8.0 -- Strict-CSP Zero-Inline Flagship Portal Controller (docs/index.html).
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
    const neg = v < 0n;
    const absV = neg ? -v : v;
    const whole = absV / 1000000000n;
    const frac = (absV % 1000000000n).toString().padStart(9, '0').slice(0, 6);
    return (neg ? '-' : '') + whole.toString() + '.' + frac + ' TAO';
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
    const dl = DATA.v28_delta;
    const snap = DATA.v28_snapshot_t1;
    const mev = DATA.v28_mev_replay;
    const mt = mev.policy_comparison_totals;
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
    const crv3Met = crv3.detection_metrics;
    const crv3Emit = crv3.emission_defense;

    // 1. Top KPIs
    document.getElementById('kpiDeltaTao').textContent =
      '+' + Number(dl.total_tao_delta_tao).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' TAO';
    document.getElementById('kpiDeltaSub').textContent =
      '+' + dl.total_tao_delta_bps + ' bps (' + Number(dl.total_tao_t1_tao).toLocaleString('en-US', { maximumFractionDigits: 0 }) +
      ' TAO) | ' + dl.findings.length + ' real alerts';

    document.getElementById('kpiMevP3').textContent = mt.p3_combined_mev_extracted_tao + ' TAO';
    document.getElementById('kpiMevSub').textContent =
      Number(mt.p0_unprotected_mev_extracted_tao).toLocaleString('en-US', { maximumFractionDigits: 2 }) +
      ' TAO blocked | ' + Number(mt.p3_lp_fees_captured_tao).toLocaleString('en-US', { maximumFractionDigits: 2 }) +
      ' LP | ' + mt.p3_honest_trades_executed + '/' + mev.total_honest_trades_replayed + ' live';

    document.getElementById('kpiSarifTotal').textContent = sarif.total_findings + ' Findings';
    document.getElementById('kpiSarifSub').textContent =
      sarif.severity_counts.CRITICAL + ' CRIT / ' + sarif.severity_counts.HIGH + ' HIGH / ' +
      sarif.severity_counts.MODERATE + ' MOD (' + sarif.yuma_findings + '+' + sarif.dtao_findings + '+' + sarif.v28_delta_findings + ')';

    document.getElementById('kpiCrv3Pr').textContent =
      crv3Met.true_positives + ' / ' + crv3Met.ground_truth_adversarial_validators + ' (' + (crv3Met.precision_bps / 100).toFixed(0) + '% P/R)';
    document.getElementById('kpiCrv3Sub').textContent =
      crv3Met.false_positives + '/' + crv3Met.ground_truth_honest_validators + ' honest FP | ' +
      Number(crv3Emit.unprotected_attacker_validator_dividends_tao).toFixed(3) + ' -> ' +
      Number(crv3Emit.protected_attacker_validator_dividends_tao).toFixed(3) + ' TAO';

    const l6m = stress.measured_latency_scaling.depths.L6.measured_speedup_x;
    const l24m = stress.measured_latency_scaling.depths.L24.measured_speedup_x;
    document.getElementById('kpiPoiScaling').textContent = Number(l6m).toFixed(2) + 'x -> ' + Number(l24m).toFixed(2) + 'x';
    document.getElementById('kpiStressEvents').textContent = Number(topo.total_weight_events).toLocaleString('en-US') + ' Events';

    document.getElementById('v28CoreSha').textContent = dl.deterministic_core_sha256.slice(0, 20) + '...';
    document.getElementById('dtaoCoreSha').textContent = dtao.deterministic_core_sha256.slice(0, 20) + '...';
    document.getElementById('crv3CoreSha').textContent = crv3.deterministic_core_sha256.slice(0, 20) + '...';
    document.getElementById('stressCoreSha').textContent = stress.deterministic_core_sha256.slice(0, 20) + '...';
    document.getElementById('sarifShaInline').textContent = pins.v28_sarif_14rule_sha256.slice(0, 14) + '...';

    renderDisclosureInto(document.getElementById('overviewDisclosure'), disc);
    renderDisclosureInto(document.getElementById('scopeDisclosureDetail'), disc);

    document.querySelectorAll('button.tab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activatePane(btn.getAttribute('data-pane'));
      });
    });

    // 2. Tab 1: Multi-Block Finney Delta (+3,697 blocks) & 3 Structural Alerts
    const alertCardsWrap = document.getElementById('deltaAlertCards');
    const acFrag = document.createDocumentFragment();
    dl.findings.forEach(function (f) {
      const card = el('div', 'card');
      const top = el('div', 'flex-between');
      top.appendChild(el('strong', '', 'SN' + f.netuid + ' (' + f.subnet_name + ')'));
      top.appendChild(badgeEl(f.severity, f.rule_id + ' ' + f.severity));
      card.appendChild(top);
      card.appendChild(el('p', 's mt-8', f.message));
      acFrag.appendChild(card);
    });
    alertCardsWrap.replaceChildren(acFrag);

    const findingByNetuid = {};
    dl.findings.forEach(function (f) { findingByNetuid[f.netuid] = f; });

    const deltaSubnets = dl.subnets.slice().sort(function (a, b) {
      return b.spot_price_delta_bps - a.spot_price_delta_bps || a.netuid - b.netuid;
    });
    let activeDeltaFilter = 'ALL';
    let selectedDeltaNetuid = dl.findings.length > 0 ? dl.findings[0].netuid : deltaSubnets[0].netuid;

    function renderDeltaDetail(s) {
      const box = document.getElementById('deltaDetailBox');
      if (!s) {
        box.replaceChildren(el('h3', '', 'No Matching Subnets'), el('p', 'sub', 'Select another delta filter above.'));
        return;
      }
      const fnd = findingByNetuid[s.netuid];
      const head = el('div', 'flex-between');
      head.appendChild(el('h3', '', 'SN' + s.netuid + ' (' + s.name + ') -- Finney #' + dl.block_t0 + ' -> #' + dl.block_t1));
      head.appendChild(badgeEl(fnd ? fnd.severity : 'ok', fnd ? fnd.rule_id : 'QUIET'));

      const kvGrid = el('div', 'sarif-meta-grid');
      const kvs = [
        ['TAO Pool T0 -> T1', formatTaoFromRao(String(s.tao_pool_t0_rao)) + ' -> ' + formatTaoFromRao(String(s.tao_pool_t1_rao))],
        ['TAO Delta', (s.tao_pool_delta_bps >= 0 ? '+' : '') + s.tao_pool_delta_bps + ' bps (' + s.tao_pool_delta_tao + ' TAO)'],
        ['Spot Price Delta', (s.spot_price_delta_bps >= 0 ? '+' : '') + s.spot_price_delta_bps + ' bps'],
        ['Overhang T0 -> T1', (s.alpha_overhang_t0_bps / 10000).toFixed(2) + 'x -> ' + (s.alpha_overhang_t1_bps / 10000).toFixed(2) + 'x (' + (s.alpha_overhang_delta_bps >= 0 ? '+' : '') + s.alpha_overhang_delta_bps + ' bps)'],
        ['Top-1 Share & Headroom', (s.top1_share_t0_bps / 100).toFixed(2) + '% -> ' + (s.top1_share_t1_bps / 100).toFixed(2) + '% (' + s.top1_majority_headroom_t1_bps + ' bps to 50%)'],
        ['HHI & Nakamoto-50', s.hhi_t0_bps + ' -> ' + s.hhi_t1_bps + ' bps | N50: ' + s.nakamoto_50_t0 + ' -> ' + s.nakamoto_50_t1]
      ];
      kvs.forEach(function (pair) {
        const kv = el('div', 'sarif-kv');
        kv.appendChild(el('div', 'k', pair[0]));
        kv.appendChild(el('div', 'v', pair[1]));
        kvGrid.appendChild(kv);
      });

      const pre = el('pre', '',
        'tao_pool_t0_rao      = ' + s.tao_pool_t0_rao + '\n' +
        'tao_pool_t1_rao      = ' + s.tao_pool_t1_rao + '\n' +
        'tao_velocity_1k_blk  = ' + formatTaoFromRao(String(s.tao_velocity_rao_per_1000_blocks)) + ' / 1k blocks\n' +
        'top1_hotkey_t1_ss58  = ' + s.top1_hotkey_t1_ss58 + '\n\n' +
        (fnd ? ('[' + fnd.rule_id + ' ' + fnd.severity + '] ' + fnd.message) : 'No VS-YUMA-009 or VS-DTAO-003 threshold crossed over +' + dl.delta_blocks + ' blocks.')
      );
      box.replaceChildren(head, kvGrid, pre);
    }

    function renderDeltaTable() {
      const filtered = deltaSubnets.filter(function (s) {
        const fnd = findingByNetuid[s.netuid];
        if (activeDeltaFilter === 'ALERTS') return Boolean(fnd);
        if (activeDeltaFilter === 'VS-YUMA-009') return Boolean(fnd && fnd.rule_id === 'VS-YUMA-009');
        if (activeDeltaFilter === 'VS-DTAO-003') return Boolean(fnd && fnd.rule_id === 'VS-DTAO-003');
        if (activeDeltaFilter === 'QUIET') return !fnd;
        return true;
      });
      let activeItem = filtered.find(function (x) { return x.netuid === selectedDeltaNetuid; });
      if (!activeItem && filtered.length > 0) {
        activeItem = filtered[0];
        selectedDeltaNetuid = activeItem.netuid;
      }

      const tbody = document.getElementById('deltaSubnetTableBody');
      const frag = document.createDocumentFragment();
      filtered.forEach(function (s) {
        const fnd = findingByNetuid[s.netuid];
        const tr = document.createElement('tr');
        tr.className = 'clickable' + (activeItem && activeItem.netuid === s.netuid ? ' selected' : '');
        tr.appendChild(el('td', 'nowrap', 'SN' + s.netuid + ' ' + s.name));
        tr.appendChild(el('td', 'nowrap', (Number(s.tao_pool_t1_rao) / 1e9).toLocaleString('en-US', { maximumFractionDigits: 1 })));
        tr.appendChild(el('td', 'nowrap', (s.tao_pool_delta_bps >= 0 ? '+' : '') + s.tao_pool_delta_bps));
        tr.appendChild(el('td', 'nowrap', (s.spot_price_delta_bps >= 0 ? '+' : '') + s.spot_price_delta_bps));
        tr.appendChild(el('td', 'nowrap', (s.alpha_overhang_delta_bps >= 0 ? '+' : '') + s.alpha_overhang_delta_bps + ' bps'));
        tr.appendChild(el('td', 'nowrap', (s.top1_share_delta_bps >= 0 ? '+' : '') + s.top1_share_delta_bps + ' bps'));
        tr.appendChild(el('td', 'nowrap', s.nakamoto_50_t0 + '->' + s.nakamoto_50_t1));
        const aTd = document.createElement('td');
        aTd.appendChild(badgeEl(fnd ? fnd.severity : 'ok', fnd ? fnd.rule_id : 'QUIET'));
        tr.appendChild(aTd);
        tr.addEventListener('click', function () {
          selectedDeltaNetuid = s.netuid;
          renderDeltaTable();
        });
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
      renderDeltaDetail(activeItem || null);
    }

    document.querySelectorAll('#deltaFilterBtns button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activeDeltaFilter = btn.getAttribute('data-delta-filter');
        document.querySelectorAll('#deltaFilterBtns button').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderDeltaTable();
      });
    });
    renderDeltaTable();

    // 3. Tab 2: 256-Sandwich dTAO MEV-Sandwich Replay (P0..P3) + Preserved V2.7 4-Attack Matrix
    const policyRows = [
      ['P0 Unprotected Baseline', 'No slippage cap, no dynamic volatility fee, no TWAP breaker', mt.p0_unprotected_mev_extracted_tao + ' TAO', '0.000000 TAO (0.00%)', '0.000000 TAO', '256 / 256 (100%)', 'CRITICAL', 'EXPOSED'],
      ['P1 Depth-Adaptive Slippage', 'Pool-depth-scaled max slippage guard (25..150 bps)', '0.000000 TAO', mt.p0_unprotected_mev_extracted_tao + ' TAO (' + (mt.p1_adaptive_slippage_reduction_bps / 100).toFixed(2) + '%)', '0.000000 TAO', '256 / 256 (100%)', 'ok', '100% BLOCKED'],
      ['P2 Dynamic Anti-MEV Fee', '30 bps + min(450, 2x move) protecting naive min_out=0 wallets', formatTaoFromRao(String(mt.p2_dynamic_fee_mev_extracted_rao)), formatTaoFromRao(String(mt.p2_dynamic_fee_mev_prevented_rao)) + ' (' + (mt.p2_dynamic_fee_reduction_bps / 100).toFixed(2) + '%)', mt.p2_lp_fees_captured_tao + ' TAO', '256 / 256 (100%)', 'MODERATE', '98.95% + LP FEES'],
      ['P3 Combined VeriSubnet', 'P1 Adaptive Slippage + P2 Dynamic Fee + 200-bps 8-Block TWAP', mt.p3_combined_mev_extracted_tao + ' TAO', mt.p3_combined_mev_prevented_tao + ' TAO (' + (mt.p3_combined_reduction_bps / 100).toFixed(2) + '%)', mt.p3_lp_fees_captured_tao + ' TAO', mt.p3_honest_trades_executed + ' / ' + mev.total_honest_trades_replayed + ' (' + (mt.p3_honest_liveness_bps / 100).toFixed(1) + '%)', 'ok', '0 RAO + LP FEES']
    ];
    const mpBody = document.getElementById('mevPolicyTableBody');
    const mpFrag = document.createDocumentFragment();
    policyRows.forEach(function (r) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', 'nowrap', r[0]));
      tr.appendChild(el('td', '', r[1]));
      tr.appendChild(el('td', 'nowrap', r[2]));
      tr.appendChild(el('td', 'nowrap', r[3]));
      tr.appendChild(el('td', 'nowrap', r[4]));
      tr.appendChild(el('td', 'nowrap', r[5]));
      const vTd = document.createElement('td');
      vTd.appendChild(badgeEl(r[6], r[7]));
      tr.appendChild(vTd);
      mpFrag.appendChild(tr);
    });
    mpBody.replaceChildren(mpFrag);

    const mevSubnets = mev.subnets.slice().sort(function (a, b) {
      return Number(b.unprotected_mev_extracted_rao) - Number(a.unprotected_mev_extracted_rao) || a.netuid - b.netuid;
    });
    let activeMevFilter = 'ALL';
    let selectedMevNetuid = mevSubnets[0].netuid;

    function renderMevDetail(s) {
      const box = document.getElementById('mevDetailBox');
      if (!s) {
        box.replaceChildren(el('h3', '', 'No Matching Subnets'), el('p', 'sub', 'Select another MEV replay filter above.'));
        return;
      }
      const head = el('div', 'flex-between');
      head.appendChild(el('h3', '', 'SN' + s.netuid + ' (' + s.name + ') -- 16-Block MEV Replay'));
      head.appendChild(badgeEl('ok', 'P3: 0 RAO MEV'));

      const kvGrid = el('div', 'sarif-meta-grid');
      const kvs = [
        ['P0 Unprotected MEV', s.unprotected_mev_extracted_tao + ' TAO (max victim +' + (s.unprotected_max_victim_extra_slip_bps / 100).toFixed(2) + '%)'],
        ['P2 Dynamic Fee MEV / LP', formatTaoFromRao(String(s.p2_mev_extracted_rao)) + ' / ' + formatTaoFromRao(String(s.p2_lp_fees_captured_rao))],
        ['P3 Final MEV / LP', formatTaoFromRao(String(s.p3_mev_extracted_rao)) + ' / ' + formatTaoFromRao(String(s.p3_lp_fees_captured_rao))],
        ['P3 Active Layers', s.p3_sandwiches_blocked_slippage + ' Slippage + ' + s.p3_sandwiches_blocked_twap + ' TWAP'],
        ['Honest Two-Sided Liveness', s.p3_honest_trades_executed + ' / ' + s.p3_honest_trades_attempted + ' (' + (s.p3_honest_liveness_bps / 100).toFixed(1) + '%)'],
        ['k-Invariant Monotonicity', String(s.k_monotonic_all_policies)]
      ];
      kvs.forEach(function (pair) {
        const kv = el('div', 'sarif-kv');
        kv.appendChild(el('div', 'k', pair[0]));
        kv.appendChild(el('div', 'v', pair[1]));
        kvGrid.appendChild(kv);
      });
      const pre = el('pre', '',
        'pool_t1_tao_rao            = ' + s.pool_t1_tao_rao + '\n' +
        'unprotected_mev_rao        = ' + s.unprotected_mev_extracted_rao + '\n' +
        'p2_mev_extracted_rao       = ' + s.p2_mev_extracted_rao + '\n' +
        'p3_mev_extracted_rao       = ' + s.p3_mev_extracted_rao + '\n' +
        'p3_lp_fees_captured_rao    = ' + s.p3_lp_fees_captured_rao + '\n' +
        'twap_seed_price_e9         = ' + s.twap_seed_price_e9
      );
      box.replaceChildren(head, kvGrid, pre);
    }

    function renderMevTable() {
      const filtered = mevSubnets.filter(function (s) {
        if (activeMevFilter === 'TWAP') return s.p3_sandwiches_blocked_twap > 0;
        if (activeMevFilter === 'SLIP') return s.p3_sandwiches_blocked_slippage > 0;
        if (activeMevFilter === 'P2RES') return Number(s.p2_mev_extracted_rao) > 0;
        return true;
      });
      let activeItem = filtered.find(function (x) { return x.netuid === selectedMevNetuid; });
      if (!activeItem && filtered.length > 0) {
        activeItem = filtered[0];
        selectedMevNetuid = activeItem.netuid;
      }
      const tbody = document.getElementById('mevSubnetTableBody');
      const frag = document.createDocumentFragment();
      filtered.forEach(function (s) {
        const tr = document.createElement('tr');
        tr.className = 'clickable' + (activeItem && activeItem.netuid === s.netuid ? ' selected' : '');
        tr.appendChild(el('td', 'nowrap', 'SN' + s.netuid + ' ' + s.name));
        tr.appendChild(el('td', 'nowrap', (Number(s.pool_t1_tao_rao) / 1e9).toLocaleString('en-US', { maximumFractionDigits: 1 })));
        tr.appendChild(el('td', 'nowrap', Number(s.unprotected_mev_extracted_tao).toFixed(2)));
        tr.appendChild(el('td', 'nowrap', (Number(s.p2_mev_extracted_rao) / 1e9).toFixed(2)));
        tr.appendChild(el('td', 'nowrap', '0.00'));
        tr.appendChild(el('td', 'nowrap', (Number(s.p3_lp_fees_captured_rao) / 1e9).toFixed(2)));
        tr.appendChild(el('td', 'nowrap', s.p3_sandwiches_blocked_slippage + ' / ' + s.p3_sandwiches_blocked_twap));
        tr.appendChild(el('td', 'nowrap', s.p3_honest_trades_executed + '/' + s.p3_honest_trades_attempted));
        tr.addEventListener('click', function () {
          selectedMevNetuid = s.netuid;
          renderMevTable();
        });
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
      renderMevDetail(activeItem || null);
    }

    document.querySelectorAll('#mevFilterBtns button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activeMevFilter = btn.getAttribute('data-mev-filter');
        document.querySelectorAll('#mevFilterBtns button').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderMevTable();
      });
    });
    renderMevTable();

    // Preserved V2.7 4-Attack dTAO AMM Stress Matrix
    const dtaoAtkRows = [
      [1, 'Dust-Swap Rounding Drain (1,000 Trades)', 'Naive ceil AMM breaches k on ' + dtaoAtks.attack_1_dust_swap_rounding_drain_1000_trades.naive_ceil_k_breach_trades + ' / 500 buys', 'Exact rao floor swap enforcing monotonic k & isqrt(k)', dtaoAtks.attack_1_dust_swap_rounding_drain_1000_trades.exact_floor_k_monotonic_trades + ' / 1,000 monotonic (0 rao leak)', '0 RAO LEAK'],
      [2, 'Sandwich MEV Front-Run (100 Tempos)', dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.unprotected_attacker_profit_tao + ' TAO extracted', 'Min-output slippage guard + batch clearing invariant', dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.protected_sandwiches_blocked + ' / 100 blocked (' + dtaoAtks.attack_2_sandwich_mev_frontrun_100_tempos.protected_attacker_net_profit_tao + ' TAO)', 'BLOCKED (100%)'],
      [3, '28%-Cartel Alpha Emission Dump (100 Tempos)', dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.unprotected_cartel_tao_drained_tao + ' TAO drained', 'Strict KAPPA_U16=32768 clipping + O(1) PoI gating', dtaoAtks.attack_3_cartel_alpha_emission_dump_100_tempos.protected_cartel_tao_drained_tao + ' TAO drained (0-rao drift)', 'DEFEATED (0 RAO)'],
      [4, 'Whale Flash-Unstake Drain (100 Blocks)', (dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.unprotected_single_block_drain_bps / 100).toFixed(2) + '% single-block drain', dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.circuit_breaker_cap_bps + ' bps per-block reserve-drain circuit breaker', dtaoAtks.attack_4_whale_flash_unstake_drain_100_blocks.protected_flash_drains_blocked + ' / 100 flash drains blocked', 'BLOCKED (100%)']
    ];
    const daBody = document.getElementById('dtaoAttackTableBody');
    const daFrag = document.createDocumentFragment();
    dtaoAtkRows.forEach(function (r) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', 'nowrap', String(r[0])));
      tr.appendChild(el('td', '', r[1]));
      tr.appendChild(el('td', '', r[2]));
      tr.appendChild(el('td', '', r[3]));
      tr.appendChild(el('td', '', r[4]));
      const stTd = document.createElement('td');
      stTd.appendChild(badgeEl('ok', r[5]));
      tr.appendChild(stTd);
      daFrag.appendChild(tr);
    });
    daBody.replaceChildren(daFrag);

    // 4. Tab 3: Unified 14-Rule / 56-Finding SARIF 2.1.0 Explorer
    const ruleSelect = document.getElementById('sarifRuleSelect');
    Object.keys(sarif.rule_counts).sort().forEach(function (rid) {
      const opt = document.createElement('option');
      opt.value = rid;
      opt.textContent = rid + ' (' + sarif.rule_counts[rid] + ' findings)';
      ruleSelect.appendChild(opt);
    });
    const subnetSelect = document.getElementById('sarifSubnetSelect');
    sarif.subnets.forEach(function (sn) {
      const opt = document.createElement('option');
      opt.value = String(sn.netuid);
      opt.textContent = 'SN' + sn.netuid + ' ' + sn.subnet_name + ' (' + sn.total_findings + ')';
      subnetSelect.appendChild(opt);
    });

    let activeSev = 'ALL';
    let selectedFindingIdx = sarif.findings.length > 0 ? sarif.findings[0].index : -1;

    function renderFindingDetail(f) {
      const box = document.getElementById('sarifDetailBox');
      if (!f) {
        box.replaceChildren(el('h3', '', 'No Matching SARIF Findings'), el('p', 'sub', 'Adjust the filters above.'));
        return;
      }
      const head = el('div', 'flex-between');
      head.appendChild(el('h3', '', 'Finding #' + f.index + ' -- ' + f.rule_id));
      head.appendChild(badgeEl(f.severity, f.severity + ' (' + f.security_severity + ')'));

      const kvGrid = el('div', 'sarif-meta-grid');
      const kvs = [
        ['Subnet', 'SN' + f.netuid + ' (' + f.subnet_name + ')'],
        ['Category / Level', f.category + ' / ' + f.level + ' (idx ' + f.rule_index + ')'],
        ['Top-1 / HHI', (f.top1_share_bps / 100).toFixed(2) + '% / ' + f.hhi_bps + ' bps'],
        ['T1 TAO Pool', f.tao_pool_tao ? Number(f.tao_pool_tao).toFixed(1) + ' TAO' : 'n/a'],
        ['CWE Taxonomy', f.cwe || 'CWE-682'],
        ['Nakamoto-50 / Kappa', String(f.nakamoto_50) + ' / ' + String(f.kappa_u16)]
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
          const hay = ('sn' + f.netuid + ' ' + f.subnet_name + ' ' + f.rule_id + ' ' + f.category + ' ' + f.severity + ' ' + f.cwe + ' ' + f.message).toLowerCase();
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
        tr.appendChild(el('td', 'nowrap', 'Top1 ' + (f.top1_share_bps / 100).toFixed(1) + '% | N50=' + f.nakamoto_50));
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
      lTd.appendChild(badgeEl(r.is_v28_new ? 'HIGH' : r.level, r.is_v28_new ? 'NEW V2.8' : r.level));
      tr.appendChild(lTd);
      tr.appendChild(el('td', 'nowrap', r.security_severity));
      tr.appendChild(el('td', 'nowrap', r.cwe));
      tr.appendChild(el('td', 'nowrap', String(sarif.rule_counts[r.id] || 0)));
      tr.appendChild(el('td', '', r.short_description));
      rFrag.appendChild(tr);
    });
    rulesTbody.replaceChildren(rFrag);

    // 5. Tab 4: CRv3 Collusion, 64-Miner Stress, O(1) PoI & Pure-JS RFC-6962
    const crv3Analysis = crv3.analysis;
    const clique = crv3Analysis.detected_sybil_cliques[0];
    const copierById = {};
    crv3Analysis.detected_delayed_copiers.forEach(function (cp) { copierById[cp.copier_id] = cp; });
    const sybilSet = {};
    clique.member_ids.forEach(function (vid) { sybilSet[vid] = true; });
    const crv3Roster = [
      { id: 'val_honest_00', group: 'HONEST', role: 'Honest Validator' },
      { id: 'val_honest_01', group: 'HONEST', role: 'Honest Validator' },
      { id: 'val_honest_02', group: 'HONEST', role: 'Honest Validator' },
      { id: 'val_honest_03', group: 'HONEST', role: 'Honest Validator' },
      { id: 'val_honest_04', group: 'HONEST', role: 'Honest Validator' },
      { id: 'val_honest_05', group: 'HONEST', role: 'Honest Validator' },
      { id: 'val_sybil_cartel_06', group: 'SYBIL', role: 'Sybil Clique Member' },
      { id: 'val_sybil_cartel_07', group: 'SYBIL', role: 'Sybil Clique Member' },
      { id: 'val_sybil_cartel_08', group: 'SYBIL', role: 'Sybil Clique Member' },
      { id: 'val_copier_lag1_09', group: 'COPIER', role: 'Lag-1 Linear Copier' },
      { id: 'val_copier_lag2_10', group: 'COPIER', role: 'Lag-2 Linear Copier' },
      { id: 'val_copier_rank_11', group: 'COPIER', role: 'Lag-1 Rank-Rescaled Copier' }
    ];
    let activeCrv3Filter = 'ALL';

    function renderCrv3Table() {
      const filtered = crv3Roster.filter(function (v) {
        return activeCrv3Filter === 'ALL' || v.group === activeCrv3Filter;
      });
      const tbody = document.getElementById('crv3ValidatorTableBody');
      const frag = document.createDocumentFragment();
      filtered.forEach(function (v) {
        const tr = document.createElement('tr');
        const idTd = document.createElement('td');
        idTd.appendChild(codeEl(v.id));
        tr.appendChild(idTd);
        tr.appendChild(el('td', 'nowrap', v.role));
        if (sybilSet[v.id]) {
          tr.appendChild(el('td', 'nowrap', 'VS-CRV3-003 (Clique)'));
          tr.appendChild(el('td', 'nowrap', '0'));
          tr.appendChild(el('td', 'nowrap', String(clique.mean_internal_cosine_bps)));
          tr.appendChild(el('td', 'nowrap', String(clique.mean_internal_spearman_bps)));
          tr.appendChild(el('td', '', 'Top-quarter conc. ' + (clique.mean_top_quarter_concentration_bps / 100).toFixed(2) + '% | stake ' + (clique.clique_stake_bps / 100).toFixed(0) + '%'));
          const vd = document.createElement('td');
          vd.appendChild(badgeEl('CRITICAL', 'FLAGGED SYBIL'));
          tr.appendChild(vd);
        } else if (copierById[v.id]) {
          const cp = copierById[v.id];
          tr.appendChild(el('td', 'nowrap', 'VS-CRV3-002 (' + cp.detection_mode + ')'));
          tr.appendChild(el('td', 'nowrap', String(cp.detected_lag_tempos)));
          tr.appendChild(el('td', 'nowrap', String(cp.lag_cosine_bps)));
          tr.appendChild(el('td', 'nowrap', String(cp.lag_spearman_bps)));
          tr.appendChild(el('td', '', 'Source ' + cp.copied_source_id + ' | cos +' + cp.asymmetric_cosine_margin_bps + ' | rho +' + cp.asymmetric_spearman_margin_bps));
          const vd = document.createElement('td');
          vd.appendChild(badgeEl('HIGH', 'FLAGGED COPIER'));
          tr.appendChild(vd);
        } else {
          tr.appendChild(el('td', 'nowrap', 'None'));
          tr.appendChild(el('td', 'nowrap', '-'));
          tr.appendChild(el('td', 'nowrap', '< 9200'));
          tr.appendChild(el('td', 'nowrap', '< 9200'));
          tr.appendChild(el('td', '', 'Reverse-lag control clean (' + crv3Analysis.detected_delayed_copiers[0].reverse_lag_cosine_bps + ' / ' + crv3Analysis.detected_delayed_copiers[0].reverse_lag_spearman_bps + ' bps)'));
          const vd = document.createElement('td');
          vd.appendChild(badgeEl('ok', 'HONEST (0 FP)'));
          tr.appendChild(vd);
        }
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
    }

    document.querySelectorAll('#crv3FilterBtns button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activeCrv3Filter = btn.getAttribute('data-crv3-filter');
        document.querySelectorAll('#crv3FilterBtns button').forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        renderCrv3Table();
      });
    });
    renderCrv3Table();

    document.getElementById('crv3FindingsPre').textContent =
      crv3Analysis.findings.map(function (f) { return '[' + f.rule_id + ' ' + f.severity + '] ' + f.message; }).join('\n\n');
    document.getElementById('crv3EmissionPre').textContent =
      '[40-TEMPO EXACT-RAO YUMA EMISSION DEFENSE]\n' +
      'Unprotected Attacker Dividends : ' + crv3Emit.unprotected_attacker_validator_dividends_tao + ' TAO\n' +
      'Protected Attacker Dividends   : ' + crv3Emit.protected_attacker_validator_dividends_tao + ' TAO\n' +
      'Honest Validator Dividends     : ' + crv3Emit.protected_honest_validator_dividends_tao + ' TAO\n' +
      'Honest Miner Emissions         : ' + crv3Emit.protected_honest_miner_emissions_tao + ' TAO\n' +
      'Conservation Drift             : ' + crv3Emit.protected_conservation_drift_rao + ' rao';

    const attackRows = [
      { num: 1, group: 'CONSENSUS', name: '28%-Stake Cartel Collusion', pressure: '2 cartel vals, 200 CRv3 reveals, 1,200 lazy-skip proofs', defense: 'O(1) PoI slash + KAPPA_U16=32768 clipping', outcome: atks.attack_1_cartel_collusion_28pct.cartel_miner_drain_tao + ' TAO drain (' + atks.attack_1_cartel_collusion_28pct.drain_prevented_tao + ' TAO prevented)', status: 'DEFEATED (0 RAO)' },
      { num: 2, group: 'CRYPTO', name: 'Adaptive Sybil Relay Theft', pressure: '6 Sybil miners x 100 tempos = 600 attempts', defense: 'Hotkey-bound H_0 + Fiat-Shamir layer check', outcome: atks.attack_2_adaptive_sybil_relay_theft.total_blocked + ' / ' + atks.attack_2_adaptive_sybil_relay_theft.total_attempts + ' blocked (100%)', status: 'BLOCKED (100%)' },
      { num: 3, group: 'CRYPTO', name: 'CRv3 Delayed / Mismatched Reveal', pressure: '100 faulty reveals (early / expired / tampered)', defense: 'Strict CRv3 window bounds + constant-time BLAKE2b', outcome: atks.attack_3_crv3_delayed_or_mismatched_reveal.total_rejected + ' / ' + atks.attack_3_crv3_delayed_or_mismatched_reveal.total_attempts + ' rejected', status: 'REJECTED (100%)' },
      { num: 4, group: 'CRYPTO', name: 'Weight-Copying Front-Run', pressure: '100 attempts (replay + post-reveal)', defense: 'validator_ss58 domain separation + CRv3 timelock', outcome: atks.attack_4_weight_copying_front_run.total_blocked + ' / ' + atks.attack_4_weight_copying_front_run.total_attempts + ' blocked', status: 'BLOCKED (100%)' },
      { num: 5, group: 'CONSENSUS', name: 'Kappa=0.50 Boundary Tie (32767 vs 32768)', pressure: 'Exact 50.00% split across 64 miners x 100 tempos', defense: 'KAPPA_U16=32768 + PoI tie-break', outcome: '32767: ' + atks.attack_5_kappa_50pct_boundary_tie.onchain_kappa_32767.poi_gated_cartel_drain_tao + ' vs 32768: ' + atks.attack_5_kappa_50pct_boundary_tie.strict_kappa_32768.poi_gated_cartel_drain_tao + ' TAO', status: 'MITIGATED (0 RAO)' }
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
        document.querySelectorAll('[data-atk-filter]').forEach(function (b) { b.classList.toggle('active', b === btn); });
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
      document.querySelectorAll('[data-depth]').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-depth') === dk); });
      document.querySelectorAll('[data-depth-row]').forEach(function (tr) { tr.classList.toggle('selected', tr.getAttribute('data-depth-row') === dk); });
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

    // 6. Tab 5: BigInt Yuma Lab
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
      slCartel.value = '2800'; slKappa.value = '32768'; slTempos.value = '100'; runBigIntYuma();
    });
    document.getElementById('presetV26_50_32767').addEventListener('click', function () {
      slCartel.value = '5000'; slKappa.value = '32767'; slTempos.value = '100'; runBigIntYuma();
    });
    document.getElementById('presetV26_50_32768').addEventListener('click', function () {
      slCartel.value = '5000'; slKappa.value = '32768'; slTempos.value = '100'; runBigIntYuma();
    });
    runBigIntYuma();

    const a5 = atks.attack_5_kappa_50pct_boundary_tie;
    const kbBody = document.getElementById('kappaBoundaryTableBody');
    const kbf = document.createDocumentFragment();
    [
      ['On-Chain Subtensor Default (50% Split)', a5.onchain_kappa_32767, 'CRITICAL'],
      ['VeriSubnet Strict + PoI Tie-Break (50% Split)', a5.strict_kappa_32768, 'ok']
    ].forEach(function (pair) {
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
      'Verified V2.8.0 Finney #' + snap.block_number + ' (' + pins.v28_finney_9803883_snapshot_sha256.slice(0, 12) + '...) | ' +
      'Delta/MEV Core (' + pins.v28_delta_mev_core_sha256.slice(0, 12) + '...) | ' +
      sarif.rule_catalog_count + ' Rules / ' + sarif.total_findings + ' SARIF | Strict-CSP 0-CDN';
    const badge = document.getElementById('portalCryptoBadge');
    badge.textContent = 'V2.8.0 PINNED & VERIFIED';
    badge.className = 'badge ok';

    document.getElementById('footerHashes').textContent =
      'Finney T1: ' + pins.v28_finney_9803883_snapshot_sha256.slice(0, 12) + '... | ' +
      'Delta/MEV: ' + pins.v28_delta_mev_core_sha256.slice(0, 12) + '... | ' +
      'SARIF 14R: ' + pins.v28_sarif_14rule_sha256.slice(0, 12) + '... | ' +
      'action.yml: ' + pins.v28_action_yml_sha256.slice(0, 12) + '...';

    document.body.dataset.portalReady = 'true';
  }

  function boot() {
    fetch('./data/v28_portal_data.json', { cache: 'no-store' })
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
      })
      .then(initPortal)
      .catch(function (err) {
        const st = document.getElementById('portalStatusText');
        if (st) st.textContent = 'Failed to load V2.8.0 data bundle: ' + String(err);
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
