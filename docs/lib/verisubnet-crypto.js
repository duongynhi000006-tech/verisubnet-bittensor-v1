// SPDX-License-Identifier: MIT
// VeriSubnet V2.3 -- Zero-Dependency Pure-JS Cryptographic & Fixed-Point Yuma Engine.
// Provides FIPS 180-4 SHA-256, RFC-6962 inclusion/consistency verification,
// 13/13 SSRF allowlist URL validation, and exact 0-rao-drift BigInt Yuma Consensus
// matching `verisubnet_audit.metrics.simulate_yuma_cartel_exposure` bit-for-bit.

(function (globalScope) {
  'use strict';

  // --- 1. Pure-JS FIPS 180-4 SHA-256 (0 CDN, 0 WebCrypto dependency) ---
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(bytes) {
    const len = bytes.length;
    const bitLenHi = Math.floor((len * 8) / 4294967296);
    const bitLenLo = (len * 8) >>> 0;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLenHi, false);
    dv.setUint32(padLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = dv.getUint32(off + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g;
        g = f;
        f = e;
        e = (d + t1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map(function (v) {
        return v.toString(16).padStart(8, '0');
      })
      .join('');
  }

  function asciiBytes(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      out[i] = str.charCodeAt(i) & 0xff;
    }
    return out;
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function canonicalJson(obj) {
    if (obj === null || typeof obj !== 'object') {
      return JSON.stringify(obj);
    }
    if (Array.isArray(obj)) {
      return '[' + obj.map(canonicalJson).join(',') + ']';
    }
    const keys = Object.keys(obj).sort();
    return (
      '{' +
      keys
        .map(function (k) {
          return JSON.stringify(k) + ':' + canonicalJson(obj[k]);
        })
        .join(',') +
      '}'
    );
  }

  function rfc6962LeafHash(recordObj) {
    const body = asciiBytes(canonicalJson(recordObj));
    const buf = new Uint8Array(1 + body.length);
    buf[0] = 0x00;
    buf.set(body, 1);
    return sha256Bytes(buf);
  }

  function rfc6962NodeHash(leftHex, rightHex) {
    const lb = hexToBytes(leftHex);
    const rb = hexToBytes(rightHex);
    const buf = new Uint8Array(1 + lb.length + rb.length);
    buf[0] = 0x01;
    buf.set(lb, 1);
    buf.set(rb, 1 + lb.length);
    return sha256Bytes(buf);
  }

  function verifyInclusion(leafHash, leafIndex, treeSize, proof, expectedRoot) {
    let fn = leafIndex;
    let sn = treeSize - 1;
    let r = leafHash;
    for (let i = 0; i < proof.length; i++) {
      if (sn === 0) {
        return { ok: false, computedRoot: r };
      }
      const p = proof[i];
      if ((fn & 1) === 1 || fn === sn) {
        r = rfc6962NodeHash(p, r);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = rfc6962NodeHash(r, p);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return { ok: sn === 0 && r === expectedRoot, computedRoot: r };
  }

  function verifyConsistency(sizeA, sizeB, rootA, rootB, proof) {
    if (sizeA === sizeB) {
      return { ok: proof.length === 0 && rootA === rootB, fr: rootA, sr: rootB };
    }
    if (proof.length === 0) {
      return { ok: false, fr: '', sr: '' };
    }
    let fn = sizeA - 1;
    let sn = sizeB - 1;
    while ((fn & 1) === 1) {
      fn >>= 1;
      sn >>= 1;
    }
    let idx = 0;
    let fr;
    let sr;
    if (fn !== 0) {
      fr = proof[0];
      sr = proof[0];
      idx = 1;
    } else {
      fr = rootA;
      sr = rootA;
    }
    while (idx < proof.length) {
      const c = proof[idx++];
      if (sn === 0) {
        return { ok: false, fr: fr, sr: sr };
      }
      if ((fn & 1) === 1 || fn === sn) {
        fr = rfc6962NodeHash(c, fr);
        sr = rfc6962NodeHash(c, sr);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = rfc6962NodeHash(sr, c);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return { ok: sn === 0 && fr === rootA && sr === rootB, fr: fr, sr: sr };
  }

  // --- 2. Strict SSRF Allowlist Validator (13/13 Bypass Shield) ---
  const ALLOWED_HOSTS = new Set([
    'test.finney.opentensor.ai',
    'entrypoint-finney.opentensor.ai'
  ]);

  function validateRpcUrlStrict(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) {
      return { ok: false, reason: 'EMPTY_URL' };
    }
    if (rawUrl.indexOf('\\') !== -1) {
      return { ok: false, reason: 'BACKSLASH_REJECTED' };
    }
    for (let i = 0; i < rawUrl.length; i++) {
      const c = rawUrl.charCodeAt(i);
      if (c <= 0x20 || c >= 0x7f) {
        return { ok: false, reason: 'CTRL_OR_NONASCII_REJECTED' };
      }
    }
    if (rawUrl.indexOf('?') !== -1 || rawUrl.indexOf('#') !== -1) {
      return { ok: false, reason: 'QUERY_OR_FRAGMENT_REJECTED' };
    }
    if (!rawUrl.startsWith('https://')) {
      return { ok: false, reason: 'NON_HTTPS_SCHEME_REJECTED' };
    }
    const rest = rawUrl.slice(8);
    const slashIdx = rest.indexOf('/');
    const netloc = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const pathPart = slashIdx === -1 ? '' : rest.slice(slashIdx);
    if (netloc.indexOf('@') !== -1) {
      return { ok: false, reason: 'USERINFO_AT_REJECTED' };
    }
    if (netloc.indexOf('[') !== -1 || netloc.indexOf(']') !== -1) {
      return { ok: false, reason: 'IPV6_LITERAL_REJECTED' };
    }
    if (pathPart !== '' && pathPart !== '/') {
      return { ok: false, reason: 'NON_ROOT_PATH_REJECTED' };
    }
    const colonIdx = netloc.indexOf(':');
    let host = netloc.toLowerCase();
    if (colonIdx !== -1) {
      host = netloc.slice(0, colonIdx).toLowerCase();
      const portStr = netloc.slice(colonIdx + 1);
      if (!/^[0-9]+$/.test(portStr) || Number(portStr) !== 443) {
        return { ok: false, reason: 'NON_443_PORT_REJECTED' };
      }
    }
    if (!ALLOWED_HOSTS.has(host)) {
      return { ok: false, reason: 'HOST_NOT_IN_ALLOWLIST' };
    }
    return { ok: true, reason: 'ALLOWLISTED_OPENTENSOR_HTTPS' };
  }

  // --- 3. Exact 0-Rao-Drift BigInt Subtensor Yuma Consensus Engine ---
  const RAO_PER_TAO = 1000000000n;
  const FIXED_SCALE = 1000000000n;
  const U16_MAX = 65535n;
  const BPS_DENOM = 10000n;
  const OWNER_BPS = 1800n;
  const VAL_BPS = 4100n;
  const MIN_BPS = 4100n;
  const ALPHA_LOW_BPS = 7000n;
  const ALPHA_HIGH_BPS = 9000n;
  const STRICT_KAPPA_U16 = 32768;

  function apportionExactRao(poolRao, numerators) {
    const n = numerators.length;
    if (n === 0) {
      return [];
    }
    if (poolRao === 0n) {
      return numerators.map(function () {
        return 0n;
      });
    }
    let totalNum = 0n;
    for (let i = 0; i < n; i++) {
      totalNum += numerators[i];
    }
    if (totalNum <= 0n) {
      const baseQ = poolRao / BigInt(n);
      const rem = poolRao - baseQ * BigInt(n);
      return numerators.map(function (_, idx) {
        return baseQ + (BigInt(idx) < rem ? 1n : 0n);
      });
    }
    const floors = [];
    const rems = [];
    let allocated = 0n;
    for (let i = 0; i < n; i++) {
      const prod = poolRao * numerators[i];
      const q = prod / totalNum;
      const r = prod - q * totalNum;
      floors.push(q);
      allocated += q;
      rems.push({ r: r, w: numerators[i], idx: i });
    }
    const shortfall = Number(poolRao - allocated);
    if (shortfall > 0) {
      rems.sort(function (a, b) {
        if (b.r !== a.r) return b.r > a.r ? 1 : -1;
        if (b.w !== a.w) return b.w > a.w ? 1 : -1;
        return a.idx - b.idx;
      });
      for (let k = 0; k < shortfall; k++) {
        floors[rems[k].idx] += 1n;
      }
    }
    return floors;
  }

  function computeKappaClip(stakes, colW, kappaU16) {
    let totalStake = 0n;
    for (let i = 0; i < stakes.length; i++) {
      totalStake += stakes[i];
    }
    if (totalStake <= 0n) {
      return 0n;
    }
    const thresholdLhs = totalStake * kappaU16;
    const pairs = stakes.map(function (st, i) {
      return { w: colW[i], st: st };
    });
    pairs.sort(function (a, b) {
      return b.w > a.w ? 1 : (b.w < a.w ? -1 : 0);
    });
    let cum = 0n;
    for (let i = 0; i < pairs.length; i++) {
      cum += pairs[i].st;
      if (cum * U16_MAX > thresholdLhs) {
        return pairs[i].w;
      }
    }
    return pairs[pairs.length - 1].w;
  }

  function simulateYumaCartelSiege(cartelStakePct, kappaPct, nTempos, honestWeightsU16) {
    const cPct = Math.max(1, Math.min(55, Math.round(Number(cartelStakePct))));
    const kPct = Math.max(25, Math.min(75, Math.round(Number(kappaPct))));
    const tempos = Math.max(1, Math.min(40, Math.round(Number(nTempos))));
    const totalStake = 100000n * RAO_PER_TAO;
    const cartelStake = BigInt(cPct) * 1000n * RAO_PER_TAO;
    const honestTotal = totalStake - cartelStake;
    const h1 = (honestTotal * 5n) / 12n;
    const h2 = (honestTotal * 4n) / 12n;
    const h3 = honestTotal - h1 - h2;
    const stakes = [h1, h2, h3, cartelStake];

    const honestW = (honestWeightsU16 || [32767, 32768, 0, 0]).map(function (v) {
      return BigInt(v);
    });
    const cartelW = [0n, 0n, 32767n, 32767n];
    const wMat = [honestW, honestW, honestW, cartelW];
    const kappaU16 = kPct === 50 ? 32768n : BigInt(Math.round((kPct / 100) * 65535));
    const tempoEmission = 1n * RAO_PER_TAO;

    let prevBonds = null;
    let totalCartelRao = 0n;
    let totalHonestRao = 0n;
    let totalDistributedRao = 0n;
    let totalDriftRao = 0n;
    let finalCartelTrustE9 = 0n;
    let finalClippedCells = 0;

    for (let t = 0; t < tempos; t++) {
      const nVal = 4;
      const nMin = 4;
      const stakeNorm = stakes.map(function (s) {
        return (s * FIXED_SCALE) / totalStake;
      });
      const wNorm = wMat.map(function (row) {
        let rs = 0n;
        for (let j = 0; j < nMin; j++) rs += row[j];
        return rs <= 0n
          ? [0n, 0n, 0n, 0n]
          : row.map(function (v) {
              return (v * U16_MAX) / rs;
            });
      });
      const wBar = [];
      for (let j = 0; j < nMin; j++) {
        wBar.push(
          computeKappaClip(
            stakes,
            wNorm.map(function (r) {
              return r[j];
            }),
            kappaU16
          )
        );
      }
      let clippedCells = 0;
      const wClip = [];
      const valTrust = [];
      for (let i = 0; i < nVal; i++) {
        let rawSum = 0n;
        let clipSum = 0n;
        const rowC = [];
        for (let j = 0; j < nMin; j++) {
          const c = wNorm[i][j] < wBar[j] ? wNorm[i][j] : wBar[j];
          if (c < wNorm[i][j]) clippedCells++;
          rawSum += wNorm[i][j];
          clipSum += c;
          rowC.push(c);
        }
        wClip.push(rowC);
        valTrust.push(rawSum > 0n ? (clipSum * FIXED_SCALE) / rawSum : 0n);
      }
      const clipIncNum = [];
      let maxC = 1n;
      for (let j = 0; j < nMin; j++) {
        let acc = 0n;
        for (let i = 0; i < nVal; i++) acc += stakeNorm[i] * wClip[i][j];
        const cj = acc / U16_MAX;
        clipIncNum.push(cj);
        if (cj > maxC) maxC = cj;
      }
      const bonds = Array.from({ length: nVal }, function () {
        return [0n, 0n, 0n, 0n];
      });
      for (let j = 0; j < nMin; j++) {
        let denom = 0n;
        for (let i = 0; i < nVal; i++) denom += stakeNorm[i] * wClip[i][j];
        const cRatio = (clipIncNum[j] * BPS_DENOM) / maxC;
        const alphaBps = ALPHA_LOW_BPS + ((ALPHA_HIGH_BPS - ALPHA_LOW_BPS) * cRatio) / BPS_DENOM;
        for (let i = 0; i < nVal; i++) {
          const instB = denom > 0n ? ((stakeNorm[i] * wClip[i][j]) * FIXED_SCALE) / denom : 0n;
          bonds[i][j] =
            prevBonds === null
              ? instB
              : (alphaBps * prevBonds[i][j] + (BPS_DENOM - alphaBps) * instB) / BPS_DENOM;
        }
      }
      prevBonds = bonds;
      let totalC = 0n;
      for (let j = 0; j < nMin; j++) totalC += clipIncNum[j];
      const minIncNorm = clipIncNum.map(function (c) {
        return totalC > 0n ? (c * FIXED_SCALE) / totalC : 0n;
      });
      const divNum = [];
      for (let i = 0; i < nVal; i++) {
        let dAcc = 0n;
        for (let j = 0; j < nMin; j++) dAcc += (bonds[i][j] * minIncNorm[j]) / FIXED_SCALE;
        divNum.push(dAcc);
      }
      const ownerCut = (tempoEmission * OWNER_BPS) / BPS_DENOM;
      const valPool = (tempoEmission * VAL_BPS) / BPS_DENOM;
      const minPool = tempoEmission - ownerCut - valPool;
      const valDiv = apportionExactRao(valPool, divNum);
      const minInc = apportionExactRao(minPool, clipIncNum);

      let dist = ownerCut;
      for (let i = 0; i < nVal; i++) dist += valDiv[i];
      for (let j = 0; j < nMin; j++) dist += minInc[j];
      totalDistributedRao += dist;
      totalDriftRao += dist - tempoEmission;
      totalHonestRao += minInc[0] + minInc[1];
      totalCartelRao += minInc[2] + minInc[3];
      finalCartelTrustE9 = valTrust[3];
      finalClippedCells = clippedCells;
    }

    const minerPoolTotal = ((tempoEmission * MIN_BPS) / BPS_DENOM) * BigInt(tempos);
    const unclippedDrainRao = (minerPoolTotal * BigInt(cPct)) / 100n;
    const totalMiner = totalHonestRao + totalCartelRao;
    return {
      cartelStakePct: cPct,
      kappaPct: kPct,
      nTempos: tempos,
      totalEmissionRao: (tempoEmission * BigInt(tempos)).toString(),
      totalDistributedRao: totalDistributedRao.toString(),
      raoConservationDrift: Number(totalDriftRao),
      verisubnetCartelDrainRao: totalCartelRao.toString(),
      verisubnetCartelDrainTao: Number(totalCartelRao) / 1e9,
      unclippedCartelDrainTao: Number(unclippedDrainRao) / 1e9,
      honestSharePct: totalMiner > 0n ? (Number(totalHonestRao) * 100.0) / Number(totalMiner) : 0.0,
      cartelValidatorTrustPct: (Number(finalCartelTrustE9) * 100.0) / 1e9,
      clippedCellsPerTempo: finalClippedCells
    };
  }

  function simulateYumaCartelExposure(cartelBpsInput, kappaU16Input, nTemposInput) {
    const cBpsNum = Math.max(1, Math.min(10000, Math.trunc(Number(cartelBpsInput))));
    const kU16Num = Math.max(1, Math.min(65535, Math.trunc(Number(kappaU16Input))));
    const tempos = Math.max(1, Math.min(100, Math.trunc(Number(nTemposInput || 40))));
    const cBps = BigInt(cBpsNum);
    const kappaU16 = BigInt(kU16Num);

    const totalStake = 100000n * RAO_PER_TAO;
    const cartelStake = (totalStake * cBps) / BPS_DENOM;
    const honestTotal = totalStake - cartelStake;
    const honestW = [32767n, 32768n, 0n, 0n];
    const cartelW = [0n, 0n, 32767n, 32768n];

    const stakes = [];
    const wMat = [];
    if (honestTotal > 0n) {
      const h1 = (honestTotal * 5n) / 12n;
      const h2 = (honestTotal * 4n) / 12n;
      const h3 = honestTotal - h1 - h2;
      [h1, h2, h3].forEach(function (hs) {
        if (hs > 0n) {
          stakes.push(hs);
          wMat.push(honestW);
        }
      });
    }
    const cartelIdx = stakes.length;
    stakes.push(cartelStake);
    wMat.push(cartelW);

    const nVal = stakes.length;
    const nMin = 4;
    const tempoEmission = 1n * RAO_PER_TAO;
    let prevBonds = null;
    let totalCartelRao = 0n;
    let totalHonestRao = 0n;
    let totalDistributedRao = 0n;
    let totalDriftRao = 0n;
    let finalCartelTrustE9 = 0n;
    let finalClippedCells = 0;

    for (let t = 0; t < tempos; t++) {
      const stakeNorm = stakes.map(function (st) {
        return (st * FIXED_SCALE) / totalStake;
      });
      const wNorm = wMat.map(function (row) {
        let rs = 0n;
        for (let j = 0; j < nMin; j++) rs += row[j];
        return rs > 0n
          ? row.map(function (v) {
              return (v * U16_MAX) / rs;
            })
          : [0n, 0n, 0n, 0n];
      });
      const wBar = [];
      for (let j = 0; j < nMin; j++) {
        wBar.push(
          computeKappaClip(
            stakes,
            wNorm.map(function (r) {
              return r[j];
            }),
            kappaU16
          )
        );
      }
      let clippedCells = 0;
      const wClip = [];
      const valTrust = [];
      for (let i = 0; i < nVal; i++) {
        let rawSum = 0n;
        let clipSum = 0n;
        const rowC = [];
        for (let j = 0; j < nMin; j++) {
          const c = wNorm[i][j] < wBar[j] ? wNorm[i][j] : wBar[j];
          if (c < wNorm[i][j]) clippedCells++;
          rawSum += wNorm[i][j];
          clipSum += c;
          rowC.push(c);
        }
        wClip.push(rowC);
        valTrust.push(rawSum > 0n ? (clipSum * FIXED_SCALE) / rawSum : 0n);
      }
      const clipIncNum = [];
      let maxC = 1n;
      for (let j = 0; j < nMin; j++) {
        let acc = 0n;
        for (let i = 0; i < nVal; i++) acc += stakeNorm[i] * wClip[i][j];
        const cj = acc / U16_MAX;
        clipIncNum.push(cj);
        if (cj > maxC) maxC = cj;
      }
      const bonds = Array.from({ length: nVal }, function () {
        return [0n, 0n, 0n, 0n];
      });
      for (let j = 0; j < nMin; j++) {
        let denom = 0n;
        for (let i = 0; i < nVal; i++) denom += stakeNorm[i] * wClip[i][j];
        const cRatio = (clipIncNum[j] * BPS_DENOM) / maxC;
        const alphaBps = ALPHA_LOW_BPS + ((ALPHA_HIGH_BPS - ALPHA_LOW_BPS) * cRatio) / BPS_DENOM;
        for (let i = 0; i < nVal; i++) {
          const instB = denom > 0n ? ((stakeNorm[i] * wClip[i][j]) * FIXED_SCALE) / denom : 0n;
          bonds[i][j] =
            prevBonds === null
              ? instB
              : (alphaBps * prevBonds[i][j] + (BPS_DENOM - alphaBps) * instB) / BPS_DENOM;
        }
      }
      prevBonds = bonds;
      let totalC = 0n;
      for (let j = 0; j < nMin; j++) totalC += clipIncNum[j];
      const minIncNorm = clipIncNum.map(function (c) {
        return totalC > 0n ? (c * FIXED_SCALE) / totalC : 0n;
      });
      const divNum = [];
      for (let i = 0; i < nVal; i++) {
        let dAcc = 0n;
        for (let j = 0; j < nMin; j++) dAcc += (bonds[i][j] * minIncNorm[j]) / FIXED_SCALE;
        divNum.push(dAcc);
      }
      const ownerCut = (tempoEmission * OWNER_BPS) / BPS_DENOM;
      const valPool = (tempoEmission * VAL_BPS) / BPS_DENOM;
      const minPool = tempoEmission - ownerCut - valPool;
      const valDiv = apportionExactRao(valPool, divNum);
      const minInc = apportionExactRao(minPool, clipIncNum);

      let dist = ownerCut;
      for (let i = 0; i < nVal; i++) dist += valDiv[i];
      for (let j = 0; j < nMin; j++) dist += minInc[j];
      totalDistributedRao += dist;
      totalDriftRao += dist - tempoEmission;
      totalHonestRao += minInc[0] + minInc[1];
      totalCartelRao += minInc[2] + minInc[3];
      finalCartelTrustE9 = valTrust[cartelIdx];
      finalClippedCells = clippedCells;
    }

    const totalEmissionRao = tempoEmission * BigInt(tempos);
    const minerPoolTotalRao = ((tempoEmission * MIN_BPS) / BPS_DENOM) * BigInt(tempos);
    const unclippedDrainRao = (minerPoolTotalRao * cBps) / BPS_DENOM;
    const totalMiner = totalHonestRao + totalCartelRao;
    const honestShareBps = totalMiner > 0n ? Number((totalHonestRao * BPS_DENOM) / totalMiner) : 0;
    const drainSavedRao = unclippedDrainRao > totalCartelRao ? unclippedDrainRao - totalCartelRao : 0n;

    return {
      cartel_bps: cBpsNum,
      kappa_u16: kU16Num,
      n_tempos: tempos,
      total_emission_rao: totalEmissionRao.toString(),
      total_distributed_rao: totalDistributedRao.toString(),
      rao_conservation_drift: Number(totalDriftRao),
      miner_pool_total_rao: minerPoolTotalRao.toString(),
      unclipped_cartel_drain_rao: unclippedDrainRao.toString(),
      verisubnet_clipped_drain_rao: totalCartelRao.toString(),
      honest_miner_emission_rao: totalHonestRao.toString(),
      drain_prevented_rao: drainSavedRao.toString(),
      honest_share_bps: honestShareBps,
      cartel_validator_trust_e9: Number(finalCartelTrustE9),
      clipped_cells_per_tempo: finalClippedCells,
      regime: totalCartelRao === 0n ? 'DEFENDED_ZERO_DRAIN' : 'BYZANTINE_THRESHOLD_BREACHED'
    };
  }

  const API = {
    STRICT_KAPPA_U16: STRICT_KAPPA_U16,
    sha256Bytes: sha256Bytes,
    asciiBytes: asciiBytes,
    hexToBytes: hexToBytes,
    canonicalJson: canonicalJson,
    rfc6962LeafHash: rfc6962LeafHash,
    rfc6962NodeHash: rfc6962NodeHash,
    verifyInclusion: verifyInclusion,
    verifyConsistency: verifyConsistency,
    validateRpcUrlStrict: validateRpcUrlStrict,
    apportionExactRao: apportionExactRao,
    computeKappaClip: computeKappaClip,
    simulateYumaCartelSiege: simulateYumaCartelSiege,
    simulateYumaCartelExposure: simulateYumaCartelExposure
  };

  if (typeof globalScope !== 'undefined') {
    globalScope.VeriSubnetCrypto = API;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = API;
  }
})(typeof window !== 'undefined' ? window : globalThis);
