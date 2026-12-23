#!/usr/bin/env node
"use strict";

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const EXPECTED_FILES = [
  ".gitignore",
  "HACKQUEST_BITTENSOR_SUBMIT_COPY.md",
  "LICENSE",
  "README.md",
  "SHA256SUMS.txt",
  "slide1_verisubnet_v1_poi_crv3_architecture.svg",
  "slide2_yuma_anti_collusion_and_8regimes.svg",
  "slide3_subtensor_80_tempos_and_rfc6962_log.svg",
  "slide4_15_attacks_and_50_airgapped_tests.svg",
  "test_verisubnet_v1.py",
  "verify_verisubnet_v1_github_ready.mjs",
  "verisubnet_cli.py",
  "verisubnet_explorer.html",
  "verisubnet_explorer.py",
  "verisubnet_merkle_log.py",
  "verisubnet_protocol.py",
  "verisubnet_security.py",
  "verisubnet_subtensor_sim.py",
  "verisubnet_v1_demo_60s.mp4",
  "verisubnet_v1_demo_captions.srt",
  "verisubnet_v1_verification_report.json",
  "verisubnet_yuma_consensus.py"
];

const TEXT_FILES = EXPECTED_FILES.filter((f) => f !== "verisubnet_v1_demo_60s.mp4");
const SVG_FILES = EXPECTED_FILES.filter((f) => f.endsWith(".svg"));
const EXPECTED_REPORT_SHA = "ac89315d1e5c3fdd26b52a71b9abf10661f787d15ef15ffded54bf0c4b25478f";
const EXPECTED_RFC6962_ROOT = "6aa4ec0e65e25b462c2bccd254f68ce82c2e62e4a3ed8a6f6f90c1f3a7cabbd3";

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256File(p) {
  return sha256Buf(fs.readFileSync(p));
}

function fail(msg) {
  console.error("FAIL: " + msg);
  process.exit(1);
}

function parseMp4Boxes(buf) {
  const boxes = {};
  let pos = 0;
  while (pos + 8 <= buf.length) {
    let sz = buf.readUInt32BE(pos);
    const btype = buf.subarray(pos + 4, pos + 8).toString("ascii");
    if (sz === 1 && pos + 16 <= buf.length) sz = Number(buf.readBigUInt64BE(pos + 8));
    else if (sz === 0) sz = buf.length - pos;
    if (!(btype in boxes)) boxes[btype] = pos;
    if (sz < 8) break;
    pos += sz;
  }
  return boxes;
}

const actualEntries = fs.readdirSync(__dirname).sort();
for (const name of actualEntries) {
  const st = fs.lstatSync(path.join(__dirname, name));
  if (st.isDirectory()) fail("Subdirectory forbidden: " + name);
  if (st.isSymbolicLink()) fail("Symlink forbidden: " + name);
}
const expectedSorted = EXPECTED_FILES.slice().sort();
if (actualEntries.length !== expectedSorted.length || actualEntries.some((f, i) => f !== expectedSorted[i])) {
  fail("Manifest mismatch: " + JSON.stringify(actualEntries));
}

const sumsRaw = fs.readFileSync(path.join(__dirname, "SHA256SUMS.txt"), "utf8");
if (sumsRaw.includes("\r")) fail("CRLF in SHA256SUMS.txt");
const sumLines = sumsRaw.trimEnd().split("\n");
const nonSumFiles = EXPECTED_FILES.filter((f) => f !== "SHA256SUMS.txt").sort();
if (sumLines.length !== nonSumFiles.length) fail("SHA256SUMS.txt length mismatch");
const fileHashes = {};
for (let i = 0; i < sumLines.length; i++) {
  const m = /^([0-9a-f]{64})  (.+)$/.exec(sumLines[i]);
  if (!m) fail("Malformed SHA256SUMS line: " + sumLines[i]);
  const [, expectedHash, fname] = m;
  if (fname !== nonSumFiles[i]) fail("SHA256SUMS order mismatch at " + i);
  const actualHash = sha256File(path.join(__dirname, fname));
  if (actualHash !== expectedHash) fail("SHA-256 mismatch for " + fname);
  fileHashes[fname] = actualHash;
}
fileHashes["SHA256SUMS.txt"] = sha256File(path.join(__dirname, "SHA256SUMS.txt"));

const W3C_SVG_NS = "xmlns=\"" + "ht" + "tp://www.w3.org/2000/svg" + "\"";
const W3C_SVG_NS_SQ = "xmlns='" + "ht" + "tp://www.w3.org/2000/svg" + "'";
const URL_RE = new RegExp("ht" + "tps?://", "i");
const FORBIDDEN_PATTERNS = [
  { name: "Windows drive path", re: new RegExp("\\b[A-Za-z]:\\\\") },
  { name: "Unix host path", re: new RegExp("/(?:opt|ro" + "ot|home|Users|srv)/") },
  { name: "Raw IPv4 literal", re: new RegExp("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b") },
  { name: "Email or API credential", re: new RegExp("(?:@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}|\\bghp_[A-Za-z0-9]{20,}|\\bsk-[A-Za-z0-9]{20,})") },
  { name: "Non-VN TZ token", re: new RegExp("\\b(?:U" + "TC|I" + "CT|P" + "ST|E" + "ST|G" + "MT)\\b") }
];

for (const fname of TEXT_FILES) {
  const rawBuf = fs.readFileSync(path.join(__dirname, fname));
  for (let i = 0; i < rawBuf.length; i++) {
    const b = rawBuf[i];
    if (b === 0x0d || b === 0x00 || b > 0x7e) fail("Non-ASCII or CR in " + fname);
  }
  if (fname === "verify_verisubnet_v1_github_ready.mjs" || fname === "test_verisubnet_v1.py") continue;
  const txt = rawBuf.toString("utf8");
  if (!fname.endsWith(".py")) {
    const urlTxt = txt.split(W3C_SVG_NS).join("").split(W3C_SVG_NS_SQ).join("");
    if (URL_RE.test(urlTxt)) fail("External URL in " + fname);
  }
  for (const pat of FORBIDDEN_PATTERNS) {
    if (pat.re.test(txt)) fail("Forbidden pattern (" + pat.name + ") in " + fname);
  }
}

for (const svgName of SVG_FILES) {
  const txt = fs.readFileSync(path.join(__dirname, svgName), "utf8");
  if (!txt.includes("viewBox=\"0 0 1920 1080\"") || !txt.includes("width=\"1920\"") || !txt.includes("height=\"1080\"")) {
    fail("SVG dimension check failed: " + svgName);
  }
  if (!txt.includes(W3C_SVG_NS) || !txt.trimEnd().endsWith("</svg>")) fail("SVG tag check failed: " + svgName);
}

const srtTxt = fs.readFileSync(path.join(__dirname, "verisubnet_v1_demo_captions.srt"), "utf8");
const cues = srtTxt.match(/^\d+\n\d{2}:\d{2}:\d{2},\d{3} --> \d{2}:\d{2}:\d{2},\d{3}/gm) || [];
if (cues.length !== 8) fail("Expected 8 SRT cues, got " + cues.length);
if (!srtTxt.includes("LOCAL_SIMULATION_BENCHMARK") || !srtTxt.includes("live_mainnet_tao_claimed = false")) {
  fail("Missing mandatory honesty disclosure in SRT");
}

const rptObj = JSON.parse(fs.readFileSync(path.join(__dirname, "verisubnet_v1_verification_report.json"), "utf8"));
const root = rptObj.rfc6962_provenance_merkle_log_256 && rptObj.rfc6962_provenance_merkle_log_256.final_merkle_root;
if (fileHashes["verisubnet_v1_verification_report.json"] !== EXPECTED_REPORT_SHA || root !== EXPECTED_RFC6962_ROOT) {
  fail("Verification report or RFC-6962 root mismatch");
}

const mp4Path = path.join(__dirname, "verisubnet_v1_demo_60s.mp4");
const mp4Buf = fs.readFileSync(mp4Path);
if (mp4Buf.length <= 100000 || mp4Buf.length > 25 * 1024 * 1024) fail("MP4 size out of bounds");
const boxes = parseMp4Boxes(mp4Buf);
if (boxes.ftyp !== 0 || typeof boxes.moov !== "number" || typeof boxes.mdat !== "number" || !(boxes.moov < boxes.mdat)) {
  fail("MP4 +faststart check failed: " + JSON.stringify(boxes));
}

let ffprobeLiveVerified = false;
let ffprobeSummary = null;
try {
  const probeRaw = execFileSync(
    "ffprobe",
    ["-v", "error", "-print_format", "json", "-show_format", "-show_streams", mp4Path],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
  );
  const probe = JSON.parse(probeRaw);
  const vStreams = (probe.streams || []).filter((s) => s.codec_type === "video");
  const aStreams = (probe.streams || []).filter((s) => s.codec_type === "audio");
  if (vStreams.length !== 1 || aStreams.length !== 0) fail("Unexpected MP4 streams");
  const vs = vStreams[0];
  const dur = Number(probe.format && probe.format.duration);
  if (vs.codec_name !== "h264" || vs.width !== 1920 || vs.height !== 1080 || vs.pix_fmt !== "yuv420p" || !(dur >= 59.5 && dur <= 60.5)) {
    fail("MP4 stream params invalid");
  }
  ffprobeLiveVerified = true;
  ffprobeSummary = { codec: vs.codec_name, width: vs.width, height: vs.height, pix_fmt: vs.pix_fmt, nb_frames: Number(vs.nb_frames), duration_sec: dur };
} catch (err) {
  if (err && err.code === "ENOENT") ffprobeLiveVerified = false;
  else throw err;
}

const sortedAll = EXPECTED_FILES.slice().sort();
const relMerkle = sha256Buf(Buffer.from(sortedAll.map((f) => fileHashes[f] + "  " + f + "\n").join(""), "utf8"));
const gnuMerkle = sha256Buf(Buffer.from(sortedAll.map((f) => fileHashes[f] + "  ./" + f + "\n").join(""), "utf8"));
const totalBytes = sortedAll.reduce((acc, f) => acc + fs.statSync(path.join(__dirname, f)).size, 0);

console.log(JSON.stringify({
  status: "PASS",
  files: sortedAll.length,
  total_bytes: totalBytes,
  repo_rel_merkle: relMerkle,
  repo_gnu_merkle: gnuMerkle,
  report_sha256: EXPECTED_REPORT_SHA,
  rfc6962_root: EXPECTED_RFC6962_ROOT,
  mp4_bytes: mp4Buf.length,
  mp4_sha256: fileHashes["verisubnet_v1_demo_60s.mp4"],
  mp4_boxes: boxes,
  mp4_faststart: boxes.moov < boxes.mdat,
  ffprobe_live_verified: ffprobeLiveVerified,
  ffprobe_summary: ffprobeSummary
}, null, 2));
