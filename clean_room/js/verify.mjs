#!/usr/bin/env node
// TaiSeal JavaScript verifier (Node 18+, node: builtins only).
// Originally written clean-room from the spec and fixtures (see docs/INDEPENDENT_VERIFICATION.md).
// Aligned with docs/CONFORMANCE_SPEC.md (Conformance Spec v1).

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import process from 'node:process';

const GENESIS_PREV_HASH = '0'.repeat(64);
const DEV_SECRET = Buffer.from('orthogonal-gate-dev-key-v1', 'utf8');
const LOG_REQUIRED_FIELDS = ['seq', 'prev_hash', 'event', 'input_hash', 'state', 'ts', 'sig', 'hash'];
const LOG_HASH_FIELDS = ['seq', 'prev_hash', 'event', 'input_hash', 'state', 'ts'];
const VALID_STATES = new Set(['Idle', 'Admitted', 'Actuating', 'Abort']);

const VALID_TRANSITIONS = new Map([
  ['Idle:Admit', 'Admitted'],
  ['Admitted:Actuate', 'Actuating'],
  ['Actuating:Complete', 'Idle'],
  ['Idle:Abort', 'Abort'],
  ['Admitted:Abort', 'Abort'],
  ['Actuating:Abort', 'Abort'],
]);

class VerifyError extends Error {
  constructor(code, detail) {
    super(detail === undefined ? code : code + ':' + detail);
    this.code = code;
  }
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// Python repr of a dict key list, e.g. ['sig', 'ts'] (keys are strings in JSON objects).
function pyListRepr(keys) {
  return '[' + keys.map((k) => "'" + k.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'").join(', ') + ']';
}

function pyStrRepr(v) {
  if (typeof v !== 'string') return String(v);
  return "'" + v.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
}

// Canonical JSON matching Python json.dumps(value, sort_keys=True, separators=(",", ":")).
function escapeString(s) {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (c === 0x08) out += '\\b';
    else if (c === 0x09) out += '\\t';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0c) out += '\\f';
    else if (c === 0x0d) out += '\\r';
    else if (c < 0x20 || c > 0x7e) {
      if (c > 0xffff) {
        const v = c - 0x10000;
        const hi = 0xd800 + (v >> 10);
        const lo = 0xdc00 + (v & 0x3ff);
        out += '\\u' + hi.toString(16).padStart(4, '0') + '\\u' + lo.toString(16).padStart(4, '0');
      } else {
        out += '\\u' + c.toString(16).padStart(4, '0');
      }
    } else out += ch;
  }
  return out + '"';
}

function canonicalJson(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'string') return escapeString(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return Number.isNaN(value) ? 'NaN' : (value > 0 ? 'Infinity' : '-Infinity');
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new Error('integer outside the safe range; canonical form not reproduced');
    }
    if (Number.isInteger(value)) return String(value);
    throw new Error('non-integer number; canonical form not reproduced');
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort((a, b) => compareCodePoints(a, b));
    return '{' + keys.map((k) => escapeString(k) + ':' + canonicalJson(value[k])).join(',') + '}';
  }
  throw new Error('unsupported value in canonical JSON');
}

function compareCodePoints(a, b) {
  const aa = Array.from(a);
  const bb = Array.from(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
}

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

// Log mode preimage: exactly the six body fields (spec section 4.2).
function logReceiptHash(entry) {
  const body = {};
  for (const k of LOG_HASH_FIELDS) body[k] = entry[k];
  return sha256Hex(canonicalJson(body));
}

// Checkpoint mode preimage: every field except hash and sig (spec section 4.3).
function checkpointReceiptHash(receipt) {
  const body = {};
  for (const [k, v] of Object.entries(receipt)) {
    if (k === 'hash' || k === 'sig') continue;
    body[k] = v;
  }
  return sha256Hex(canonicalJson(body));
}

function computeSig(digestHex) {
  return createHmac('sha256', DEV_SECRET).update(digestHex, 'utf8').digest('hex');
}

function readText(filePath) {
  return readFileSync(filePath).toString('utf8');
}

function isFile(filePath) {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function pySplitLines(text) {
  // Approximation of str.splitlines for LF, CRLF and CR.
  if (text.length === 0) return [];
  const parts = text.split(/\r\n|\r|\n/);
  if (parts.length > 0 && parts[parts.length - 1] === '' && /(\r\n|\r|\n)$/.test(text)) parts.pop();
  return parts;
}

// ---------------- Log mode (verify.py) ----------------

function verifyChain(logPath) {
  if (!isFile(logPath)) return [false, 'MISSING_FILE: ' + logPath];
  const text = readText(logPath);
  if (text.length > 0 && text.charCodeAt(0) === 0xfeff) {
    return [false, 'LINE_0_JSON_ERROR: Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)'];
  }
  const rawLines = pySplitLines(text).map((l) => l.trim()).filter((l) => l.length > 0);
  if (rawLines.length === 0) return [false, 'EMPTY_CHAIN: no receipts found'];

  let expectedSeq = 0;
  let expectedPrev = GENESIS_PREV_HASH;
  let currentState = 'Idle';
  const seenInputHashes = new Set();

  for (let idx = 0; idx < rawLines.length; idx++) {
    let entry;
    if (idx === 0 && readText(logPath).charCodeAt(0) === 0xfeff) {
      return [false, 'LINE_0_JSON_ERROR: Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)'];
    }
    try {
      entry = JSON.parse(rawLines[idx]);
    } catch (err) {
      const bom = idx === 0 && readText(logPath).charCodeAt(0) === 0xfeff;
      const msg = bom
        ? 'Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)'
        : (err && err.message ? err.message : String(err));
      return [false, 'LINE_' + idx + '_JSON_ERROR: ' + msg];
    }
    if (!isPlainObject(entry)) return [false, 'LINE_' + idx + '_SCHEMA_ERROR: entry must be a JSON object'];

    const missing = LOG_REQUIRED_FIELDS.filter((k) => !(k in entry));
    if (missing.length > 0) {
      return [false, 'SEQ_' + expectedSeq + '_SCHEMA_ERROR: missing fields ' + pyListRepr(missing)];
    }

    const seq = entry.seq;
    if (typeof seq !== 'number' || !Number.isInteger(seq)) {
      return [false, 'LINE_' + idx + '_SEQ_TYPE_ERROR: seq must be strict int'];
    }
    if (seq !== expectedSeq) {
      return [false, 'SEQ_' + seq + '_BAD_SEQ: expected monotonic seq ' + expectedSeq + ', got ' + seq];
    }
    if (entry.prev_hash !== expectedPrev) {
      return [false, 'SEQ_' + seq + '_BROKEN_CHAIN: expected prev_hash ' + expectedPrev.slice(0, 12) +
        '..., got ' + String(entry.prev_hash).slice(0, 12) + '...'];
    }

    const event = entry.event;
    const nextState = entry.state;
    if (typeof nextState !== 'string' || !VALID_STATES.has(nextState)) {
      return [false, 'SEQ_' + seq + '_INVALID_STATE: unknown state ' + pyStrRepr(nextState)];
    }
    if (currentState === 'Abort') {
      return [false, 'SEQ_' + seq + '_POST_ABORT_EXIT: Abort is absorbing; rejected event=' +
        pyStrRepr(event) + ' -> state=' + pyStrRepr(nextState)];
    }
    const expectedNext = typeof event === 'string' ? VALID_TRANSITIONS.get(currentState + ':' + event) : undefined;
    if (expectedNext === undefined || expectedNext !== nextState) {
      return [false, 'SEQ_' + seq + '_ILLEGAL_TRANSITION: ' + currentState + ' --' + event + '--> ' + nextState + ' not allowed'];
    }

    const inputHash = entry.input_hash;
    if (typeof inputHash !== 'string' || inputHash.length !== 64) {
      return [false, 'SEQ_' + seq + '_INVALID_INPUT_HASH: must be 64-char hex SHA-256'];
    }
    if (event === 'Admit') {
      if (seenInputHashes.has(inputHash)) {
        return [false, 'SEQ_' + seq + '_REPLAY_DETECTED: duplicate input_hash ' + inputHash.slice(0, 12) + '...'];
      }
      seenInputHashes.add(inputHash);
    }

    const recomputed = logReceiptHash(entry);
    if (entry.hash !== recomputed) {
      return [false, 'SEQ_' + seq + '_HASH_MISMATCH: expected ' + recomputed.slice(0, 12) + '..., got ' +
        String(entry.hash).slice(0, 12) + '... (tampered payload or field)'];
    }

    const expectedSig = computeSig(recomputed);
    const got = Buffer.from(String(entry.sig), 'utf8');
    const want = Buffer.from(expectedSig, 'utf8');
    if (got.length !== want.length || !timingSafeEqual(got, want)) {
      return [false, 'SEQ_' + seq + '_BAD_SIG: signature verification failed'];
    }

    expectedSeq += 1;
    expectedPrev = entry.hash;
    currentState = nextState;
  }

  return [true, 'PASS: ' + rawLines.length + ' receipts verified | final_state=' + currentState +
    ' | head=' + String(expectedPrev).slice(0, 12) + '...'];
}

function runLogMode(logPath) {
  const [ok, msg] = verifyChain(logPath);
  console.log(msg);
  return ok ? 0 : 1;
}

// ---------------- Checkpoint mode (checkpoint.py verify) ----------------

function loadJsonl(path) {
  const text = readText(path);
  if (text.length > 0 && text.charCodeAt(0) === 0xfeff) {
    throw new VerifyError('ERR_JSON_DECODE', path + ':1:Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)');
  }
  const receipts = [];
  const lines = pySplitLines(text);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    let obj;
    if (i === 0 && readText(path).charCodeAt(0) === 0xfeff) {
      throw new VerifyError('ERR_JSON_DECODE', path + ':1:Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)');
    }
    try {
      obj = JSON.parse(line);
    } catch (err) {
      const bom = i === 0 && readText(path).charCodeAt(0) === 0xfeff;
      const msg = bom
        ? 'Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)'
        : (err && err.message ? err.message : String(err));
      throw new VerifyError('ERR_JSON_DECODE', path + ':' + (i + 1) + ':' + msg);
    }
    if (!isPlainObject(obj)) throw new VerifyError('ERR_SCHEMA_TYPE', path + ':' + (i + 1) + ':expected object');
    receipts.push(obj);
  }
  if (receipts.length === 0) throw new VerifyError('ERR_EMPTY_LOG', path);
  return receipts;
}

function pyEq(a, b) {
  // Python equality for seq values: 3 == 3.0 is true; booleans compare as 0/1.
  return a === b;
}

function verifyChainSlice(receipts, label) {
  for (let idx = 0; idx < receipts.length; idx++) {
    const rec = receipts[idx];
    const expectedSeq = receipts[0].seq + idx;
    if (!pyEq(rec.seq, expectedSeq)) {
      throw new VerifyError('ERR_BAD_SEQ', label + ':expected ' + expectedSeq + ', got ' + rec.seq);
    }
    if (typeof rec.hash !== 'string' || rec.hash.length !== 64) {
      throw new VerifyError('ERR_HASH_FORMAT', label + ':seq=' + rec.seq);
    }
    if (idx > 0 && rec.prev_hash !== receipts[idx - 1].hash) {
      throw new VerifyError('ERR_BROKEN_CHAIN', label + ':seq=' + rec.seq);
    }
    if (checkpointReceiptHash(rec) !== rec.hash) {
      throw new VerifyError('ERR_HASH_MISMATCH', label + ':seq=' + rec.seq);
    }
  }
}

function startsAtOrBefore(first, anchorSeq) {
  return typeof first.seq === 'number' && first.seq <= anchorSeq;
}

function verifyFullLog(anchor, anchorSeq, anchorHash, receipts, label) {
  verifyChainSlice(receipts, label);
  const matches = receipts.filter((r) => r.seq === anchorSeq);
  if (matches.length === 0) {
    if (receipts[receipts.length - 1].seq < anchorSeq) {
      throw new VerifyError('ERR_TRUNCATED_LOG', 'log ends at seq=' + receipts[receipts.length - 1].seq +
        ' before pinned anchor seq=' + anchorSeq);
    }
    throw new VerifyError('ERR_CHECKPOINT_SEQ_MISSING', 'seq=' + anchorSeq);
  }
  const observed = matches[0].hash;
  if (observed !== anchorHash) {
    throw new VerifyError('ERR_FORKED_HISTORY', 'seq=' + anchorSeq + ' hash ' + observed + ' != anchor ' + anchorHash);
  }
  const bodyDigest = anchor.body_digest;
  if (bodyDigest !== undefined && bodyDigest !== null && checkpointReceiptHash(matches[0]) !== bodyDigest) {
    throw new VerifyError('ERR_FORKED_HISTORY', 'seq=' + anchorSeq + ' body digest differs from checkpoint');
  }
}

function basenameOf(p) {
  const parts = p.split(/[\\/]/);
  return parts[parts.length - 1];
}

function verifyContinuation(checkpointPath, continuationPath) {
  const anchor = JSON.parse(readText(checkpointPath));
  const anchorSeq = Math.trunc(Number(anchor.anchor_seq));
  if (anchor.anchor_seq === undefined) throw new Error('checkpoint missing anchor_seq');
  const expectedSeq = anchorSeq + 1;
  const expectedPrev = String(anchor.anchor_hash);

  const cont = loadJsonl(continuationPath);
  const label = basenameOf(continuationPath);
  if (cont[0].seq !== expectedSeq && startsAtOrBefore(cont[0], anchorSeq)) {
    verifyFullLog(anchor, anchorSeq, expectedPrev, cont, label);
    return;
  }
  const first = cont[0];
  if (first.seq !== expectedSeq) {
    throw new VerifyError('ERR_FORK_SEQ_MISMATCH', 'expected seq=' + expectedSeq + ', got ' + first.seq);
  }
  if (first.prev_hash !== expectedPrev) {
    throw new VerifyError('ERR_FORKED_HISTORY', 'prev_hash ' + first.prev_hash + ' != anchor ' + expectedPrev);
  }
  verifyChainSlice(cont, label);
}

function runCheckpointMode(checkpointPath, logPath) {
  try {
    verifyContinuation(checkpointPath, logPath);
  } catch (err) {
    if (err instanceof VerifyError) {
      console.error('ERROR_CODE=' + err.code + ' detail=' + err.message);
      return 2;
    }
    throw err;
  }
  console.log('OK: continuation extends pinned checkpoint');
  return 0;
}

function main(argv) {
  if (argv[0] === 'verify' || argv[0] === 'checkpoint') {
    let checkpointPath = null;
    let logPath = null;
    for (let i = 1; i < argv.length; i++) {
      if (argv[i] === '--checkpoint' && i + 1 < argv.length) checkpointPath = argv[++i];
      else if (argv[i] === '--log' && i + 1 < argv.length) logPath = argv[++i];
      else {
        console.error('Unknown or incomplete argument: ' + argv[i]);
        return 2;
      }
    }
    if (!checkpointPath || !logPath) {
      console.error('usage: verify.mjs verify --checkpoint CHECKPOINT --log LOG');
      return 2;
    }
    return runCheckpointMode(checkpointPath, logPath);
  }
  if (argv.length !== 1) {
    console.error('Usage: node clean_room/js/verify.mjs <path-to-receipts.jsonl>');
    return 2;
  }
  return runLogMode(argv[0]);
}

process.exitCode = main(process.argv.slice(2));
