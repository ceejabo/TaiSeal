#!/usr/bin/env node
// TaiSeal clean-room JavaScript verifier (Node 18+, stdlib/node: builtins only).
// Written from docs/CONFORMANCE_SPEC.md, docs/THREAT_MODEL.md,
// examples/offline_verifier/README.md, and the offline_verifier fixtures alone.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import process from 'node:process';

const GENESIS_PREV_HASH = '0'.repeat(64);
const HEX64_RE = /^[0-9a-f]{64}$/;

const VALID_TRANSITIONS = new Map([
  ['Idle:Admit', 'Admitted'],
  ['Admitted:Actuate', 'Actuating'],
  ['Actuating:Complete', 'Idle'],
  ['Idle:Abort', 'Abort'],
  ['Admitted:Abort', 'Abort'],
  ['Actuating:Abort', 'Abort'],
]);

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Non-finite number in canonical JSON');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
  }
  throw new Error('Unsupported value in canonical JSON');
}

function computeReceiptHash(receipt) {
  const body = {};
  for (const [k, v] of Object.entries(receipt)) {
    if (k === 'hash' || k === 'sig') continue;
    body[k] = v;
  }
  return createHash('sha256').update(canonicalJson(body), 'utf8').digest('hex');
}

function readUtf8NoBom(filePath) {
  const raw = readFileSync(filePath);
  if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new Error('UTF-8 BOM rejected');
  }
  return raw.toString('utf8');
}

function parseJsonl(filePath) {
  const text = readUtf8NoBom(filePath);
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  const receipts = [];
  for (let i = 0; i < lines.length; i++) {
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch (err) {
      throw new Error('Malformed JSON at line ' + (i + 1) + ': ' + err.message);
    }
    if (!isPlainObject(parsed)) {
      throw new Error('Non-object JSON payload at line ' + (i + 1));
    }
    receipts.push(parsed);
  }
  return receipts;
}

function validateReceiptShape(r, idx) {
  const required = ['seq', 'prev_hash', 'event', 'input_hash', 'state', 'ts', 'hash'];
  for (const key of required) {
    if (!(key in r)) {
      return 'missing required field ' + key + ' at line ' + (idx + 1);
    }
  }
  if (!Number.isInteger(r.seq) || r.seq < 0) {
    return 'invalid seq at line ' + (idx + 1);
  }
  if (typeof r.prev_hash !== 'string' || !HEX64_RE.test(r.prev_hash)) {
    return 'invalid prev_hash at line ' + (idx + 1);
  }
  if (typeof r.input_hash !== 'string' || !HEX64_RE.test(r.input_hash)) {
    return 'invalid input_hash at line ' + (idx + 1);
  }
  if (typeof r.hash !== 'string' || !HEX64_RE.test(r.hash)) {
    return 'invalid hash at line ' + (idx + 1);
  }
  if (typeof r.event !== 'string' || typeof r.state !== 'string') {
    return 'invalid event/state type at line ' + (idx + 1);
  }
  const tsOk = typeof r.ts === 'string' || (typeof r.ts === 'number' && Number.isFinite(r.ts));
  if (!tsOk) {
    return 'invalid ts at line ' + (idx + 1);
  }
  return null;
}

function verifyLog(logPath) {
  let receipts;
  try {
    receipts = parseJsonl(logPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      console.log('MISSING_FILE: ' + logPath);
      return 1;
    }
    console.log('PARSE_ERROR: ' + (err ? err.message : String(err)));
    return 1;
  }

  if (receipts.length === 0) {
    console.log('EMPTY_LOG: ' + logPath);
    return 1;
  }

  let expectedPrev = GENESIS_PREV_HASH;
  let currentState = 'Idle';
  const seenAdmitInputs = new Set();

  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    const shapeErr = validateReceiptShape(r, i);
    if (shapeErr !== null) {
      console.log('SEQ_' + i + '_MALFORMED: ' + shapeErr);
      return 1;
    }

    if (r.seq !== i) {
      console.log('SEQ_' + r.seq + '_BAD_SEQ: expected monotonic seq ' + i + ', got ' + r.seq);
      return 1;
    }

    if (r.prev_hash !== expectedPrev) {
      console.log(
        'SEQ_' + r.seq + '_BROKEN_CHAIN: expected prev_hash ' +
          expectedPrev.slice(0, 12) + '..., got ' + r.prev_hash.slice(0, 12) + '...'
      );
      return 1;
    }

    let computedHash;
    try {
      computedHash = computeReceiptHash(r);
    } catch (err) {
      console.log('SEQ_' + r.seq + '_MALFORMED: ' + err.message);
      return 1;
    }
    if (computedHash !== r.hash) {
      console.log(
        'SEQ_' + r.seq + '_HASH_MISMATCH: expected ' +
          computedHash.slice(0, 12) + '..., got ' + r.hash.slice(0, 12) +
          '... (tampered payload or field)'
      );
      return 1;
    }

    if (currentState === 'Abort') {
      console.log(
        'SEQ_' + r.seq + '_POST_ABORT_EXIT: Abort is absorbing; rejected event=' +
          JSON.stringify(r.event) + ' -> state=' + JSON.stringify(r.state)
      );
      return 1;
    }

    const expectedState = VALID_TRANSITIONS.get(currentState + ':' + r.event);
    if (expectedState === undefined || expectedState !== r.state) {
      console.log(
        'SEQ_' + r.seq + '_BAD_TRANSITION: invalid transition ' +
          currentState + ' --' + r.event + '--> ' + r.state
      );
      return 1;
    }

    if (r.event === 'Admit') {
      if (seenAdmitInputs.has(r.input_hash)) {
        console.log(
          'SEQ_' + r.seq + '_REPLAY_DETECTED: duplicate input_hash ' +
            r.input_hash.slice(0, 12) + '...'
        );
        return 1;
      }
      seenAdmitInputs.add(r.input_hash);
    }

    currentState = r.state;
    expectedPrev = r.hash;
  }

  const head = receipts[receipts.length - 1].hash;
  console.log(
    'PASS: ' + receipts.length + ' receipts verified | final_state=' +
      currentState + ' | head=' + head.slice(0, 12) + '...'
  );
  return 0;
}

function failCheckpoint(code, detail) {
  console.error('ERROR_CODE=' + code + ' detail=' + code + ':' + detail);
  return 2;
}

function verifyCheckpoint(checkpointPath, logPath) {
  let cp;
  try {
    cp = JSON.parse(readUtf8NoBom(checkpointPath));
  } catch (err) {
    return failCheckpoint('ERR_MALFORMED', 'checkpoint:' + (err ? err.message : String(err)));
  }

  if (
    !isPlainObject(cp) ||
    cp.version !== 1 ||
    !Number.isInteger(cp.anchor_seq) ||
    cp.anchor_seq < 0 ||
    typeof cp.anchor_hash !== 'string' ||
    !HEX64_RE.test(cp.anchor_hash)
  ) {
    return failCheckpoint('ERR_MALFORMED', 'invalid checkpoint schema');
  }

  if ('body_digest' in cp && cp.body_digest !== cp.anchor_hash) {
    return failCheckpoint('ERR_MALFORMED', 'checkpoint body_digest != anchor_hash');
  }

  let receipts;
  try {
    receipts = parseJsonl(logPath);
  } catch (err) {
    return failCheckpoint('ERR_MALFORMED', 'log:' + (err ? err.message : String(err)));
  }

  if (receipts.length === 0) {
    return failCheckpoint('ERR_TRUNCATED_LOG', 'empty log before pinned anchor seq=' + cp.anchor_seq);
  }

  const logName = basename(logPath);
  const firstSeq = receipts[0].seq;
  if (!Number.isInteger(firstSeq) || firstSeq < 0) {
    return failCheckpoint('ERR_BAD_SEQ', logName + ':invalid first seq');
  }

  const anchorSeq = cp.anchor_seq;
  const anchorHash = cp.anchor_hash;

  if (firstSeq > anchorSeq + 1) {
    return failCheckpoint(
      'ERR_BAD_SEQ',
      logName + ':expected ' + (anchorSeq + 1) + ', got ' + firstSeq
    );
  }

  const isContinuation = firstSeq === anchorSeq + 1;
  let expectedSeq = firstSeq;
  let expectedPrev = isContinuation ? anchorHash : (firstSeq === 0 ? GENESIS_PREV_HASH : null);
  let sawAnchor = false;

  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    const shapeErr = validateReceiptShape(r, i);
    if (shapeErr !== null) {
      return failCheckpoint('ERR_MALFORMED', logName + ':' + shapeErr);
    }

    if (r.seq !== expectedSeq) {
      return failCheckpoint(
        'ERR_BAD_SEQ',
        logName + ':expected ' + expectedSeq + ', got ' + r.seq
      );
    }

    if (expectedPrev !== null && r.prev_hash !== expectedPrev) {
      return failCheckpoint(
        'ERR_FORKED_HISTORY',
        'prev_hash ' + r.prev_hash + ' != ' + (i === 0 && isContinuation ? 'anchor ' : 'expected ') + expectedPrev
      );
    }

    let computedHash;
    try {
      computedHash = computeReceiptHash(r);
    } catch (err) {
      return failCheckpoint('ERR_MALFORMED', logName + ':' + err.message);
    }
    if (computedHash !== r.hash) {
      return failCheckpoint(
        'ERR_HASH_MISMATCH',
        'seq=' + r.seq + ' hash ' + r.hash + ' != computed ' + computedHash
      );
    }

    if (!isContinuation && r.seq === anchorSeq) {
      if (r.hash !== anchorHash) {
        return failCheckpoint(
          'ERR_FORKED_HISTORY',
          'seq=' + r.seq + ' hash ' + r.hash + ' != anchor ' + anchorHash
        );
      }
      sawAnchor = true;
    }

    expectedSeq += 1;
    expectedPrev = r.hash;
  }

  if (!isContinuation && !sawAnchor) {
    const lastSeq = receipts[receipts.length - 1].seq;
    return failCheckpoint(
      'ERR_TRUNCATED_LOG',
      'log ends at seq=' + lastSeq + ' before pinned anchor seq=' + anchorSeq
    );
  }

  console.log('OK: continuation extends pinned checkpoint');
  return 0;
}

function printUsage() {
  console.log('Usage:');
  console.log('  node clean_room/js/verify.mjs <log.jsonl>');
  console.log('  node clean_room/js/verify.mjs verify --checkpoint <checkpoint.json> --log <log.jsonl>');
}

function main(argv) {
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
    printUsage();
    return 0;
  }

  if (argv[0] === 'verify' || argv[0] === 'checkpoint') {
    let checkpointPath = null;
    let logPath = null;
    for (let i = 1; i < argv.length; i++) {
      if (argv[i] === '--checkpoint' && i + 1 < argv.length) {
        checkpointPath = argv[++i];
      } else if (argv[i] === '--log' && i + 1 < argv.length) {
        logPath = argv[++i];
      } else {
        console.error('Unknown or incomplete argument: ' + argv[i]);
        return 2;
      }
    }
    if (!checkpointPath || !logPath) {
      console.error('ERROR_CODE=ERR_MALFORMED detail=ERR_MALFORMED:missing --checkpoint or --log');
      return 2;
    }
    return verifyCheckpoint(checkpointPath, logPath);
  }

  if (argv[0] === 'log' && argv.length === 2) {
    return verifyLog(argv[1]);
  }

  if (argv.length === 1) {
    return verifyLog(argv[0]);
  }

  printUsage();
  return 1;
}

process.exitCode = main(process.argv.slice(2));
