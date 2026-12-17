import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { verifyReceipt } from './index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const binPath = path.join(__dirname, 'bin', 'klarion-verify.mjs');

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');

const claims = {
  kind: 'decision',
  version: 1,
  site: 'https://api.example.com',
  eventId: 42,
  policyRevision: 7,
  mode: 'enforce',
  ts: 1797300000123,
  method: 'POST',
  path: '/api/login',
  action: 'block',
  reason: 'canary-credential-replay',
  wait: 30,
  risk: { score: 95, signals: ['canary-replay'] },
  decisionDigest: 'a'.repeat(64),
  requestDigest: 'b'.repeat(64),
};

const claimBytes = Buffer.from(JSON.stringify(claims), 'utf8');
const sigBytes = crypto.sign(null, claimBytes, privateKey);
const proof = { claims: b64url(claimBytes), signature: b64url(sigBytes) };
const fullDecision = {
  action: 'block',
  reason: 'canary-credential-replay',
  route: '/api/login',
  receipt: { eventId: 42, policyRevision: 7, mode: 'enforce', proof },
};

// 1. Direct proof and full decision JSON pass
const r1 = verifyReceipt(proof, pubPem, { expectedSite: 'https://api.example.com' });
assert.equal(r1.claims.eventId, 42);
assert.equal(r1.claims.action, 'block');

const r2 = verifyReceipt(fullDecision, pubPem);
assert.equal(r2.claims.reason, 'canary-credential-replay');

// 2. Tampered claims rejected
const tamperedClaims = Buffer.from(JSON.stringify({ ...claims, action: 'allow' }), 'utf8');
assert.throws(
  () => verifyReceipt({ claims: b64url(tamperedClaims), signature: proof.signature }, pubPem),
  /verification failed/
);

// 3. Wrong site rejected
assert.throws(
  () => verifyReceipt(proof, pubPem, { expectedSite: 'https://other.example.com' }),
  /site mismatch/
);

// 4. Wrong Ed25519 key rejected
const otherKey = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
assert.throws(() => verifyReceipt(proof, otherKey), /verification failed/);

// 5. Non-Ed25519 key rejected
const rsaPub = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
assert.throws(() => verifyReceipt(proof, rsaPub), /expected an Ed25519 public key/);

// 6. CLI end-to-end test (JSONL batch)
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'klarion-verify-test-'));
try {
  const keyFile = path.join(tmpDir, 'pub.pem');
  const jsonlFile = path.join(tmpDir, 'audit.jsonl');
  fs.writeFileSync(keyFile, pubPem);
  fs.writeFileSync(jsonlFile, `${JSON.stringify(proof)}\n${JSON.stringify(fullDecision)}\n`);

  const out = execFileSync(process.execPath, [binPath, '--key', keyFile, jsonlFile, '--site', 'https://api.example.com', '--json'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.total, 2);
  assert.equal(parsed.passed, 2);
  assert.equal(parsed.failed, 0);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log('PASS: @klarion/verify unit & CLI tests verified');
