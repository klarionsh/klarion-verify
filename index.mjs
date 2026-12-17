import crypto from 'node:crypto';

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function decodeBase64UrlNoPad(str) {
  if (typeof str !== 'string' || !str || !BASE64URL_RE.test(str)) {
    throw new Error('invalid base64url encoding');
  }
  const padLen = (4 - (str.length % 4)) % 4;
  if (padLen === 3) {
    throw new Error('invalid base64url length');
  }
  const standard = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(standard, 'base64');
}

/**
 * Extracts a `{ claims, signature }` proof envelope from:
 * - a raw ReceiptEnvelope (`{ claims, signature }`)
 * - a DecisionReceipt (`{ proof: { claims, signature }, ... }`)
 * - a full Decision response (`{ receipt: { proof: { claims, signature } }, ... }`)
 */
export function extractProofEnvelope(input) {
  if (!input || typeof input !== 'object') {
    throw new Error('receipt input must be a JSON object');
  }
  if (typeof input.claims === 'string' && typeof input.signature === 'string') {
    return { claims: input.claims, signature: input.signature };
  }
  if (input.proof && typeof input.proof.claims === 'string' && typeof input.proof.signature === 'string') {
    return { claims: input.proof.claims, signature: input.proof.signature };
  }
  if (
    input.receipt &&
    input.receipt.proof &&
    typeof input.receipt.proof.claims === 'string' &&
    typeof input.receipt.proof.signature === 'string'
  ) {
    return { claims: input.receipt.proof.claims, signature: input.receipt.proof.signature };
  }
  throw new Error('could not locate Ed25519 proof envelope ({ claims, signature })');
}

/**
 * Verifies a Klarion Guard Ed25519 decision receipt completely offline.
 *
 * @param {object} input Raw proof envelope, receipt object or full decision JSON
 * @param {string | Buffer} publicKeyPem SPKI Ed25519 public key PEM from your Klarion site config
 * @param {{ expectedSite?: string }} [options]
 * @returns {{ valid: true, claims: object, envelope: { claims: string, signature: string } }}
 */
export function verifyReceipt(input, publicKeyPem, options = {}) {
  let keyObj;
  try {
    keyObj = crypto.createPublicKey(publicKeyPem);
  } catch (err) {
    throw new Error(`invalid Ed25519 public key PEM: ${err.message}`);
  }
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(`expected an Ed25519 public key, got ${keyObj.asymmetricKeyType || 'unknown'}`);
  }

  const envelope = extractProofEnvelope(input);
  const claimBytes = decodeBase64UrlNoPad(envelope.claims);
  const sigBytes = decodeBase64UrlNoPad(envelope.signature);
  if (sigBytes.length !== 64) {
    throw new Error(`invalid Ed25519 signature length: expected 64 bytes, got ${sigBytes.length}`);
  }

  const ok = crypto.verify(null, claimBytes, keyObj, sigBytes);
  if (!ok) {
    throw new Error('Ed25519 signature verification failed');
  }

  let claims;
  try {
    const utf8 = new TextDecoder('utf-8', { fatal: true }).decode(claimBytes);
    claims = JSON.parse(utf8);
  } catch {
    throw new Error('signed receipt claims were not valid UTF-8 JSON');
  }

  if (!claims || typeof claims !== 'object') {
    throw new Error('signed receipt claims must be a JSON object');
  }
  if (claims.kind !== 'decision' || claims.version !== 1) {
    throw new Error(`unsupported receipt schema (kind=${claims.kind}, version=${claims.version})`);
  }

  for (const field of ['site', 'mode', 'method', 'path', 'action', 'reason', 'decisionDigest', 'requestDigest']) {
    if (typeof claims[field] !== 'string' || !claims[field]) {
      throw new Error(`missing required receipt claim: ${field}`);
    }
  }
  for (const field of ['eventId', 'policyRevision', 'ts']) {
    if (typeof claims[field] !== 'number' || !Number.isFinite(claims[field])) {
      throw new Error(`missing required numeric receipt claim: ${field}`);
    }
  }

  if (options.expectedSite) {
    const want = String(options.expectedSite).trim().replace(/\/+$/, '').toLowerCase();
    const got = String(claims.site).trim().replace(/\/+$/, '').toLowerCase();
    if (want !== got) {
      throw new Error(`receipt site mismatch: expected ${want}, got ${got}`);
    }
  }

  return { valid: true, claims, envelope };
}
