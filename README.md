# @klarion/verify

Zero-dependency offline **Ed25519 decision receipt verifier** CLI and library for **Klarion Guard** (`https://klarion.sh`).

Every Klarion Guard decision includes a signed Ed25519 receipt (`receipt.proof`). SOC analysts, compliance teams and auditors can verify individual decisions or entire JSONL audit logs completely offline using only the site's Ed25519 public key PEM — with zero network calls to Klarion.

## Install

```bash
npm install -g @klarion/verify
# or run without installing:
npx @klarion/verify --key site-public.pem decision.json
```

## CLI Usage

Verify a single decision JSON or proof envelope:

```bash
klarion-verify --key site-public.pem decision.json --site https://api.example.com
```

Verify a JSONL audit log stream from stdin with machine-readable JSON output:

```bash
cat audit-export.jsonl | klarion-verify --key site-public.pem - --json
```

Exit codes:
- `0` — all receipts passed Ed25519 signature and schema verification
- `1` — one or more receipts failed signature, schema or `--site` verification

## Programmatic Usage (Node.js >=20)

```js
import fs from 'node:fs';
import { verifyReceipt } from '@klarion/verify';

const publicKeyPem = fs.readFileSync('site-public.pem', 'utf8');
const decision = JSON.parse(fs.readFileSync('decision.json', 'utf8'));

const { claims } = verifyReceipt(decision, publicKeyPem, {
  expectedSite: 'https://api.example.com',
});

console.log(claims.eventId, claims.action, claims.reason);
```

## What Is Verified

1. Public key is a valid SPKI **Ed25519** key (rejects RSA/ECDSA/malformed keys).
2. `claims` and `signature` decode cleanly as unpadded Base64URL (exact 64-byte Ed25519 signature).
3. Cryptographic Ed25519 verification passes over the exact signed `claims` bytes.
4. Decoded claims are valid UTF-8 JSON matching `kind === "decision"` and `version === 1` with all required audit fields (`site`, `eventId`, `policyRevision`, `mode`, `ts`, `method`, `path`, `action`, `reason`, `decisionDigest` and `requestDigest`).
5. Optional `--site` / `expectedSite` check prevents cross-site receipt substitution.

## License

MIT
