# @klarion/verify

Offline Ed25519 decision receipt verifier for [Klarion Guard](https://klarion.sh). Runs on Node.js 20+ with no runtime dependencies.

Each Klarion Guard decision includes a signed Ed25519 proof (`receipt.proof`). You can verify individual decisions or JSONL audit logs offline using only the site's Ed25519 public key PEM.

## Install

```bash
npm install -g @klarion/verify
# or run directly:
npx @klarion/verify --key site-public.pem decision.json
```

## CLI

Verify a single decision or proof file:

```bash
klarion-verify --key site-public.pem decision.json --site https://api.example.com
```

Verify a JSONL audit log from stdin:

```bash
cat audit-export.jsonl | klarion-verify --key site-public.pem - --json
```

Exit codes: `0` when all receipts verify, `1` if any receipt fails signature, schema or `--site` checks.

## Library Usage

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

## Checks Performed

1. Public key is a valid SPKI Ed25519 key (non-Ed25519 keys are rejected).
2. `claims` and `signature` decode as unpadded Base64URL with a 64-byte signature.
3. Ed25519 signature verifies over the raw signed `claims` bytes.
4. Decoded JSON matches `kind: "decision"` and `version: 1` with required audit fields.
5. Optional `--site` / `expectedSite` check pins the receipt to one site origin.

## License

MIT
