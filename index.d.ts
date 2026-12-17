export interface ReceiptEnvelope {
  claims: string;
  signature: string;
}

export interface DecisionRisk {
  score: number;
  signals: string[];
}

export interface DecisionClaims {
  kind: 'decision';
  version: 1;
  site: string;
  eventId: number;
  policyRevision: number;
  mode: string;
  ts: number;
  method: string;
  path: string;
  action: 'allow' | 'throttle' | 'block' | 'decoy' | string;
  reason: string;
  would?: string;
  wait?: number;
  risk?: DecisionRisk;
  decisionDigest: string;
  requestDigest: string;
}

export interface VerifyOptions {
  expectedSite?: string;
}

export interface VerifyResult {
  valid: true;
  claims: DecisionClaims;
  envelope: ReceiptEnvelope;
}

export function extractProofEnvelope(input: unknown): ReceiptEnvelope;
export function verifyReceipt(
  input: unknown,
  publicKeyPem: string | Buffer,
  options?: VerifyOptions
): VerifyResult;
