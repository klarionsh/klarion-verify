#!/usr/bin/env node
import fs from 'node:fs';
import { verifyReceipt } from '../index.mjs';

function usage() {
  process.stderr.write(`klarion-verify — Offline Ed25519 Decision Receipt Verifier

Usage:
  klarion-verify --key <public.pem> <receipt.json | receipts.jsonl | -> [--site <origin>] [--json]

Options:
  --key, -k <path>    Path to the site's Ed25519 SPKI public key PEM
  --site, -s <origin> Require receipt site claim to match this exact origin
  --json              Output machine-readable JSON
  --help, -h          Show this help
`);
}

function parseArgs(argv) {
  const out = { keyPath: '', inputPath: '', site: '', json: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      out.help = true;
    } else if (a === '--json') {
      out.json = true;
    } else if (a === '-k' || a === '--key') {
      out.keyPath = argv[++i] || '';
    } else if (a === '-s' || a === '--site') {
      out.site = argv[++i] || '';
    } else if (!out.inputPath) {
      out.inputPath = a;
    } else {
      throw new Error(`unexpected argument: ${a}`);
    }
  }
  return out;
}

function parseInputs(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed) throw new Error('empty input');
  try {
    const parsed = JSON.parse(trimmed);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    // Fall back to newline-delimited JSON (JSONL audit logs)
    return trimmed
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(Boolean)
      .map(l => JSON.parse(l));
  }
}

try {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.keyPath || !args.inputPath) {
    usage();
    process.exit(args.help ? 0 : 2);
  }

  const publicPem = fs.readFileSync(args.keyPath, 'utf8');
  const rawInput = args.inputPath === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(args.inputPath, 'utf8');
  const items = parseInputs(rawInput);

  const results = [];
  let failures = 0;

  for (let idx = 0; idx < items.length; idx++) {
    try {
      const res = verifyReceipt(items[idx], publicPem, { expectedSite: args.site || undefined });
      results.push({ index: idx, valid: true, claims: res.claims });
    } catch (err) {
      failures++;
      results.push({ index: idx, valid: false, error: err.message });
    }
  }

  if (args.json) {
    process.stdout.write(
      JSON.stringify({ total: results.length, passed: results.length - failures, failed: failures, results }, null, 2) +
        '\n'
    );
  } else {
    for (const r of results) {
      if (r.valid) {
        const c = r.claims;
        process.stdout.write(
          `[VALID] #${r.index + 1} event=${c.eventId} rev=${c.policyRevision} ${c.method} ${c.path} -> ${c.action} (${c.reason}) site=${c.site}\n`
        );
      } else {
        process.stderr.write(`[INVALID] #${r.index + 1} ${r.error}\n`);
      }
    }
  }

  process.exit(failures === 0 ? 0 : 1);
} catch (err) {
  process.stderr.write(`klarion-verify: ${err.message}\n`);
  process.exit(1);
}
