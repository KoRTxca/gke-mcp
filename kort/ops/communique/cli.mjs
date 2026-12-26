#!/usr/bin/env node
// Signed communique CLI.
//
//   node cli.mjs keygen                        → prints JSON keypair
//   node cli.mjs new <intent> <from> <to> "<subject>"
//   node cli.mjs sign <envelope.json> <private_key_b64url> <signer_id> <kid>
//   node cli.mjs verify <envelope.json> <keys.json>
//   node cli.mjs validate <envelope.json>      (schema only, no sig)
//
// keys.json shape (for verify):
//   { "<signer_id>": { "<kid>": { "public_key": "...", "status": "active" } } }

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { ulid } from 'ulid';
import { generateKeypair, signEnvelope, verifyEnvelope } from './signing.mjs';

const __dir = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_DIR = path.resolve(__dir, '..', '..', 'schemas');

function loadValidator() {
  const ajv = new Ajv({ strict: false, allErrors: true });
  addFormats(ajv);
  const agent = JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, 'agent_card.schema.json'), 'utf8'));
  const comm = JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, 'communique.schema.json'), 'utf8'));
  ajv.addSchema(agent, 'agent_card.schema.json');
  ajv.addSchema(comm, 'communique.schema.json');
  return ajv.getSchema('communique.schema.json');
}

function cmdKeygen() {
  process.stdout.write(JSON.stringify(generateKeypair(), null, 2) + '\n');
}

function cmdNew(intent, from, to, subject) {
  const env = {
    schema_version: '1.1.0',
    id: ulid(),
    created_at: new Date().toISOString(),
    sender: {
      id: from,
      kind: 'ai',
      display_name: from,
      disclosure_label: `AI agent — ${from}`,
      verification_keys: [
        { kid: 'k1', alg: 'ed25519', public_key: 'FILL_IN', status: 'active' },
      ],
    },
    receiver: {
      id: to,
      kind: 'ai',
      display_name: to,
      disclosure_label: `AI agent — ${to}`,
      verification_keys: [
        { kid: 'k1', alg: 'ed25519', public_key: 'FILL_IN', status: 'active' },
      ],
    },
    intent,
    subject: subject || '(no subject)',
    priority: 'p2',
    payload: {
      summary_md: '## Summary\nReplace this body.',
      data: {},
      attachments: [],
    },
    provenance: {
      origin_agent: from,
      relay_chain: [],
      tools_used: [],
      model: null,
      git_commit: null,
    },
    canonical_hash: 'FILL_ON_SIGN',
    signatures: [],
  };
  process.stdout.write(JSON.stringify(env, null, 2) + '\n');
}

function cmdSign(envPath, privKey, signerId, kid) {
  const env = JSON.parse(fs.readFileSync(envPath, 'utf8'));
  signEnvelope(env, { signerId, kid, privateKeyB64url: privKey });
  fs.writeFileSync(envPath, JSON.stringify(env, null, 2) + '\n');
  process.stdout.write(`signed ${env.id} by ${signerId}/${kid}\ncanonical_hash=${env.canonical_hash}\n`);
}

function cmdVerify(envPath, keysPath) {
  const env = JSON.parse(fs.readFileSync(envPath, 'utf8'));
  const keys = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
  const resolver = (signerId) => keys[signerId];
  const result = verifyEnvelope(env, resolver);
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.ok) process.exit(1);
}

function cmdValidate(envPath) {
  const env = JSON.parse(fs.readFileSync(envPath, 'utf8'));
  const validate = loadValidator();
  const ok = validate(env);
  if (ok) {
    process.stdout.write('OK (schema)\n');
  } else {
    process.stdout.write('INVALID\n' + JSON.stringify(validate.errors, null, 2) + '\n');
    process.exit(1);
  }
}

const [, , cmd, ...rest] = process.argv;
const dispatch = {
  keygen: () => cmdKeygen(),
  new: () => cmdNew(rest[0], rest[1], rest[2], rest.slice(3).join(' ')),
  sign: () => cmdSign(rest[0], rest[1], rest[2], rest[3]),
  verify: () => cmdVerify(rest[0], rest[1]),
  validate: () => cmdValidate(rest[0]),
};

if (!cmd || !dispatch[cmd]) {
  process.stderr.write('usage: cli.mjs <keygen|new|sign|verify|validate> ...\n');
  process.exit(2);
}
dispatch[cmd]();
