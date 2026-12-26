// Ed25519 sign + verify over communique canonical JSON.
// Uses node:crypto built-in; no external deps for the crypto itself.

import crypto from 'node:crypto';
import { canonicalize } from './canonical.mjs';

function b64url(buf) {
  return buf.toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64url(s) {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

export function generateKeypair() {
  // Node exports ed25519 keys as 32-byte raw via 'jwk' or 'der'. We use 'der'
  // (PKCS8 private, SPKI public) then strip to raw for the agent_card.
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  // SPKI ed25519 raw key is last 32 bytes; PKCS8 raw seed is last 32 bytes.
  const rawPublic = spki.subarray(spki.length - 32);
  const rawPrivate = pkcs8.subarray(pkcs8.length - 32);
  return {
    publicKeyB64url: b64url(rawPublic),
    privateKeyB64url: b64url(rawPrivate),
  };
}

function privateKeyObjectFromRaw(rawPrivate32) {
  // Wrap the 32-byte seed in a minimal PKCS8 DER for ed25519.
  const prefix = Buffer.from([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20,
  ]);
  const der = Buffer.concat([prefix, rawPrivate32]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

function publicKeyObjectFromRaw(rawPublic32) {
  const prefix = Buffer.from([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
  ]);
  const der = Buffer.concat([prefix, rawPublic32]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

/**
 * Sign an envelope. Mutates `envelope` by adding `canonical_hash` and
 * appending a signature to `signatures[]`.
 */
export function signEnvelope(envelope, { signerId, kid, privateKeyB64url }) {
  if (envelope.signatures === undefined) envelope.signatures = [];
  if (envelope.canonical_hash !== undefined) delete envelope.canonical_hash;

  const toCanonicalize = { ...envelope };
  delete toCanonicalize.signatures;
  delete toCanonicalize.canonical_hash;

  const canonicalBytes = Buffer.from(canonicalize(toCanonicalize), 'utf8');
  const hash = crypto.createHash('sha256').update(canonicalBytes).digest();
  const canonicalHash = b64url(hash);

  const privKey = privateKeyObjectFromRaw(fromB64url(privateKeyB64url));
  const sig = crypto.sign(null, canonicalBytes, privKey);

  envelope.canonical_hash = canonicalHash;
  envelope.signatures.push({
    signer_id: signerId,
    kid,
    alg: 'ed25519',
    sig: b64url(sig),
    signed_at: new Date().toISOString(),
  });

  return envelope;
}

/**
 * Verify an envelope's signatures.
 * `resolver(signerId) => { kid -> { public_key, status, not_before, not_after } }`
 * is called to fetch the signer's keys.
 * Returns { ok: boolean, errors: string[], valid_signatures: number }.
 */
export function verifyEnvelope(envelope, resolver) {
  const errors = [];
  let validCount = 0;

  if (!envelope.signatures || envelope.signatures.length === 0) {
    return { ok: false, errors: ['no signatures present'], valid_signatures: 0 };
  }
  if (!envelope.canonical_hash) {
    return { ok: false, errors: ['canonical_hash missing'], valid_signatures: 0 };
  }

  const toCanonicalize = { ...envelope };
  delete toCanonicalize.signatures;
  delete toCanonicalize.canonical_hash;
  const canonicalBytes = Buffer.from(canonicalize(toCanonicalize), 'utf8');
  const recomputedHash = b64url(
    crypto.createHash('sha256').update(canonicalBytes).digest()
  );
  if (recomputedHash !== envelope.canonical_hash) {
    return {
      ok: false,
      errors: [`canonical_hash mismatch: got ${recomputedHash}, envelope has ${envelope.canonical_hash}`],
      valid_signatures: 0,
    };
  }

  const senderId = envelope.sender?.id;
  let senderSignatureVerified = false;

  for (const sig of envelope.signatures) {
    const keys = resolver(sig.signer_id);
    const keyEntry = keys?.[sig.kid];
    if (!keyEntry) {
      errors.push(`signer ${sig.signer_id} kid ${sig.kid}: unknown key`);
      continue;
    }
    if (keyEntry.status !== 'active') {
      errors.push(`signer ${sig.signer_id} kid ${sig.kid}: status=${keyEntry.status}`);
      continue;
    }
    const now = new Date();
    if (keyEntry.not_before && new Date(keyEntry.not_before) > now) {
      errors.push(`signer ${sig.signer_id} kid ${sig.kid}: not yet valid`);
      continue;
    }
    if (keyEntry.not_after && new Date(keyEntry.not_after) < now) {
      errors.push(`signer ${sig.signer_id} kid ${sig.kid}: expired`);
      continue;
    }

    try {
      const pubKey = publicKeyObjectFromRaw(fromB64url(keyEntry.public_key));
      const sigBytes = fromB64url(sig.sig);
      const ok = crypto.verify(null, canonicalBytes, pubKey, sigBytes);
      if (ok) {
        validCount++;
        if (sig.signer_id === senderId) senderSignatureVerified = true;
      } else {
        errors.push(`signer ${sig.signer_id} kid ${sig.kid}: signature invalid`);
      }
    } catch (e) {
      errors.push(`signer ${sig.signer_id} kid ${sig.kid}: ${e.message}`);
    }
  }

  const ok = senderSignatureVerified;
  if (!ok && validCount > 0) {
    errors.push(`${validCount} signature(s) valid but none from sender ${senderId}`);
  }
  return { ok, errors, valid_signatures: validCount };
}
