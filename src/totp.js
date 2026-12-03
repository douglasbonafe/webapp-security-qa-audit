// Minimal RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s step).
// Demo only: every account uses the same documented test secret so that
// tests and curl repro steps can compute a valid code offline.
import crypto from 'node:crypto';

export const TEST_TOTP_SECRET = process.env.TOTP_TEST_SECRET || 'JBSWY3DPEHPK3PXP';

function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.replace(/=+$/, '').toUpperCase();
  let bits = '';
  for (const ch of clean) {
    const v = alphabet.indexOf(ch);
    if (v === -1) throw new Error(`invalid base32 character: ${ch}`);
    bits += v.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function hotp(secret, counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', base32Decode(secret)).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, '0');
}

export function totp(secret = TEST_TOTP_SECRET, now = Date.now()) {
  return hotp(secret, Math.floor(now / 1000 / 30));
}

// Accept the current step and one step either side (clock drift).
export function verifyTotp(code, secret = TEST_TOTP_SECRET, now = Date.now()) {
  const step = Math.floor(now / 1000 / 30);
  const given = String(code ?? '');
  return [-1, 0, 1].some((d) => {
    const expected = hotp(secret, step + d);
    return given.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected));
  });
}
