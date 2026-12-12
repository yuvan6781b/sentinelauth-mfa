import crypto from 'node:crypto';
import { SECURITY_POLICY } from '../config/security.ts';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function encodeBase32(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) {
      throw new Error('Invalid Base32 character');
    }

    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20): string {
  return encodeBase32(crypto.randomBytes(byteLength));
}

export function buildOtpAuthUri(email: string, secret: string): string {
  const { issuer, digits, periodSeconds } = SECURITY_POLICY.totp;
  const label = encodeURIComponent(`${issuer}:${email}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(periodSeconds),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function generateTotpAtStep(
  secret: string,
  step: number,
  digits = SECURITY_POLICY.totp.digits
): string {
  const key = decodeBase32(secret);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step), 0);

  const hmac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

export function getCurrentTotpStep(timestampMs = Date.now()): number {
  return Math.floor(timestampMs / 1000 / SECURITY_POLICY.totp.periodSeconds);
}

export function verifyTotpCode(
  secret: string,
  submittedCode: string,
  lastUsedStep?: number | null,
  timestampMs = Date.now()
): { valid: boolean; step?: number; replayed?: boolean } {
  const normalized = submittedCode.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false };
  }

  const currentStep = getCurrentTotpStep(timestampMs);
  const window = SECURITY_POLICY.totp.driftWindow;
  const submittedBuf = Buffer.from(normalized, 'utf8');

  for (let offset = -window; offset <= window; offset++) {
    const candidateStep = currentStep + offset;
    if (candidateStep < 0) continue;

    const expected = generateTotpAtStep(secret, candidateStep);
    const expectedBuf = Buffer.from(expected, 'utf8');

    if (
      submittedBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(submittedBuf, expectedBuf)
    ) {
      if (lastUsedStep !== null && lastUsedStep !== undefined && candidateStep <= lastUsedStep) {
        return { valid: false, replayed: true };
      }
      return { valid: true, step: candidateStep };
    }
  }

  return { valid: false };
}
