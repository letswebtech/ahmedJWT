export function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(str: string): Buffer {
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}

export function parseExpiresIn(value: string | number): number {
  if (typeof value === 'number') {
    if (!isFinite(value) || value < 0) throw new Error('invalid expiry');
    return Math.floor(value);
  }
  const str = String(value).trim();
  if (/^\d+$/.test(str)) {
    return parseInt(str, 10);
  }
  const match = str.match(/^(\d+)\s*(s|m|h|d|w)$/i);
  if (!match) throw new Error('invalid expiresIn format');
  const n = parseInt(match[1], 10);
  const unit = match[2].toLowerCase();
  const mult: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  return n * mult[unit];
}

export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

export function safeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  // crypto.timingSafeEqual requires same length
  const crypto = require('crypto');
  return crypto.timingSafeEqual(a, b);
}
