import * as crypto from 'crypto';
import { AhJwtError, Errors } from './errors';
import { base64UrlEncode, base64UrlDecode, parseExpiresIn, nowSeconds, safeEqual } from './utils';
import { Algorithm, SignOptions, VerifyOptions, DecodeOptions, CompleteToken, JwtHeader } from './types';

const HMAC_ALGS: Record<string, string> = {
  HS256: 'sha256',
  HS384: 'sha384',
  HS512: 'sha512',
};

const RSA_ALGS: Record<string, string> = {
  RS256: 'RSA-SHA256',
  RS384: 'RSA-SHA384',
  RS512: 'RSA-SHA512',
};

const EC_ALGS: Record<string, string> = {
  ES256: 'SHA256',
  ES384: 'SHA384',
  ES512: 'SHA512',
};

function isHmac(alg: string): boolean { return alg in HMAC_ALGS; }
function isRsa(alg: string): boolean { return alg in RSA_ALGS; }
function isEc(alg: string): boolean { return alg in EC_ALGS; }
function isEd(alg: string): boolean { return alg === 'EdDSA'; }

function validateAlgorithm(alg: string) {
  if (!HMAC_ALGS[alg] && !RSA_ALGS[alg] && !EC_ALGS[alg] && alg !== 'EdDSA') {
    throw new AhJwtError(Errors.INVALID_ALGORITHM, `Unsupported algorithm: ${alg}`);
  }
  if (alg === 'none') {
    throw new AhJwtError(Errors.INVALID_ALGORITHM, 'none algorithm is not allowed');
  }
}

function encodeSegment(obj: any): string {
  return base64UrlEncode(Buffer.from(JSON.stringify(obj), 'utf8'));
}

function decodeSegment(str: string): any {
  try {
    const buf = base64UrlDecode(str);
    return JSON.parse(buf.toString('utf8'));
  } catch {
    throw new AhJwtError(Errors.INVALID_TOKEN, 'Malformed token segment');
  }
}

function toArray(v: string | string[] | undefined): string[] | undefined {
  if (v == null) return undefined;
  return Array.isArray(v) ? v : [v];
}

function signHmac(secret: any, data: string, alg: string): Buffer {
  if (secret == null) throw new AhJwtError(Errors.MISSING_SECRET, 'Secret is required');
  const key = typeof secret === 'string' ? Buffer.from(secret, 'utf8') : (Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret)));
  return crypto.createHmac(HMAC_ALGS[alg], key).update(data).digest();
}

function signRsa(privateKey: any, data: string, alg: string): Buffer {
  const key = toPrivateKey(privateKey);
  const signer = crypto.createSign(RSA_ALGS[alg]);
  signer.update(data);
  signer.end();
  return signer.sign(key);
}

function signEc(privateKey: any, data: string, alg: string): Buffer {
  const key = toPrivateKey(privateKey);
  const signer = crypto.createSign(EC_ALGS[alg]);
  signer.update(data);
  signer.end();
  // Node returns DER-encoded signature; JWT requires raw r||s. Convert.
  const der = signer.sign(key);
  return derToJose(der, alg);
}

function signEd(privateKey: any, data: string): Buffer {
  const key = toPrivateKey(privateKey);
  return crypto.sign(null, Buffer.from(data, 'utf8'), key);
}

function toPrivateKey(input: any): crypto.KeyObject {
  if (input && typeof input === 'object' && 'type' in input && input.type === 'private') return input;
  try {
    if (typeof input === 'string' || Buffer.isBuffer(input)) {
      return crypto.createPrivateKey(input);
    }
  } catch {}
  throw new AhJwtError(Errors.INVALID_SECRET, 'Invalid private key');
}

function toPublicKey(input: any): crypto.KeyObject {
  if (input && typeof input === 'object' && 'type' in input && input.type === 'public') return input;
  try {
    if (typeof input === 'string' || Buffer.isBuffer(input)) {
      // could be private key passed; derive public
      try { return crypto.createPublicKey(input); } catch {}
      try { const priv = crypto.createPrivateKey(input); return crypto.createPublicKey(priv); } catch {}
    }
  } catch {}
  throw new AhJwtError(Errors.INVALID_SECRET, 'Invalid public key');
}

// DER <-> JOSE signature conversion for ECDSA
function derToJose(der: Buffer, alg: string): Buffer {
  const size = alg === 'ES256' ? 32 : alg === 'ES384' ? 48 : 66;
  // parse DER
  let offset = 0;
  if (der[offset++] !== 0x30) throw new AhJwtError(Errors.INVALID_SIGNATURE, 'bad der');
  // length
  let len = der[offset++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | der[offset++];
  }
  // r
  if (der[offset++] !== 0x02) throw new AhJwtError(Errors.INVALID_SIGNATURE, 'bad der r');
  let rlen = der[offset++];
  let r = der.subarray(offset, offset + rlen);
  offset += rlen;
  if (der[offset++] !== 0x02) throw new AhJwtError(Errors.INVALID_SIGNATURE, 'bad der s');
  let slen = der[offset++];
  let s = der.subarray(offset, offset + slen);
  // strip leading zeros
  while (r.length > size && r[0] === 0) r = r.subarray(1);
  while (s.length > size && s[0] === 0) s = s.subarray(1);
  const out = Buffer.alloc(size * 2);
  r.copy(out, size - r.length);
  s.copy(out, size * 2 - s.length);
  return out;
}

function joseToDer(sig: Buffer, alg: string): Buffer {
  const size = alg === 'ES256' ? 32 : alg === 'ES384' ? 48 : 66;
  let r = sig.subarray(0, size);
  let s = sig.subarray(size);
  // ensure positive (leading 0 if high bit set)
  if (r[0] & 0x80) r = Buffer.concat([Buffer.from([0]), r]);
  if (s[0] & 0x80) s = Buffer.concat([Buffer.from([0]), s]);
  // strip leading zeros but keep at least one
  while (r.length > 1 && r[0] === 0 && !(r[1] & 0x80)) r = r.subarray(1);
  while (s.length > 1 && s[0] === 0 && !(s[1] & 0x80)) s = s.subarray(1);
  const total = 4 + r.length + s.length;
  // encode length with long form if needed
  let lenBytes: number[];
  if (total < 128) lenBytes = [total];
  else {
    const b: number[] = [];
    let v = total;
    while (v > 0) { b.unshift(v & 0xff); v >>= 8; }
    lenBytes = [0x80 | b.length, ...b];
  }
  const der = Buffer.alloc(2 + lenBytes.length + 4 + r.length + s.length);
  let i = 0;
  der[i++] = 0x30;
  for (const lb of lenBytes) der[i++] = lb;
  der[i++] = 0x02; der[i++] = r.length; r.copy(der, i); i += r.length;
  der[i++] = 0x02; der[i++] = s.length; s.copy(der, i); i += s.length;
  return der.subarray(0, i);
}

function verifyHmac(secret: any, data: string, sig: Buffer, alg: string): boolean {
  const expected = signHmac(secret, data, alg);
  return safeEqual(expected, sig);
}

function verifyRsa(publicKey: any, data: string, sig: Buffer, alg: string): boolean {
  const key = toPublicKey(publicKey);
  const verifier = crypto.createVerify(RSA_ALGS[alg]);
  verifier.update(data);
  verifier.end();
  try { return verifier.verify(key, sig); } catch { return false; }
}

function verifyEc(publicKey: any, data: string, sig: Buffer, alg: string): boolean {
  const key = toPublicKey(publicKey);
  const der = joseToDer(sig, alg);
  const verifier = crypto.createVerify(EC_ALGS[alg]);
  verifier.update(data);
  verifier.end();
  try { return verifier.verify(key, der); } catch { return false; }
}

function verifyEd(publicKey: any, data: string, sig: Buffer): boolean {
  const key = toPublicKey(publicKey);
  try { return crypto.verify(null, Buffer.from(data, 'utf8'), key, sig); } catch { return false; }
}

export function sign(payload: any, secretOrKey: any, options: SignOptions = {}): string {
  if (payload == null || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new AhJwtError(Errors.INVALID_PAYLOAD, 'Payload must be a non-array object');
  }
  let chosenAlg = options.algorithm;
  if (!chosenAlg) {
    if (secretOrKey && typeof secretOrKey === 'object' && secretOrKey.type === 'private') {
      const t = secretOrKey.asymmetricKeyType;
      if (t === 'rsa' || t === 'rsa-pss') chosenAlg = 'RS256';
      else if (t === 'ec') chosenAlg = 'ES256';
      else if (t === 'ed25519' || t === 'ed448') chosenAlg = 'EdDSA';
      else chosenAlg = 'RS256';
    } else {
      chosenAlg = 'HS256';
    }
  }
  validateAlgorithm(chosenAlg);

  const header: JwtHeader = { alg: chosenAlg, typ: 'JWT', ...(options.header || {}) };
  if (options.keyid) header.kid = options.keyid;

  const now = nowSeconds();
  const claims: any = { ...payload };
  if (options.issuer != null) claims.iss = options.issuer;
  if (options.subject != null) claims.sub = options.subject;
  if (options.audience != null) claims.aud = options.audience;
  if (options.jwtid != null) claims.jti = options.jwtid;
  if (options.expiresIn != null) {
    claims.exp = now + parseExpiresIn(options.expiresIn);
  }
  if (options.notBefore != null) {
    claims.nbf = now + parseExpiresIn(options.notBefore);
  }
  if (claims.iat == null) claims.iat = now;

  const headerSeg = encodeSegment(header);
  const payloadSeg = encodeSegment(claims);
  const data = `${headerSeg}.${payloadSeg}`;

  let sigBuf: Buffer;
  if (isHmac(chosenAlg)) sigBuf = signHmac(secretOrKey, data, chosenAlg);
  else if (isRsa(chosenAlg)) sigBuf = signRsa(secretOrKey, data, chosenAlg);
  else if (isEc(chosenAlg)) sigBuf = signEc(secretOrKey, data, chosenAlg);
  else if (isEd(chosenAlg)) sigBuf = signEd(secretOrKey, data);
  else throw new AhJwtError(Errors.INVALID_ALGORITHM, 'Unsupported algorithm');

  return `${data}.${base64UrlEncode(sigBuf)}`;
}

function isKeyObject(x: any): boolean {
  return !!x && typeof x === 'object' && x.type === 'private' || x.type === 'public';
}

function splitToken(token: string): { headerSeg: string; payloadSeg: string; sigSeg: string; header: any; payload: any } {
  if (typeof token !== 'string') throw new AhJwtError(Errors.INVALID_TOKEN, 'Token must be a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw new AhJwtError(Errors.INVALID_TOKEN, 'Malformed token');
  const [h, p, s] = parts;
  const header = decodeSegment(h);
  const payload = decodeSegment(p);
  if (!header || typeof header !== 'object' || !header.alg) {
    throw new AhJwtError(Errors.INVALID_TOKEN, 'Invalid header');
  }
  validateAlgorithm(header.alg);
  if (header.alg === 'none') throw new AhJwtError(Errors.INVALID_ALGORITHM, 'none not allowed');
  return { headerSeg: h, payloadSeg: p, sigSeg: s, header, payload };
}

export function decode(token: string, options: DecodeOptions = {}): any {
  const { header, payload, sigSeg } = splitToken(token);
  if (options.complete) {
    return { header, payload, signature: sigSeg };
  }
  return payload;
}

export function verify(token: string, secretOrKey: any, options: VerifyOptions = {}): any {
  const { headerSeg, payloadSeg, sigSeg, header, payload } = splitToken(token);
  const alg = header.alg;

  // Normalize PEM strings/buffers to a key object for algorithm detection.
  let detectionKey = secretOrKey;
  if (typeof secretOrKey === 'string' || Buffer.isBuffer(secretOrKey)) {
    const s = String(secretOrKey);
    if (s.includes('KEY')) {
      try { detectionKey = crypto.createPublicKey(secretOrKey); }
      catch { try { detectionKey = crypto.createPublicKey(crypto.createPrivateKey(secretOrKey)); } catch {} }
    }
  }
  // algorithm allow-list
  let allowed = options.algorithms;
  if (!allowed || allowed.length === 0) {
    if (typeof secretOrKey === 'string' || Buffer.isBuffer(secretOrKey)) {
      if (detectionKey && detectionKey.type === 'public') {
        const t = detectionKey.asymmetricKeyType;
        if (t === 'rsa' || t === 'rsa-pss') allowed = ['RS256', 'RS384', 'RS512'];
        else if (t === 'ec') allowed = ['ES256', 'ES384', 'ES512'];
        else if (t === 'ed25519' || t === 'ed448') allowed = ['EdDSA'];
        else allowed = ['HS256', 'HS384', 'HS512'];
      } else {
        allowed = ['HS256', 'HS384', 'HS512'];
      }
    } else if (detectionKey && detectionKey.type === 'public') {
      const t = detectionKey.asymmetricKeyType;
      if (t === 'rsa' || t === 'rsa-pss') allowed = ['RS256', 'RS384', 'RS512'];
      else if (t === 'ec') allowed = ['ES256', 'ES384', 'ES512'];
      else if (t === 'ed25519' || t === 'ed448') allowed = ['EdDSA'];
      else allowed = [alg];
    } else {
      allowed = [alg];
    }
  }
  if (!allowed.includes(alg)) {
    throw new AhJwtError(Errors.INVALID_ALGORITHM, `Algorithm ${alg} not allowed`);
  }
  validateAlgorithm(alg);

  const sig = base64UrlDecode(sigSeg);
  const data = `${headerSeg}.${payloadSeg}`;
  let ok = false;
  if (isHmac(alg)) ok = verifyHmac(secretOrKey, data, sig, alg);
  else if (isRsa(alg)) ok = verifyRsa(secretOrKey, data, sig, alg);
  else if (isEc(alg)) ok = verifyEc(secretOrKey, data, sig, alg);
  else if (isEd(alg)) ok = verifyEd(secretOrKey, data, sig);
  if (!ok) throw new AhJwtError(Errors.INVALID_SIGNATURE, 'Invalid signature');

  // claims validation
  const clock = options.clockTimestamp != null ? options.clockTimestamp : nowSeconds();
  const tol = options.clockTolerance || 0;

  if (!options.ignoreExpiration && payload && typeof payload === 'object' && payload.exp != null) {
    if (typeof payload.exp !== 'number') throw new AhJwtError(Errors.INVALID_CLAIM, 'exp must be number');
    if (clock > payload.exp + tol) {
      throw new AhJwtError(Errors.TOKEN_EXPIRED, 'Token expired');
    }
  }
  if (!options.ignoreNotBefore && payload && typeof payload === 'object' && payload.nbf != null) {
    if (typeof payload.nbf !== 'number') throw new AhJwtError(Errors.INVALID_CLAIM, 'nbf must be number');
    if (clock < payload.nbf - tol) {
      throw new AhJwtError(Errors.TOKEN_NOT_BEFORE, 'Token not active yet');
    }
  }
  if (payload && typeof payload === 'object' && payload.iat != null) {
    if (typeof payload.iat !== 'number') throw new AhJwtError(Errors.INVALID_CLAIM, 'iat must be number');
  }

  // issuer
  if (options.issuer != null) {
    const allowedIss = toArray(options.issuer)!;
    if (!allowedIss.includes(payload.iss)) {
      throw new AhJwtError(Errors.INVALID_CLAIM, 'Invalid issuer');
    }
  }
  // subject
  if (options.subject != null && payload.sub !== options.subject) {
    throw new AhJwtError(Errors.INVALID_CLAIM, 'Invalid subject');
  }
  // audience
  if (options.audience != null) {
    const want = toArray(options.audience)!;
    const got = toArray(payload.aud);
    if (!got || !got.some((a) => want.includes(a))) {
      throw new AhJwtError(Errors.INVALID_CLAIM, 'Invalid audience');
    }
  }

  if (options.complete) {
    return { header, payload, signature: sigSeg };
  }
  return payload;
}

export function refresh(token: string, secretOrKey: any, options: SignOptions & VerifyOptions = {}): string {
  // verify first (with provided verify options subset)
  const verifyOpts: VerifyOptions = {
    algorithms: options.algorithms,
    issuer: options.issuer,
    subject: options.subject,
    audience: options.audience,
    clockTolerance: options.clockTolerance,
    ignoreExpiration: options.ignoreExpiration,
  };
  const payload = verify(token, secretOrKey, verifyOpts);
  // strip standard claims that will be regenerated
  const { iat, exp, nbf, ...rest } = (payload && typeof payload === 'object') ? payload : {};
  const signOpts: SignOptions = { ...options };
  // ensure expiresIn if not provided? default keep original duration? Use 1h fallback
  if (signOpts.expiresIn == null && exp && iat) {
    const dur = exp - iat;
    if (dur > 0) signOpts.expiresIn = dur;
    else signOpts.expiresIn = '1h';
  } else if (signOpts.expiresIn == null) {
    signOpts.expiresIn = '1h';
  }
  return sign(rest, secretOrKey, signOpts);
}
