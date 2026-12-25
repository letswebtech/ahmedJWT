# ⚠️ Deprecated

**ahmedjwt is deprecated.** Please use **[cipher-jwt](https://www.npmjs.com/package/cipher-jwt)** instead.

- npm: https://www.npmjs.com/package/cipher-jwt
- GitHub: https://github.com/letswebtech/cipher-jwt

Install the new package:

```bash
npm install cipher-jwt
```

---

# ahmedjwt

A small, zero-dependency JSON Web Token (JWT) library for Node.js with TypeScript types.

Inspired by [Tymon's jwt-auth](https://github.com/tymondesigns/jwt-auth).

## Install

```bash
npm install ahmedjwt
```

## Usage

```js
const { sign, verify, decode, refresh } = require('ahmedjwt');

const token = sign({ sub: '123', role: 'admin' }, 'secret', { expiresIn: '1h' });
const payload = verify(token, 'secret');
console.log(payload);

// decode without verifying
const decoded = decode(token, { complete: true });
console.log(decoded.header, decoded.payload);
```

### Asymmetric keys (RS256 / ES256 / EdDSA)

```js
const crypto = require('crypto');
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

const token = sign({ sub: 'user' }, privateKey, { algorithm: 'RS256', expiresIn: '2h' });
const payload = verify(token, publicKey);
```

### Options

`sign(payload, secretOrKey, options)`:

- `algorithm`: `HS256` (default), `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `EdDSA`
- `expiresIn`: seconds or string like `'1h'`, `'30m'`, `'7d'`
- `notBefore`: seconds or string offset
- `issuer`, `subject`, `audience`, `jwtid`
- `header`: extra header fields
- `keyid`

`verify(token, secretOrKey, options)`:

- `algorithms`: allowed algorithms (defaults based on key type)
- `issuer`, `subject`, `audience`
- `clockTolerance`: seconds
- `ignoreExpiration`, `ignoreNotBefore`
- `clockTimestamp`: override "now"
- `complete`: return `{ header, payload, signature }`

`refresh(token, secretOrKey, options)` verifies the token and issues a new one.

### Errors

All errors are instances of `AhJwtError` with a `code` property:
`INVALID_TOKEN`, `INVALID_SIGNATURE`, `TOKEN_EXPIRED`, `TOKEN_NOT_BEFORE`, `INVALID_ALGORITHM`, `INVALID_SECRET`, `INVALID_PAYLOAD`, `INVALID_CLAIM`.

## License

MIT
