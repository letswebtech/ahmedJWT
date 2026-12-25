"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Errors = exports.AhJwtError = void 0;
class AhJwtError extends Error {
    constructor(code, message) {
        super(message || code);
        this.name = 'AhJwtError';
        this.code = code;
    }
}
exports.AhJwtError = AhJwtError;
exports.Errors = {
    INVALID_TOKEN: 'INVALID_TOKEN',
    INVALID_SIGNATURE: 'INVALID_SIGNATURE',
    TOKEN_EXPIRED: 'TOKEN_EXPIRED',
    TOKEN_NOT_BEFORE: 'TOKEN_NOT_BEFORE',
    INVALID_ALGORITHM: 'INVALID_ALGORITHM',
    INVALID_SECRET: 'INVALID_SECRET',
    MISSING_SECRET: 'MISSING_SECRET',
    INVALID_PAYLOAD: 'INVALID_PAYLOAD',
    INVALID_CLAIM: 'INVALID_CLAIM',
};
