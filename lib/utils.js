"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.base64UrlEncode = base64UrlEncode;
exports.base64UrlDecode = base64UrlDecode;
exports.parseExpiresIn = parseExpiresIn;
exports.nowSeconds = nowSeconds;
exports.safeEqual = safeEqual;
function base64UrlEncode(input) {
    const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64UrlDecode(str) {
    let s = str.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4)
        s += '=';
    return Buffer.from(s, 'base64');
}
function parseExpiresIn(value) {
    if (typeof value === 'number') {
        if (!isFinite(value) || value < 0)
            throw new Error('invalid expiry');
        return Math.floor(value);
    }
    const str = String(value).trim();
    if (/^\d+$/.test(str)) {
        return parseInt(str, 10);
    }
    const match = str.match(/^(\d+)\s*(s|m|h|d|w)$/i);
    if (!match)
        throw new Error('invalid expiresIn format');
    const n = parseInt(match[1], 10);
    const unit = match[2].toLowerCase();
    const mult = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
    return n * mult[unit];
}
function nowSeconds() {
    return Math.floor(Date.now() / 1000);
}
function safeEqual(a, b) {
    if (a.length !== b.length)
        return false;
    // crypto.timingSafeEqual requires same length
    const crypto = require('crypto');
    return crypto.timingSafeEqual(a, b);
}
