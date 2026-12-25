"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __exportStar = (this && this.__exportStar) || function(m, exports) {
    for (var p in m) if (p !== "default" && !Object.prototype.hasOwnProperty.call(exports, p)) __createBinding(exports, m, p);
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.Errors = exports.AhJwtError = exports.refresh = exports.decode = exports.verify = exports.sign = void 0;
var jwt_1 = require("./jwt");
Object.defineProperty(exports, "sign", { enumerable: true, get: function () { return jwt_1.sign; } });
Object.defineProperty(exports, "verify", { enumerable: true, get: function () { return jwt_1.verify; } });
Object.defineProperty(exports, "decode", { enumerable: true, get: function () { return jwt_1.decode; } });
Object.defineProperty(exports, "refresh", { enumerable: true, get: function () { return jwt_1.refresh; } });
var errors_1 = require("./errors");
Object.defineProperty(exports, "AhJwtError", { enumerable: true, get: function () { return errors_1.AhJwtError; } });
Object.defineProperty(exports, "Errors", { enumerable: true, get: function () { return errors_1.Errors; } });
__exportStar(require("./types"), exports);
__exportStar(require("./utils"), exports);
