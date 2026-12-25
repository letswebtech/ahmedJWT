export declare class AhJwtError extends Error {
    code: string;
    constructor(code: string, message?: string);
}
export declare const Errors: {
    readonly INVALID_TOKEN: "INVALID_TOKEN";
    readonly INVALID_SIGNATURE: "INVALID_SIGNATURE";
    readonly TOKEN_EXPIRED: "TOKEN_EXPIRED";
    readonly TOKEN_NOT_BEFORE: "TOKEN_NOT_BEFORE";
    readonly INVALID_ALGORITHM: "INVALID_ALGORITHM";
    readonly INVALID_SECRET: "INVALID_SECRET";
    readonly MISSING_SECRET: "MISSING_SECRET";
    readonly INVALID_PAYLOAD: "INVALID_PAYLOAD";
    readonly INVALID_CLAIM: "INVALID_CLAIM";
};
