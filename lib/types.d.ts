export type Algorithm = 'HS256' | 'HS384' | 'HS512' | 'RS256' | 'RS384' | 'RS512' | 'ES256' | 'ES384' | 'ES512' | 'EdDSA';
export interface JwtHeader {
    alg: string;
    typ?: string;
    [key: string]: any;
}
export interface SignOptions {
    algorithm?: Algorithm;
    expiresIn?: string | number;
    notBefore?: string | number;
    issuer?: string;
    subject?: string;
    audience?: string | string[];
    jwtid?: string;
    header?: Record<string, any>;
    keyid?: string;
}
export interface VerifyOptions {
    algorithms?: string[];
    issuer?: string | string[];
    subject?: string;
    audience?: string | string[];
    clockTolerance?: number;
    ignoreExpiration?: boolean;
    ignoreNotBefore?: boolean;
    clockTimestamp?: number;
    complete?: boolean;
}
export interface DecodeOptions {
    complete?: boolean;
}
export interface CompleteToken {
    header: JwtHeader;
    payload: any;
    signature: string;
}
