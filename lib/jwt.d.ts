import { SignOptions, VerifyOptions, DecodeOptions } from './types';
export declare function sign(payload: any, secretOrKey: any, options?: SignOptions): string;
export declare function decode(token: string, options?: DecodeOptions): any;
export declare function verify(token: string, secretOrKey: any, options?: VerifyOptions): any;
export declare function refresh(token: string, secretOrKey: any, options?: SignOptions & VerifyOptions): string;
