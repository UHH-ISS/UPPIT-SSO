import { postWithRetry } from './api';
import { PublicKey, SecretKey, sign, toBase64 } from './crypto';

export interface CreateUserRequest {
    dh_key: string;
    sign_key: string;
    signature: string;
}

export function createUserRequest(dhPublic: PublicKey, signSecret: SecretKey, signPublic: PublicKey): CreateUserRequest {
    const dhKey = toBase64(dhPublic);
    const signKey = toBase64(signPublic);

    return {
        dh_key: dhKey,
        sign_key: signKey,
        signature: sign(signSecret, dhKey + signKey),
    };
}

export function postCreateUser(idp: string | undefined, request: CreateUserRequest) {
    return postWithRetry(
        `http://${idp}/user/create`,
        request,
        {'Content-Type': 'application/json'},
        'Identity provider',
    );
}
