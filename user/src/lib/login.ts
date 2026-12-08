import { compute_dh_point, fromBase64, sign, toBase64, PublicKey, SecretKey } from './crypto';
import { postWithRetry } from './api';
import type { StoredAccount } from './state';

export interface LoginOptions {
    idp: string;
    rp: string;
    userId: string;
    dhSecret: SecretKey;
    dhPublic: PublicKey;
    signSecret: SecretKey;
}

export interface LoginResult {
    rp: string;
    username: string;
    status: 200;
    authenticatorSignature: string;
}

interface Login1Response {
    dh_ssr: string;
    signature: string;
}

interface IdPLoginResponse {
    dh_ur: string;
    dh_sur: string;
    dh_ssur: string;
    dh_ssrur: string;
    authenticator_signature: string;
}

function endpoint(base: string, path: string): string {
    const root = /^https?:\/\//.test(base) ? base : `http://${base}`;
    return `${root.replace(/\/+$/, '')}${path}`;
}

function requireString(value: unknown, field: string): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`Missing field in response: ${field}`);
    }

    return value;
}

export async function loginAccount(account: StoredAccount, options: LoginOptions): Promise<LoginResult> {
    const login1 = await postWithRetry(
        endpoint(options.rp, '/login1'),
        account.username,
        {'Content-Type': 'text/plain'},
        'Relying party',
    );

    if (login1.status !== 200) {
        throw new Error(`Relying party login1 failed with status ${login1.status}`);
    }

    const dhSsr = requireString((login1.data as Partial<Login1Response> | undefined)?.dh_ssr, 'dh_ssr');
    const dhSsru = toBase64(compute_dh_point(fromBase64(dhSsr), options.dhSecret));
    const dhU = toBase64(options.dhPublic);
    const toSign = `${options.userId}${dhU}${account.dhSU}${account.dhSSU}${dhSsru}`;

    const idpLogin = await postWithRetry(
        endpoint(options.idp, '/user/login'),
        {
            id: options.userId,
            dh_u: dhU,
            dh_su: account.dhSU,
            dh_ssu: account.dhSSU,
            dh_ssru: dhSsru,
            signature: sign(options.signSecret, toSign),
        },
        {'Content-Type': 'application/json'},
        'Identity provider',
    );

    if (idpLogin.status !== 200) {
        throw new Error(`Identity provider login failed with status ${idpLogin.status}`);
    }

    const idpData = idpLogin.data as Partial<IdPLoginResponse> | undefined;
    const dhUr = requireString(idpData?.dh_ur, 'dh_ur');
    const dhSur = requireString(idpData?.dh_sur, 'dh_sur');
    const dhSsur = requireString(idpData?.dh_ssur, 'dh_ssur');
    const dhSsrur = requireString(idpData?.dh_ssrur, 'dh_ssrur');
    const authenticatorSignature = requireString(idpData?.authenticator_signature, 'authenticator_signature');

    const login2 = await postWithRetry(
        endpoint(options.rp, '/login2'),
        {
            dh_ss: account.dhSS,
            dh_ur: dhUr,
            dh_sur: dhSur,
            dh_ssur: dhSsur,
            dh_ssrur: dhSsrur,
            authenticator_signature: authenticatorSignature,
        },
        {'Content-Type': 'application/json'},
        'Relying party',
    );

    if (login2.status !== 200) {
        throw new Error(`Relying party login2 failed with status ${login2.status}`);
    }

    return {
        rp: options.rp,
        username: account.username,
        status: 200,
        authenticatorSignature,
    };
}
