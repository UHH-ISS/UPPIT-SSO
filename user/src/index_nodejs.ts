import * as crypto from "node:crypto"
import fs from 'fs';
import * as mnemonicId from 'mnemonic-id';
import { compute_dh_point, fromBase64, generate_keypair, PublicKey, SecretKey, sign, toBase64 } from './lib/crypto';
import { postWithRetry } from './lib/api';
import { createUserRequest, postCreateUser } from './lib/identity';
import { loginAccount } from './lib/login';
import { loadState, saveState } from './lib/state';

require('dotenv').config();

export { Key, SecretKey, PublicKey, generate_keypair, generate_curve, compute_dh_point, verify, sign, toBase64, fromBase64 } from './lib/crypto';
export type { CreateUserRequest as InitializationRequest } from './lib/identity';

function generateSecureI64(): String {
    const buf = crypto.randomBytes(8);

    return buf.readBigInt64BE().toString();
}

function generateAndStoreKeyPair(keyName: String) {
    const privateKeyPath = `${keyName}_private.key`;
    const publicKeyPath = `${keyName}_public.key`;
    let privateKeyPem, publicKeyPem;

    try {
        privateKeyPem = fs.readFileSync(privateKeyPath, 'utf8');
        publicKeyPem = fs.readFileSync(publicKeyPath, 'utf8');
    } catch (err) {
    }

    if (privateKeyPem && publicKeyPem) {
        const privateKey = crypto.createPrivateKey({
            key: privateKeyPem,
            format: 'pem',
        });

        const publicKey = crypto.createPublicKey({
            key: publicKeyPem,
            format: 'pem',
        });

        return [new SecretKey(privateKey), new PublicKey(publicKey)];
    } else {
        const [privateKey, publicKey] = generate_keypair();

        const exportedPrivateKey = privateKey.get_object().export({
            type: 'pkcs8',
            format: 'pem'
        });

        const exportedPublicKey = publicKey.get_object().export({
            type: 'spki',
            format: 'pem'
        });

        fs.writeFileSync(privateKeyPath, exportedPrivateKey);
        fs.writeFileSync(publicKeyPath, exportedPublicKey);

        return [privateKey, publicKey];
    }
}

function format(str: string, ...args: any[]): string {
    let formattedString = str;
    args.forEach((arg) => {
        formattedString = formattedString.replace(/{}/, arg);
    });
    return formattedString;
}

function requireExistingKeyPair(keyName: string) {
    for (const kind of ['private', 'public']) {
        const keyPath = `${keyName}_${kind}.key`;
        if (!fs.existsSync(keyPath)) {
            throw new Error(`Missing key file ${keyPath}; register first before logging in`);
        }
    }
}

function requireCompleteKeyPairOrNone(keyName: string) {
    const hasPrivateKey = fs.existsSync(`${keyName}_private.key`);
    const hasPublicKey = fs.existsSync(`${keyName}_public.key`);

    if (hasPrivateKey !== hasPublicKey) {
        throw new Error(`Incomplete key pair for ${keyName}; refusing to overwrite existing key files`);
    }
}

async function runCreateIdentity() {
    const IDP_URL = process.env.IDP_ENDPOINT;

    if (!IDP_URL) {
        throw new Error('IDP_ENDPOINT is not set');
    }

    const state = loadState(IDP_URL);

    if (state.userId) {
        throw new Error(`User identity already exists: ${state.userId}`);
    }

    if (state.accounts.length > 0) {
        throw new Error('Local accounts exist but no user identity; refusing to create a new identity');
    }

    requireCompleteKeyPairOrNone('uppit');
    requireCompleteKeyPairOrNone('sign');

    const [, dh_u] = generateAndStoreKeyPair('uppit');
    const [sign_sk, sign_pk] = generateAndStoreKeyPair('sign');

    const request = createUserRequest(dh_u, sign_sk, sign_pk);
    const response = await postCreateUser(IDP_URL, request);

    if (response.status !== 200) {
        throw new Error(`Identity provider user creation failed with status ${response.status}`);
    }

    const userId = response.data;

    if (typeof userId !== 'string' || userId.length === 0) {
        throw new Error('Identity provider returned an invalid user id');
    }

    state.userId = userId;
    saveState(state);
    fs.writeFileSync('user_id', userId);

    console.log(`Created user identity ${userId} at ${IDP_URL}`);
}

async function runLogin(username?: string) {
    const IDP_URL = process.env.IDP_ENDPOINT ?? '';
    const RP_ENDPOINT = process.env.RP_ENDPOINT ?? '';

    if (!RP_ENDPOINT) {
        throw new Error('RP_ENDPOINT is not set');
    }

    requireExistingKeyPair("uppit");
    requireExistingKeyPair("sign");

    let [k_u, dh_u] = generateAndStoreKeyPair("uppit");
    let [sign_sk] = generateAndStoreKeyPair("sign");

    const state = loadState(IDP_URL);
    if (!state.userId) {
        throw new Error('No userId in account state; register first before logging in');
    }

    const account = state.accounts.find((stored) =>
        stored.rp === RP_ENDPOINT && (username === undefined || stored.username === username));

    if (!account) {
        const selection = username === undefined
            ? `at relying party \`${RP_ENDPOINT}\``
            : `for username \`${username}\` at relying party \`${RP_ENDPOINT}\``;
        throw new Error(`No stored account ${selection}`);
    }

    const result = await loginAccount(account, {
        idp: IDP_URL,
        rp: RP_ENDPOINT,
        userId: state.userId,
        dhSecret: k_u,
        dhPublic: dh_u,
        signSecret: sign_sk,
    });

    console.log(format("Logged in as `{}` at relying party `{}`", result.username, result.rp));
}

export interface RPRegistration2Request {
    dh_ss: string;
    dh_ur: string;
    dh_sur: string;
    dh_ssur: string;
    signature: string;
    threshold: number;
}

export interface RPRegistration1Response {
    threshold: number;
    dh_s: string;
    dh_ss: string;
    signature: string;
}

export interface RPLogin1Response {
    dh_ssr: string;
    signature: string;
}

export interface RPLogin2Request {
    dh_ss: string;
    dh_ur: string;
    dh_sur: string;
    dh_ssur: string;
    dh_ssrur: string;
    authenticator_signature: string;
}

export interface IdPRegistrationResponse {
    dh_ur: string;
    dh_sur: string;
    dh_ssur: string;
    threshold: number,
    auth_server_signature: string;
}

export interface IdPRegistrationRequest {
    id: string,
    dh_su: string;
    dh_ssu: string;
    threshold: number;
    signature: string;
}

export interface IdPLoginRequest {
    id: string;
    dh_u: string;
    dh_su: string;
    dh_ssu: string;
    dh_ssru: string;
    signature: string;
}

export interface IdPLoginResponse {
    dh_ur: string;
    dh_sur: string;
    dh_ssur: string;
    dh_ssrur: string;
    authenticator_signature: string;
}

async function runRegister(username?: string) {
    if (username !== undefined) {
        username = username.trim();
        if (username === '') {
            throw new Error('Username must not be empty');
        }
    }

    console.log("Start initialization.");

// load keys
    let [k_u, dh_u] = generateAndStoreKeyPair("uppit");
    let [sign_sk, sign_pk] = generateAndStoreKeyPair("sign");

// load const values
    const IDP_URL = process.env.IDP_ENDPOINT;
    const RP_ENDPOINT = process.env.RP_ENDPOINT;

    console.log("IdP endpoint: " + IDP_URL);

    console.log("Initialization finished.");

    const state = loadState(IDP_URL ?? '');
    let user_id = state.userId ?? '';

    if (!user_id) {
        console.log("Register user at identity provider...");

        try {
            const request = createUserRequest(dh_u, sign_sk, sign_pk);
            const response = await postCreateUser(IDP_URL, request);

            if (response.status === 200) {
                user_id = response.data as string;
                fs.writeFileSync('user_id', user_id);
                state.userId = user_id;
                saveState(state);

                console.log('Created user at identity provider', user_id);
            }
        } catch (error) {
            // @ts-ignore
            if (error.data && !error.data.error.include("user_dh_key_key")) {
                console.log('Error during user creation at identity provider');
            } else {
                // @ts-ignore
                console.log('User has already an account with id: ' + user_id);
            }
        }
    }

    // start account creation
    let reg1Response: RPRegistration1Response;

    username ??= mnemonicId.createLongNameId();
    console.log(format("Create new account with username `{}` at relying party `{}`", username, RP_ENDPOINT));

    try {
        const response = await postWithRetry(
            format('http://{}/register1', RP_ENDPOINT),
            username,
            {'Content-Type': 'text/plain'},
            'Relying party',
        );

        if (response.status === 200) {
            reg1Response = response.data as RPRegistration1Response;
        }
    } catch (error) {
        // @ts-ignore
        console.log('Error during account creation at relying party: ', error);
    }

    // @ts-ignore
    if (reg1Response === undefined) return;
    console.log("Got challenge from relying party:");
    console.log(reg1Response);

    let dh_s = fromBase64(reg1Response.dh_s);
    let dh_ss = fromBase64(reg1Response.dh_ss);
    let regAuthResponse: IdPRegistrationResponse;
    let dh_su_encoded = '';
    let dh_ssu_encoded = '';
    try {
        dh_su_encoded = toBase64(compute_dh_point(dh_s, k_u));
        dh_ssu_encoded = toBase64(compute_dh_point(dh_ss, k_u));

        const initRequest = (): IdPRegistrationRequest => {
            let to_sign = format("{}{}{}{}", user_id, dh_su_encoded, dh_ssu_encoded, reg1Response.threshold);
            let signature = sign(sign_sk, to_sign);

            return {
                id: user_id,
                dh_ssu: dh_ssu_encoded,
                dh_su: dh_su_encoded,
                threshold: reg1Response.threshold,
                signature: signature,
            };
        };

        const request = initRequest();
        const response = await postWithRetry(
            format('http://{}/register', IDP_URL),
            request,
            {'Content-Type': 'application/json'},
            'Identity provider',
        );

        if (response.status === 200) {
            regAuthResponse = response.data as IdPRegistrationResponse;
        }
    } catch (error) {
        // @ts-ignore
        console.log('Error during account creation at relying party: ', error);
    }

    // @ts-ignore
    if (regAuthResponse === undefined) return;
    console.log("Got certificate from identity provider:");
    console.log(regAuthResponse);


    try {
        const initRequest = (): RPRegistration2Request => {
            return {
                dh_ss: reg1Response.dh_ss,
                dh_ur: regAuthResponse.dh_ur,
                dh_sur: regAuthResponse.dh_sur,
                dh_ssur: regAuthResponse.dh_ssur,
                signature: regAuthResponse.auth_server_signature,
                threshold: reg1Response.threshold,
            };
        };

        const request = initRequest();
        const response = await postWithRetry(
            format('http://{}/register2', RP_ENDPOINT),
            request,
            {'Content-Type': 'application/json'},
            'Relying party',
        );

        if (response.status === 200) {
            state.accounts.push({
                rp: RP_ENDPOINT ?? '',
                username,
                threshold: reg1Response.threshold,
                dhS: reg1Response.dh_s,
                dhSS: reg1Response.dh_ss,
                dhSU: dh_su_encoded,
                dhSSU: dh_ssu_encoded,
                createdAt: new Date().toISOString(),
            });
            saveState(state);

            console.log("Account was successfully created.");
        }
    } catch (error) {
        // @ts-ignore
        console.log('Error during account creation at relying-party: ', error);
    }
}

function runAccounts() {
    const state = loadState(process.env.IDP_ENDPOINT ?? '');

    if (state.accounts.length === 0) {
        console.log('No local accounts stored.');
        return;
    }

    for (const account of state.accounts) {
        console.log(format(
            'RP: {}, username: {}, threshold: {}, createdAt: {}',
            account.rp,
            account.username,
            account.threshold,
            account.createdAt,
        ));
    }
}

async function main() {
    const [command, username] = process.argv.slice(2);

    if (command === 'create-identity') {
        await runCreateIdentity();
        return;
    }

    if (command === 'login') {
        await runLogin(username);
        return;
    }

    if (command === 'register') {
        await runRegister(username);
        return;
    }

    if (command === 'accounts') {
        runAccounts();
        return;
    }

    if (command !== undefined) {
        throw new Error(`Unknown command: ${command}`);
    }

    await runRegister();
}

main();

/*

// calculate dh_u from r_prime and dh_r
const dh_r = "A8iORHWTOLDjgJRlYS8F4GtHLIwV6EHHXw0T9ypZdJTvjloBf6pH+Dh8syx2YXZ45g=="
const r_prime = "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1JR2tBZ0VCQkRCS0JWdmYyak9yYmFXY2hjUGFOT3ZmaFB1WHZwaC9BSENNQXB5LzBxcmNDdDlPNXlnOFVUYzQKSkRWc1FJMHhVTWlnQndZRks0RUVBQ0toWkFOaUFBUXV5MHpXSk1jUkJmRXdnQnd2dUlpRGd6OEZWbjV5UUVLYQpnZmlvQ055M01VNXJBenJHaFdkR2YvdTJOS1RMaUMwQnpoeS82Vkl4OVA5RWZ4d3RZTW0xb0NaeFljL2s3cHo3ClFqei9uUzhLWVhQaytHeVFGMXZkOGZ1Zld0Q2cycWM9Ci0tLS0tRU5EIEVDIFBSSVZBVEUgS0VZLS0tLS0K"
const dh_u_check = "Aprh5Cx9MEggu5jjTtdTJqspqPB+kBhoaK3rqM0XfvLD1cDRWwrYYoMdKOYJOp0X3A=="

const dh_r_buffer = Buffer.from(dh_r, 'base64')
const r_prime_buffer = Buffer.from(r_prime, 'base64')

const r_secret = new SecretKey(
    crypto.createPrivateKey({
    key: r_prime_buffer,
    format: 'pem',
}))

const dh_u_computed = compute_dh_point(dh_r_buffer, r_secret)

console.log(Buffer.from(dh_u_check, 'base64').compare(dh_u_computed))

*/

/*
const sig_dh = sign(sk2, toBase64(pk))
const sig_sign = sign(sk2, toBase64(pk2))

const user_request = {
    "dh_key": toBase64(pk),
    "sign_key": toBase64(pk2),
    "sig_dh": sig_dh,
    "sig_sign": sig_sign
}*/


/*
const generateRequestData = (): InitializationRequest => {
    const [sk, pk] = generate_keypair();
    const [sk2, pk2] = generate_keypair();
    
    const to_sign = toBase64(pk) + toBase64(pk2);
    const signature = sign(sk2, to_sign);

    return {
      dh_key: toBase64(pk),
      sign_key: toBase64(pk2),
      signature: signature,
    };
  };


const postData = async (): Promise<void> => {
    try {
      const url = 'http://localhost:8080/user/create';
      const headers = { 'Content-Type': 'application/json' };

      // Neue Daten für den aktuellen Request generieren
      const user_request = generateRequestData();

      const response = await axios.post(url, user_request, { headers });
      console.log('Response:', response.data);
    } catch (error) {
      console.error('Error:', error);
    }
  };

  const executeRequestsInParallel = async (n: number): Promise<void> => {
    const requests = Array.from({ length: n }, (_, i) => {
      console.log(`Preparing request ${i + 1}/${n}`);
      return postData();
    });

    await Promise.all(requests);
    console.log('All requests completed.');
  };

const postDataSequentially = async (n: number): Promise<void> => {
    for (let i = 0; i < n; i++) {
      console.log(`Sending request ${i + 1}/${n}`);
      try {
        // Generiere neue Daten für jede Anfrage
        const userRequest = generateRequestData();

        // Führe die Anfrage aus
        const response = await axios.post('http://localhost:8080/user/create', userRequest, {
          headers: { 'Content-Type': 'application/json' },
        });

        console.log(`Response for request ${i + 1}:`, response.data);
      } catch (error) {
        console.error(`Error in request ${i + 1}:`, error);
      }
    }

    console.log('All requests completed sequentially.');
  };


const n = 10_000;
//executeRequestsInParallel(n);
postDataSequentially(n);
*/
/*

console.log(JSON.stringify(user_request, undefined, 2))


const cert_data = {
    "id": generateSecureI64(),
    "dh_key": toBase64(pk),
    "sign_key": toBase64(pk2),
}

const sig = sign(sk2, cert_data.id+cert_data.sign_key+cert_data.dh_key)
const sig_auth = sign(sk2, cert_data.id+cert_data.sign_key)

const user_req = {
    "data": cert_data,
    "signature": sig,
    "authority_signature": sig_auth,
    "auth_server_signature": ""
    }
    */

/*const sig2 = sign(sk2, JSONbig.stringify(user_req))
user_req.auth_server_signature = sig2*/
/*
console.log(JSON.stringify(user_req, undefined, 2))

const register_request = {
    "nonce": "-7790002447148886220",
    "id": "",
    "dh_su": "",
    "threshold": 0,
    "threshold_mac": "",
    "signature": "",
    "auth_server_nonce_signature": "MGUCMQDDLC4AD7E2fQVBm2Qq2MVCtse1nWvFC6dlDmjL445ywZsTiJvHDg4Dg3W/PXOBU3MCMAYyyfKhmO6tG/CXja6g78q/cx5naE2ptrLCKt7xEhZ3UyY9AKKSvTIJbCE2UJomuA==",
}

console.log(JSON.stringify(register_request, undefined, 2))
*/
