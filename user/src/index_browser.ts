//import axios from 'axios'

const curve = "P-384"; // Äquivalent zu secp384r1 in Web Crypto
const hash = "SHA-256"; // Web Crypto unterstützt SHA-256, SHA-384, SHA-512

export class Key {
    key: CryptoKey;

    constructor(key: CryptoKey) {
        this.key = key;
    }

    async get_buffer(): Promise<ArrayBuffer> {
        const jwk = await crypto.subtle.exportKey("jwk", this.key);

        if (jwk.d) {
            // Private key
            const privateKeyBytes = Uint8Array.from(atob(jwk.d), c => c.charCodeAt(0));
            return privateKeyBytes.buffer;
        } else if (jwk.x && jwk.y) {
            // Public key
            const xBytes = Uint8Array.from(atob(jwk.x), c => c.charCodeAt(0));
            const yBytes = Uint8Array.from(atob(jwk.y), c => c.charCodeAt(0));
            const uncompressedKey = new Uint8Array(1 + xBytes.length + yBytes.length);
            uncompressedKey[0] = 0x04; // Uncompressed point indicator
            uncompressedKey.set(xBytes, 1);
            uncompressedKey.set(yBytes, 1 + xBytes.length);
            return uncompressedKey.buffer;
        }

        throw new Error("Unsupported key type");
    }

    get_object(): CryptoKey {
        return this.key;
    }
}

export class SecretKey extends Key {}
export class PublicKey extends Key {}

/**
 * Computes an elliptic curve keypair.
 *
 * @return tuple with (secret key, public key)
 */
export async function generate_keypair(): Promise<[SecretKey, PublicKey]> {
    const keyPair = await crypto.subtle.generateKey(
        {
            name: "ECDSA",
            namedCurve: curve,
        },
        true, // extractable
        ["sign", "verify"]
    );

    return [new SecretKey(keyPair.privateKey), new PublicKey(keyPair.publicKey)];
}

/**
 * Generates the default curve from the given secret key.
 *
 * @return ECDH instance (public key)
 */
export async function generate_curve(secret_key: SecretKey): Promise<CryptoKey> {
    return crypto.subtle.importKey(
        "jwk",
        await crypto.subtle.exportKey("jwk", secret_key.key),
        {
            name: "ECDH",
            namedCurve: curve,
        },
        false, // non-extractable
        ["deriveKey", "deriveBits"]
    );
}

/**
 * Computes a point on the curve using the secret key.
 *
 * @return the computed point
 */
export async function compute_dh_point(point: ArrayBuffer, secret_key: SecretKey): Promise<ArrayBuffer> {
    const derivedBits = await crypto.subtle.deriveBits(
        {
            name: "ECDH",
            public: await crypto.subtle.importKey(
                "raw",
                point,
                {
                    name: "ECDH",
                    namedCurve: curve,
                },
                false,
                []
            ),
        },
        secret_key.get_object(),
        384 // P-384 key size in bits
    );

    return derivedBits;
}

/**
 * Verifies the given signature.
 *
 * @return true, iff the signature is valid
 */
export async function verify(public_key: PublicKey, message: string, signature: string): Promise<boolean> {
    const encoder = new TextEncoder();
    const valid = await crypto.subtle.verify(
        {
            name: "ECDSA",
            hash: { name: hash },
        },
        public_key.get_object(),
        Uint8Array.from(atob(signature), c => c.charCodeAt(0)),
        encoder.encode(message)
    );

    return valid;
}

/**
 * Signs the given message.
 *
 * @return base64-encoded signature
 */
export async function sign(secret_key: SecretKey, message: string): Promise<string> {
    const encoder = new TextEncoder();
    const signature = await crypto.subtle.sign(
        {
            name: "ECDSA",
            hash: { name: hash },
        },
        secret_key.get_object(),
        encoder.encode(message)
    );

    return btoa(String.fromCharCode(...new Uint8Array(signature)));
}

/**
 * Converts the key to Base64.
 */
export async function toBase64(key: CryptoKey): Promise<string> {
    const exportedKey = await crypto.subtle.exportKey('raw', key);

    const binary = String.fromCharCode(...new Uint8Array(exportedKey));
    const b64 = btoa(binary);

    return b64;
}

/**
 * Generates a secure random 64-bit integer as a string.
 */
export function generateSecureI64(): string {
    const array = new Uint32Array(2);
    crypto.getRandomValues(array);
    return BigInt((array[0] << 32) | array[1]).toString();
}


function pemToArrayBuffer(pem: string): ArrayBuffer {
    const b64 = pem
        .replace(/-----(BEGIN|END) [A-Z ]+-----/g, "")
        .replace(/\s+/g, "");
    const binary = atob(b64);
    const buffer = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        buffer[i] = binary.charCodeAt(i);
    }
    return buffer.buffer;
}

function arrayBufferToPem(buffer: ArrayBuffer, label: string): string {
    const binary = String.fromCharCode(...new Uint8Array(buffer));
    const b64 = btoa(binary);
    return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g)?.join("\n")}\n-----END ${label}-----`;
}


export async function initialize() {
    const UPPIT = "UPPIT_KEY";
    const SIGN = "SIGN_KEY";

    // Funktion zum Laden und Speichern von Schlüsseln
    async function generateAndStoreKeyPair(keyName: string): Promise<CryptoKeyPair> {
        const privateKeyPem = localStorage.getItem(`${keyName}_PRIVATE`);
        const publicKeyPem = localStorage.getItem(`${keyName}_PUBLIC`);

        if (privateKeyPem && publicKeyPem) {
            const privateKey = await crypto.subtle.importKey(
                "pkcs8",
                pemToArrayBuffer(privateKeyPem),
                {
                    name: "ECDSA",
                    namedCurve: "P-384",
                },
                true,
                ["sign"]
            );

            const publicKey = await crypto.subtle.importKey(
                "spki",
                pemToArrayBuffer(publicKeyPem),
                {
                    name: "ECDSA",
                    namedCurve: "P-384",
                },
                true,
                ["verify"]
            );

            return { privateKey, publicKey };
        } else {
            const keyPair = await crypto.subtle.generateKey(
                {
                    name: "ECDSA",
                    namedCurve: "P-384",
                },
                true,
                ["sign", "verify"]
            );

            const exportedPrivateKey = arrayBufferToPem(
                await crypto.subtle.exportKey("pkcs8", keyPair.privateKey),
                "PRIVATE KEY"
            );
            const exportedPublicKey = arrayBufferToPem(
                await crypto.subtle.exportKey("spki", keyPair.publicKey),
                "PUBLIC KEY"
            );

            localStorage.setItem(`${keyName}_PRIVATE`, exportedPrivateKey);
            localStorage.setItem(`${keyName}_PUBLIC`, exportedPublicKey);

            return keyPair;
        }
    }

    // Hauptlogik
    const uppit = await generateAndStoreKeyPair(SIGN);
    const sign = await generateAndStoreKeyPair(UPPIT);

    // Beispiel: Private Schlüssel als Base64 ausgeben
    console.log("UPPIT Private Key (Base64):", btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("pkcs8", uppit.privateKey)))));
    console.log("SIGN Private Key (Base64):", btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("pkcs8", sign.privateKey)))));
    console.log(await toBase64(uppit.publicKey));
}

/*
const [sk, pk] = generate_keypair();
const [sk2, pk2] = generate_keypair();
*/
/*
const loadedPrivateKey = privateKey.export({
    type: 'pkcs8',
    format: 'pem',
})

const privateKeyObj = crypto.createPrivateKey({
    key: loadedPrivateKey,
    format: 'pem',
});*/

export interface InitializationRequest {
    dh_key: string;
    sign_key: string;
    signature: string;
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

export interface IdPRegistrationRequest {
    id: string;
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

initialize()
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
