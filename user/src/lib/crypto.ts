import * as crypto from "node:crypto"
import elliptic from 'elliptic';
import BN from 'bn.js';

const curve = "secp384r1"
const hash = "sha3-256"

export class Key {
    keyObject: crypto.KeyObject

    constructor(keyObject: crypto.KeyObject) {
        this.keyObject = keyObject
    }

    get_buffer(): Buffer {
        const jwk = this.keyObject.export({
            format: 'jwk'
        });

        if (typeof jwk.d === 'string') {
            const ec = crypto.createECDH(curve)
            ec.setPrivateKey(Buffer.from(jwk.d, 'base64'))

            return ec.getPrivateKey()
        } else if (typeof jwk.x === 'string' && typeof jwk.y === 'string') {
            return Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, 'base64'), Buffer.from(jwk.y, 'base64')])
        }

        throw new Error("Unsupported key type")
    }

    get_object(): crypto.KeyObject {
        return this.keyObject
    }
}

export class SecretKey extends Key {
}

export class PublicKey extends Key {
}

/**
 * Computes an elliptic curve keypair.
 *
 * @return tuple with (secret key, public key)
 */
export function generate_keypair(): [SecretKey, PublicKey] {
    const {privateKey, publicKey} = crypto.generateKeyPairSync('ec', {
        namedCurve: curve,
    });

    return [new SecretKey(privateKey), new PublicKey(publicKey)]
}

/**
 * Generates the default curve from the given secret key.
 *
 * @return ECDH instance
 */
export function generate_curve(secret_key: SecretKey): crypto.ECDH {
    const ec = crypto.createECDH(curve)
    ec.setPrivateKey(secret_key.get_buffer())

    return ec
}

/**
 * Computes a point on the curve using the secret key.
 *
 * @return the computed point
 */
export function compute_dh_point(point: Buffer, secret_key: SecretKey): Buffer {
    const privateKeyBuffer = new BN(secret_key.get_buffer());
    const ec = new elliptic.ec('p384');
    const publicKey = ec.keyFromPublic(point);

    const sharedPoint = publicKey.getPublic().mul(privateKeyBuffer)

    // We've to do a little hack here, node.js crypto removes the parity, so the result can no longer be used for further computations
    // so we've to use the elliptic library to compute the point on the curve to get also the y-value
    return Buffer.concat([Buffer.from([4]), sharedPoint.getX().toBuffer(), sharedPoint.getY().toBuffer()])
}

/**
 * Verifies the given signature.
 *
 * @return true, iff the signature is valid
 */
export function verify(public_key: PublicKey, message: string, signature: string): boolean {
    const verify = crypto.createVerify(hash)
    verify.write(message)
    verify.end()

    return verify.verify(public_key.get_buffer(), signature, 'base64')
}

export function sign(secret_key: SecretKey, message: string): string {
    const signer = crypto.createSign(hash)
    signer.write(message)
    signer.end()

    return signer.sign(secret_key.get_object(), 'base64')
}

export function toBase64(key: Key | Buffer): string {
    let rtn;
    if (key instanceof Key) {
        rtn = crypto.ECDH.convertKey(key.get_buffer(), curve, 'binary', 'base64', 'compressed')
    } else {
        rtn = crypto.ECDH.convertKey(key, curve, 'binary', 'base64', 'compressed')
    }

    if (rtn instanceof Buffer) {
        return rtn.toString('base64')
    }

    return rtn
}

export function fromBase64(base64Str: string): Buffer {
    return Buffer.from(base64Str, 'base64');
}
