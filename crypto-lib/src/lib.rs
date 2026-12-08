use std::fmt;
use base64::{Engine};
use base64::engine::general_purpose::STANDARD;
use bcrypt::hash;
use openssl::bn::{BigNum, BigNumContext, MsbOption};
use openssl::ec::{EcGroup, EcKey, EcPoint, EcPointRef, PointConversionForm};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::rand::rand_bytes;
use openssl::sign::{Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode};
use serde::{Deserialize, Serialize, Deserializer, Serializer};

// number of bits for nonce generation
pub const NONCE_BITS: i32 = 256;
// number of bits for HMAC generation
pub const HMAC_BITS: usize = 256;
pub const AES_KEY_LENGTH: usize = 32; // 256 bits
pub const AES_IV_LENGTH: usize = 12;  // 96 bits for GCM

pub fn lp_get_group() -> Result<EcGroup, ErrorStack> {
    EcGroup::from_curve_name(Nid::SECP384R1)
}

// generates a secure i64
pub fn generate_secure_i64() -> Result<i64, ErrorStack> {
    let mut buf = [0u8; 8];
    rand_bytes(&mut buf)?;

    Ok(i64::from_be_bytes(buf))
}

// generates a random nonce with 256 bit
pub fn generate_nonce() -> Result<BigNum, ErrorStack> {
    let mut nonce = BigNum::new()?;

    nonce.rand(NONCE_BITS, MsbOption::MAYBE_ZERO, false)?;

    Ok(nonce)
}

// generates a key pair
pub fn generate_keypair() -> Result<(PKey<Private>, PKey<Public>), ErrorStack> {
    let group = lp_get_group()?;

    let secret_key = generate_secret_key()?;
    let public_key_point = generate_public_key(&secret_key)?;
    let public_key = EcKey::from_public_key(&group, &public_key_point)?;


    Ok((PKey::from_ec_key(secret_key)?, PKey::from_ec_key(public_key)?))
}

// Generates a random key (number) 0 < r < order(group)
pub fn generate_secret_key() -> Result<EcKey<Private>, ErrorStack> {
    let group = lp_get_group()?;
    let key = EcKey::generate(&group)?;

    Ok(key)
}

// Generates the public key of a given secret key (g^(sk) mod G)
pub fn generate_public_key(sk: &EcKey<Private>) -> Result<EcPoint, ErrorStack> {
    let group = lp_get_group()?;

    sk.public_key().to_owned(&group)
}

// Generates the public key of a given secret key
pub fn gen_public_key(sk: &PKey<Private>) -> Result<PKey<Public>, ErrorStack> {
    let group = lp_get_group()?;
    let public_key_point = generate_public_key(&sk.ec_key()?)?;
    let public_key = EcKey::from_public_key(&group, &public_key_point)?;

    PKey::from_ec_key(public_key)
}

// Computes g^(point * r) on a fixed group
pub fn compute_dh_point(point: &EcPoint, r: &EcKey<Private>) -> Result<EcPoint, ErrorStack> {
    let group = lp_get_group()?;
    let mut ctx = BigNumContext::new()?;
    let mut dh_point = EcPoint::new(&group)?;

    dh_point.mul(&group, point, r.private_key(), &mut ctx)?;

    if check_for_neutral_point(point) {
        Err(ErrorStack::get())
    } else {
        Ok(dh_point)
    }
}

// Checks if the given point is equals to the neutral point
pub fn check_for_neutral_point(point: &EcPoint) -> bool {
    let group = lp_get_group().unwrap();
    let mut ctx = BigNumContext::new().unwrap();

    let neutral_point = EcPoint::new(&group).unwrap();
    point.eq(&group, &neutral_point, &mut ctx).unwrap()
}

// signs the given message
pub fn sign(secret_key: &PKey<Private>, message: &str) -> Result<String, ErrorStack> {
    let mut signer = Signer::new(MessageDigest::sha3_256(), secret_key)?;
    signer.update(message.as_bytes())?;

    let signature = signer.sign_to_vec()?;
    Ok(STANDARD.encode(&signature))
}

// verifies the given message
pub fn verify(public_key: &PKey<Public>, message: &str, signature: &str) -> Result<bool, ErrorStack> {
    let mut verifier = Verifier::new(MessageDigest::sha3_256(), public_key)?;
    verifier.update(message.as_bytes())?;

    let signature_bytes = STANDARD.decode(signature).map_err(|_| ErrorStack::get())?;
    verifier.verify(&signature_bytes)
}

// generates a secure 256 bit HMAC key
pub fn generate_hmac_key() -> Result<PKey<Private>, ErrorStack> {
    let mut key = vec![0; HMAC_BITS];
    rand_bytes(&mut key)?;

    PKey::hmac(&key)
}

// calculates the HMAC of the given data
pub fn calculate_hmac(key: &PKey<Private>, data: &str) -> Result<String, anyhow::Error> {
    let mut signer = Signer::new(MessageDigest::sha3_256(), key)?;
    signer.update(data.as_bytes())?;

    let result = signer.sign_to_vec()?;
    Ok(STANDARD.encode(result))
}

// verifies the HMAC under the given key for the given data
pub fn verify_hmac(key: &PKey<Private>, data: &str, hmac: &str) -> Result<bool, anyhow::Error> {
    let computed_hmac = calculate_hmac(key, data)?;

    Ok(computed_hmac.eq(hmac))
}

pub fn serialize_ec_point_serde<S>(point: &EcPoint, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer {
    let base64 = serialize_ec_point(point).map_err(serde::ser::Error::custom)?;

    serializer.serialize_str(&base64)
}

pub fn serialize_ec_point(point: &EcPoint) -> Result<String, ErrorStack> {
    let group = lp_get_group()?;
    let mut ctx = BigNumContext::new()?;

    let buf = point.to_bytes(&group, PointConversionForm::COMPRESSED, &mut ctx)?;
    Ok(STANDARD.encode(&buf))
}

pub fn deserialize_ec_point(base64_str: &str) -> Result<EcPoint, anyhow::Error>
{
    let bytes = STANDARD.decode(base64_str)?;

    let group = lp_get_group()?;
    let mut ctx = BigNumContext::new()?;
    EcPoint::from_bytes(&group, &bytes, &mut ctx).map_err(anyhow::Error::new)
}

pub fn deserialize_ec_point_serde<'de, D>(deserializer: D) -> Result<EcPoint, D::Error>
    where
        D: Deserializer<'de>,
{
    let base64_str: &str = Deserialize::deserialize(deserializer)?;

    deserialize_ec_point(base64_str).map_err(serde::de::Error::custom)
}

pub fn serialize_skey(key: &EcKey<Private>) -> Result<String, ErrorStack> {
    let pem_bytes = key.private_key_to_pem()?;

    Ok(STANDARD.encode(&pem_bytes))
}

pub fn serialize_skey_serde<S>(key: &EcKey<Private>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer {
    serializer.serialize_str(&serialize_skey(key).map_err(serde::ser::Error::custom)?)
}

pub fn deserialize_skey(base64_str: &str) -> Result<EcKey<Private>, anyhow::Error>
{
    let bytes = STANDARD.decode(base64_str)?;

    let pem = PKey::private_key_from_pem(&bytes)?;

    pem.ec_key().map_err(anyhow::Error::new)
}

pub fn deserialize_skey_serde<'de, D>(deserializer: D) -> Result<EcKey<Private>, D::Error>
where
    D: Deserializer<'de>,
{
    let base64_str: &str = Deserialize::deserialize(deserializer)?;

    deserialize_skey(base64_str).map_err(serde::de::Error::custom)
}

pub fn serialize_pkey(key: &PKey<Public>) -> Result<String, ErrorStack> {
    let group = lp_get_group()?;

    let point = key.ec_key()?
        .public_key()
        .to_owned(&group)?;

    serialize_ec_point(&point)
}

pub fn serialize_pkey_serde<S>(key: &PKey<Public>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer {
    serializer.serialize_str(&serialize_pkey(key).map_err(serde::ser::Error::custom)?)
}

pub fn deserialize_pkey(base64_str: &str) -> Result<PKey<Public>, anyhow::Error>
{
    let group = lp_get_group()?;

    let ec_point = deserialize_ec_point(base64_str)?;
    let ec_key = EcKey::from_public_key(&group, &ec_point)?;

    PKey::from_ec_key(ec_key).map_err(anyhow::Error::new)
}

pub fn deserialize_pkey_serde<'de, D>(deserializer: D) -> Result<PKey<Public>, D::Error>
    where
        D: Deserializer<'de>,
{
    let base64_str: &str = Deserialize::deserialize(deserializer)?;

    deserialize_pkey(base64_str).map_err(serde::de::Error::custom)
}

pub fn serialize_hmac_key(key: &PKey<Private>) -> Result<String, ErrorStack> {
    let raw_key = key.raw_private_key()?;
    Ok(STANDARD.encode(&raw_key))
}

pub fn deserialize_hmac_key(base64_key: &str) -> Result<PKey<Private>, anyhow::Error> {
    let key_bytes = STANDARD.decode(base64_key)?;
    PKey::hmac(&key_bytes).map_err(anyhow::Error::new)
}

pub fn generate_aes_key() -> [u8; AES_KEY_LENGTH] {
    let mut key = [0u8; AES_KEY_LENGTH];
    rand_bytes(&mut key).unwrap();
    key
}

pub fn generate_iv() -> [u8; AES_IV_LENGTH] {
    let mut iv = [0u8; AES_IV_LENGTH];
    rand_bytes(&mut iv).unwrap();
    iv
}

pub fn encrypt_aes_gcm(key: &[u8], iv: &[u8], plaintext: &str) -> Ciphertext {
    let cipher = Cipher::aes_256_gcm();
    let mut tag = vec![0; 16]; // 128-bit tag
    let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, Some(iv)).unwrap();
    crypter.aad_update(&[]).unwrap(); // Associated data, can be empty

    let plaintext_bytes = plaintext.as_bytes();
    let mut ciphertext = vec![0; plaintext_bytes.len() + cipher.block_size()];
    let mut count = crypter.update(plaintext_bytes, &mut ciphertext).unwrap();
    count += crypter.finalize(&mut ciphertext[count..]).unwrap();
    ciphertext.truncate(count);

    crypter.get_tag(&mut tag).unwrap();

    let ciphertext_base64 = STANDARD.encode(&ciphertext);
    Ciphertext {
        data: ciphertext_base64,
        tag,
        iv: iv.to_vec(),
    }
}

pub fn decrypt_aes_gcm(key: &[u8], ciphertext: Ciphertext) -> String {
    let cipher = Cipher::aes_256_gcm();
    let mut crypter = Crypter::new(cipher, Mode::Decrypt, key, Some(&ciphertext.iv)).unwrap();
    crypter.set_tag(&ciphertext.tag).unwrap();
    crypter.aad_update(&[]).unwrap(); // Associated data, can be empty

    let ciphertext = STANDARD.decode(ciphertext.data).unwrap();
    let mut plaintext = vec![0; ciphertext.len() + cipher.block_size()];
    let mut count = crypter.update(&ciphertext, &mut plaintext).unwrap();
    count += crypter.finalize(&mut plaintext[count..]).unwrap();
    plaintext.truncate(count);

    String::from_utf8_lossy(&plaintext).to_string()
}

pub fn serialize_aes_key(key: &[u8]) -> String {
    STANDARD.encode(key)
}

pub fn deserialize_aes_key(base64_key: &str) -> Result<Vec<u8>, anyhow::Error> {
    STANDARD.decode(base64_key).map_err(anyhow::Error::new)
}

// Serialize helper function
pub fn serialize_bytes<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let base64_str = STANDARD.encode(bytes);
    serializer.serialize_str(&base64_str)
}

// Deserialize helper function
pub fn deserialize_bytes<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let base64_str = String::deserialize(deserializer)?;
    let bytes = STANDARD.decode(&base64_str).map_err(serde::de::Error::custom)?;
    Ok(bytes)
}


pub fn ec_point_ref_to_ec_point(point_ref: &EcPointRef) -> Result<EcPoint, ErrorStack> {
    let group = lp_get_group()?;
    let mut ctx = BigNumContext::new()?;

    let mut x = BigNum::new()?;
    let mut y = BigNum::new()?;

    point_ref.affine_coordinates_gfp(&group, &mut x, &mut y, &mut ctx)?;

    let mut point = EcPoint::new(&group)?;
    point.set_affine_coordinates_gfp(&group, &x, &y, &mut ctx)?;

    Ok(point)
}

pub fn hash_password(password: &str) -> Result<String, anyhow::Error> {
    hash(password, bcrypt::DEFAULT_COST).map_err(anyhow::Error::new)
}

fn verify_password(password: &str, hashed_password: &str) -> Result<bool, anyhow::Error> {
    bcrypt::verify(password, hashed_password).map_err(anyhow::Error::new)
}

#[derive(Serialize, Deserialize)]
pub struct Ciphertext {
    data: String,
    #[serde(serialize_with = "serialize_bytes", deserialize_with = "deserialize_bytes")]
    tag: Vec<u8>,
    #[serde(serialize_with = "serialize_bytes", deserialize_with = "deserialize_bytes")]
    iv: Vec<u8>,
}

impl Ciphertext {
    pub fn new(data: String, tag: Vec<u8>, iv: Vec<u8>) -> Self {
        Ciphertext {
            data,
            tag,
            iv
        }
    }
}

impl fmt::Display for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{ data: \"{}\", tag: {:?}, iv: {:?} }}",
               self.data, self.tag, self.iv)
    }
}

#[derive(Serialize, Deserialize)]
pub struct DLogProof {
    #[serde(
        serialize_with = "serialize_ec_point_serde",
        deserialize_with = "deserialize_ec_point_serde"
    )]
    pub commitment: EcPoint,
    #[serde(
        serialize_with = "serialize_bignum_serde",
        deserialize_with = "deserialize_bignum_serde"
    )]
    pub response: BigNum,
}

pub fn serialize_bignum_serde<S>(num: &BigNum, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&STANDARD.encode(num.to_vec()))
}

pub fn deserialize_bignum(base64_str: &str) -> Result<BigNum, anyhow::Error> {
    let bytes = STANDARD.decode(base64_str)?;

    BigNum::from_slice(&bytes).map_err(anyhow::Error::new)
}

pub fn deserialize_bignum_serde<'de, D>(deserializer: D) -> Result<BigNum, D::Error>
where
    D: Deserializer<'de>,
{
    let base64_str: &str = Deserialize::deserialize(deserializer)?;

    deserialize_bignum(base64_str).map_err(serde::de::Error::custom)
}

pub fn generate_dlog_proof(secret_key: &EcKey<Private>) -> Result<DLogProof, ErrorStack> {
    let group = lp_get_group()?;
    let mut ctx = BigNumContext::new()?;
    let mut order = BigNum::new()?;
    group.order(&mut order, &mut ctx)?;

    let mut nonce = BigNum::new()?;
    order.rand_range(&mut nonce)?;
    while nonce.num_bytes() == 0 {
        order.rand_range(&mut nonce)?;
    }

    let mut commitment = EcPoint::new(&group)?;
    commitment.mul_generator(&group, &nonce, &ctx)?;

    let public_key = generate_public_key(secret_key)?;
    let challenge = dlog_challenge(&group, &order, &public_key, &commitment, &mut ctx)?;

    let mut challenge_secret = BigNum::new()?;
    challenge_secret.mod_mul(&challenge, secret_key.private_key(), &order, &mut ctx)?;

    let mut response = BigNum::new()?;
    response.mod_add(&nonce, &challenge_secret, &order, &mut ctx)?;

    Ok(DLogProof {
        commitment,
        response,
    })
}

pub fn verify_dlog_proof(public_key: &EcPoint, proof: &DLogProof) -> Result<bool, ErrorStack> {
    let group = lp_get_group()?;
    let mut ctx = BigNumContext::new()?;

    if public_key.is_infinity(&group) || !public_key.is_on_curve(&group, &mut ctx)? {
        return Ok(false);
    }

    if proof.commitment.is_infinity(&group)
        || !proof.commitment.is_on_curve(&group, &mut ctx)?
    {
        return Ok(false);
    }

    if proof.response.is_negative() {
        return Ok(false);
    }

    let mut order = BigNum::new()?;
    group.order(&mut order, &mut ctx)?;

    if proof.response >= order {
        return Ok(false);
    }

    let challenge = dlog_challenge(&group, &order, public_key, &proof.commitment, &mut ctx)?;

    let zero = BigNum::from_u32(0)?;
    let mut neg_challenge = BigNum::new()?;
    neg_challenge.mod_sub(&zero, &challenge, &order, &mut ctx)?;

    let mut check = EcPoint::new(&group)?;
    check.mul_full(&group, &proof.response, public_key, &neg_challenge, &mut ctx)?;

    check.eq(&group, &proof.commitment, &mut ctx)
}

fn dlog_challenge(
    group: &EcGroup,
    order: &BigNum,
    public_key: &EcPoint,
    commitment: &EcPoint,
    ctx: &mut BigNumContext,
) -> Result<BigNum, ErrorStack> {
    let generator_bytes =
        group
            .generator()
            .to_bytes(group, PointConversionForm::COMPRESSED, ctx)?;
    let public_key_bytes = public_key.to_bytes(group, PointConversionForm::COMPRESSED, ctx)?;
    let commitment_bytes = commitment.to_bytes(group, PointConversionForm::COMPRESSED, ctx)?;

    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"uppit-crypto-dlog-nizk-v1");
    dlog_append_transcript_part(&mut transcript, &generator_bytes);
    dlog_append_transcript_part(&mut transcript, &public_key_bytes);
    dlog_append_transcript_part(&mut transcript, &commitment_bytes);

    let digest = openssl::hash::hash(MessageDigest::sha3_256(), &transcript)?;
    let digest_bn = BigNum::from_slice(&digest)?;
    let mut challenge = BigNum::new()?;
    challenge.nnmod(&digest_bn, order, ctx)?;

    Ok(challenge)
}

fn dlog_append_transcript_part(transcript: &mut Vec<u8>, part: &[u8]) {
    transcript.extend_from_slice(&(part.len() as u64).to_be_bytes());
    transcript.extend_from_slice(part);
}

#[cfg(test)]
mod tests;
