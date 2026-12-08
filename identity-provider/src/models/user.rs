use uppit_crypto::{deserialize_ec_point_serde, deserialize_pkey_serde, serialize_ec_point_serde, serialize_pkey_serde};
use openssl::ec::EcPoint;
use openssl::pkey::{PKey, Public};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct User {
    id: i64,
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    dh_key: EcPoint,
    #[serde(serialize_with = "serialize_pkey_serde", deserialize_with = "deserialize_pkey_serde")]
    sign_key: PKey<Public>,
}

impl User {
    pub fn new(dh_key: EcPoint, sign_key: PKey<Public>) -> Self {
        User {
            id: uppit_crypto::generate_secure_i64().unwrap(),
            dh_key,
            // TODO: we should also save the encryption key (pk_enc) --> Public Key of the user for encryption
            sign_key,
        }
    }
}