use uppit_crypto::{deserialize_ec_point_serde, deserialize_pkey_serde, serialize_ec_point_serde, serialize_pkey_serde};
use openssl::ec::EcPoint;
use openssl::pkey::{PKey, Public};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct UserRequest {
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_key: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_pkey_serde", deserialize_with = "deserialize_pkey_serde")]
    pub sign_key: PKey<Public>,
    pub signature: String,
}

impl UserRequest {
    pub fn new(dh_key: EcPoint, sign_key: PKey<Public>, signature: String) -> Self {
        UserRequest {
            dh_key,
            sign_key,
            signature,
        }
    }
}