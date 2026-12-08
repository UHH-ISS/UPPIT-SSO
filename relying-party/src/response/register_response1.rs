use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct RegisterResponse1 {
    pub threshold: u32,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_s: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ss: EcPoint,
    pub signature: String,
}

impl RegisterResponse1 {
    pub fn new(threshold: u32, dh_s: EcPoint, dh_ss: EcPoint, signature: String) -> Self {
        RegisterResponse1 {
            threshold,
            dh_s,
            dh_ss,
            signature
        }
    }
}