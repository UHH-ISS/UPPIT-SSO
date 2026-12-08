use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct LoginResponse1 {
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssr: EcPoint,
    pub signature: String,
}

impl LoginResponse1 {
    pub fn new(dh_ssr: EcPoint, signature: String) -> Self {
        LoginResponse1 {
            dh_ssr,
            signature
        }
    }
}