use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct RegisterResponse{
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_sur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssur: EcPoint,
    pub threshold: u32,
    pub auth_server_signature: String,
}

impl RegisterResponse {
    pub fn new(dh_ur: EcPoint, dh_sur: EcPoint, dh_ssur: EcPoint, threshold: u32, auth_server_signature: String) -> Self {
        RegisterResponse {
            dh_ur,
            dh_sur,
            dh_ssur,
            threshold,
            auth_server_signature,
        }
    }
}