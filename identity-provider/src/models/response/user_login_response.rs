use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct UserLoginResponse{
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_sur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssrur: EcPoint,
    pub authenticator_signature: String,
}

impl UserLoginResponse {
    pub fn new(dh_ur: EcPoint, dh_sur: EcPoint, dh_ssur: EcPoint, dh_ssrur: EcPoint, authenticator_signature: String) -> Self {
        UserLoginResponse {
            dh_ur,
            dh_sur,
            dh_ssur,
            dh_ssrur,
            authenticator_signature,
        }
    }
}