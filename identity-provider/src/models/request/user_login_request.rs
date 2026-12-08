use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use crate::controllers::api_helper::{serialize_i64, deserialize_i64};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct UserLoginRequest {
    #[serde(serialize_with = "serialize_i64", deserialize_with = "deserialize_i64")]
    pub id: i64,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_u: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_su: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssu: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssru: EcPoint,
    pub signature: String,
}

impl UserLoginRequest {
    pub fn new(id: i64, dh_u: EcPoint, dh_su: EcPoint, dh_ssu: EcPoint, dh_ssru: EcPoint, signature: String) -> Self {
        UserLoginRequest {
            id,
            dh_u,
            dh_su,
            dh_ssu,
            dh_ssru,
            signature
        }
    }
}