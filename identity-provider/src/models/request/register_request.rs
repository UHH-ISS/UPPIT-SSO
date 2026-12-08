use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use crate::controllers::api_helper::{serialize_i64, deserialize_i64};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct RegisterRequest {
    #[serde(serialize_with = "serialize_i64", deserialize_with = "deserialize_i64")]
    pub id: i64,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_su: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_ssu: EcPoint,
    pub threshold: u32,
    //pub threshold_mac: String,
    pub signature: String,
}

impl RegisterRequest {
    pub fn new(id: i64, dh_su: EcPoint, dh_ssu: EcPoint, threshold: u32, signature: String) -> Self {
        RegisterRequest {
            id,
            dh_su,
            dh_ssu,
            threshold,
            signature,
        }
    }
}