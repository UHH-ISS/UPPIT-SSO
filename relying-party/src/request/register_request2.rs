use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct RegisterRequest2 {
    pub threshold: u32,
    #[schema(format = "base64", value_type = String)]
    #[serde(
        serialize_with = "serialize_ec_point_serde",
        deserialize_with = "deserialize_ec_point_serde"
    )]
    pub dh_ss: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(
        serialize_with = "serialize_ec_point_serde",
        deserialize_with = "deserialize_ec_point_serde"
    )]
    pub dh_ur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(
        serialize_with = "serialize_ec_point_serde",
        deserialize_with = "deserialize_ec_point_serde"
    )]
    pub dh_sur: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(
        serialize_with = "serialize_ec_point_serde",
        deserialize_with = "deserialize_ec_point_serde"
    )]
    pub dh_ssur: EcPoint,
    //pub password: String,
    pub signature: String,
}

impl RegisterRequest2 {
    pub fn new(threshold: u32, dh_ss: EcPoint, dh_ur: EcPoint, dh_sur: EcPoint, dh_ssur: EcPoint, signature: String) -> Self {
        RegisterRequest2 {
            threshold,
            dh_ss,
            dh_ur,
            dh_sur,
            dh_ssur,
            //password,
            signature,
        }
    }
}