use uppit_crypto::{deserialize_ec_point_serde, serialize_ec_point_serde};
use openssl::ec::EcPoint;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct UserServices {
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    dh_sc: EcPoint,
}

impl UserServices {
    pub fn new(dh_sc: EcPoint) -> Self {
        UserServices {
            dh_sc,
        }
    }
}