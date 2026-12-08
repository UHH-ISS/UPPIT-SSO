use uppit_crypto::{deserialize_ec_point_serde, deserialize_pkey_serde, serialize_ec_point_serde, serialize_pkey_serde};
use openssl::ec::EcPoint;
use openssl::pkey::{PKey, Public};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, ToSchema)]
pub struct CertificateData {
    pub id: i64,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_ec_point_serde", deserialize_with = "deserialize_ec_point_serde")]
    pub dh_key: EcPoint,
    #[schema(format = "base64", value_type = String)]
    #[serde(serialize_with = "serialize_pkey_serde", deserialize_with = "deserialize_pkey_serde")]
    pub sign_key: PKey<Public>,
}

impl CertificateData {
    pub fn new(id: i64, dh_key: EcPoint, sign_key: PKey<Public>) -> Self {
        CertificateData {
            id,
            dh_key,
            sign_key
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct Certificate {
    pub data: CertificateData,
    pub signature: String,
    pub authority_signature: String,
    pub auth_server_signature: String
}

impl Certificate {
    pub fn new(data: CertificateData, signature: String, authority_signature: String, auth_server_signature: String) -> Self {
        Certificate {
            data,
            signature,
            authority_signature,
            auth_server_signature
        }
    }
}