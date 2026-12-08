use axum::{Json, Router};
use axum::http::StatusCode;
use axum::routing::post;
use uppit_crypto::{serialize_ec_point, serialize_pkey};
use log::error;
use sea_orm::{ActiveModelTrait, EntityTrait, SqlErr};
use sea_orm::ActiveValue::Set;
use crate::controllers::api_helper::{ApiError, CustomJson};
use crate::{crypto, database};
use crate::models::certificate::certificate::Certificate;

pub fn router() -> Router {
    Router::new()
        .route("/rp", post(create_service))
}

#[utoipa::path(
    post,
    path = "/rp",
    request_body = Certificate,
    responses(
    (status = 200, body = Certificate)
    )
)]
pub async fn create_service(CustomJson(mut certificate): CustomJson<Certificate>) -> Result<Json<Certificate>, ApiError> {
    let db = database::get_db_pool()
        .await;

    let mut to_sign = certificate.data.id.to_string() + &serialize_pkey(&certificate.data.sign_key)?;

    // validate signatures
    if !uppit_crypto::verify(&certificate.data.sign_key, &to_sign, &certificate.authority_signature)? { // TODO use authority key; currently it is self-signed
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid authority signature of certificate".to_owned()));
    }

    to_sign += &serialize_ec_point(&certificate.data.dh_key)?;


    // validate signature
    if !uppit_crypto::verify(&certificate.data.sign_key, &to_sign, &certificate.signature)? {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid signature of certificate".to_owned()));
    }


    let service_entity = entity::service::ActiveModel {
        id: Set(certificate.data.id),
        dh_key: Set(serialize_ec_point(&certificate.data.dh_key)?),
        sign_key: Set(serialize_pkey(&certificate.data.sign_key)?),
    };

    let service_entity = service_entity.insert(&db).await;

    // sign cert
    let skey = crypto::get_signing_keypair().await;

    certificate.auth_server_signature = uppit_crypto::sign(&skey.0, &to_sign)?;

    match service_entity {
        Ok(_) => Ok(Json(certificate)),
        Err(err) => {
            error!("{}", err);
            match err.sql_err() {
                Some(SqlErr::UniqueConstraintViolation(e)) => {
                    Err(ApiError::VisibleError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
                }
                _ => {
                    Err(ApiError::VisibleError(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong!".to_owned()))
                }
            }
        }
    }
}