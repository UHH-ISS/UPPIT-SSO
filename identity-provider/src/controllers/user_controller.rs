use sea_orm::EntityTrait;
use axum::{Json, Router};
use axum::http::StatusCode;
use axum::routing::post;
use log::error;
use sea_orm::{ActiveModelTrait, SqlErr};
use sea_orm::ActiveValue::Set;

use uppit_crypto::{check_for_neutral_point, compute_dh_point, deserialize_ec_point, deserialize_pkey, generate_secret_key, generate_secure_i64, serialize_ec_point, serialize_pkey};

use crate::controllers::api_helper::{ApiError, CustomJson};
use crate::{crypto, database};
use crate::models::request::user_login_request::UserLoginRequest;
use crate::models::request::user_request::UserRequest;
use crate::models::response::user_login_response::UserLoginResponse;

pub fn router() -> Router {
    Router::new()
        .route("/user/create", post(create_user))
        .route("/user/login", post(login_user))
}

#[utoipa::path(
    post,
    path = "/user/create",
    request_body = UserRequest,
    responses(
    (status = 200, body = String)
    )
)]
pub async fn create_user(CustomJson(user): CustomJson<UserRequest>) -> Result<Json<String>, ApiError> {
    let db = database::get_db_pool()
        .await;

    let to_verify = format!("{}{}", serialize_ec_point(&user.dh_key)?, serialize_pkey(&user.sign_key)?);
    // validate signatures
    if !uppit_crypto::verify(&user.sign_key, &to_verify, &user.signature)? {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid signature".to_owned()));
    }

    if check_for_neutral_point(&user.dh_key) {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid dh_key".to_owned()));
    }

    let user_entity = entity::user::ActiveModel {
        id: Set(generate_secure_i64()?),
        dh_key: Set(serialize_ec_point(&user.dh_key)?),
        sign_key: Set(serialize_pkey(&user.sign_key)?),
    };

    let user_entity = user_entity.insert(&db).await;

    match user_entity {
        Ok(model) => Ok(Json(model.id.to_string())),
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

#[utoipa::path(
    post,
    path = "/user/login",
    request_body = UserLoginRequest,
    responses(
    (status = 200, body = UserLoginResponse)
    )
)]
pub async fn login_user(CustomJson(login_req): CustomJson<UserLoginRequest>) -> Result<Json<UserLoginResponse>, ApiError> {
    let skey = crypto::get_signing_keypair().await;

    let db = database::get_db_pool()
        .await;

    let user = entity::user::Entity::find_by_id(login_req.id).one(&db).await?;
    let user: entity::user::ActiveModel = user.unwrap().into();


    let dh_u = serialize_ec_point(&login_req.dh_u)?;
    let dh_su = serialize_ec_point(&login_req.dh_su)?;
    let dh_ssu = serialize_ec_point(&login_req.dh_ssu)?;
    let dh_ssru = serialize_ec_point(&login_req.dh_ssru)?;
    let to_verify = format!("{}{}{}{}{}",  login_req.id, dh_u, dh_su, dh_ssu, dh_ssru);

    // validate signatures
    if !uppit_crypto::verify(&deserialize_pkey(&user.sign_key.unwrap())?, &to_verify, &login_req.signature)? {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid signature".to_owned()));
    }

    // generate dh_ur'
    let dh_u = deserialize_ec_point(&user.dh_key.unwrap())?;
    let r_prime = generate_secret_key()?;
    let dh_ur = compute_dh_point(&dh_u, &r_prime)?;

    // generate dh_sur_prime
    let dh_sur = compute_dh_point(&login_req.dh_su, &r_prime)?;

    // generate dh_ssur_prime
    let dh_ssur = compute_dh_point(&login_req.dh_ssu, &r_prime)?;

    // generate dh_ssrur_prime
    let dh_ssrur = compute_dh_point(&login_req.dh_ssru, &r_prime)?;

    // sign
    let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur)?, serialize_ec_point(&dh_sur)?, serialize_ec_point(&dh_ssur)?, serialize_ec_point(&dh_ssrur)?);

    let authenticator_signature = uppit_crypto::sign(&skey.0, &to_sign)?;

    Ok(Json(UserLoginResponse {
        dh_ur,
        dh_sur,
        dh_ssur,
        dh_ssrur,
        authenticator_signature,
    }))
}