use axum::{Json, Router};
use axum::http::StatusCode;
use axum::routing::post;
use uppit_crypto::{compute_dh_point, deserialize_ec_point, deserialize_pkey, generate_secret_key, serialize_ec_point};
use sea_orm::{ActiveModelTrait, EntityTrait};
use sea_orm::ActiveValue::Set;
use crate::controllers::api_helper::{ApiError, CustomJson};
use crate::{crypto, database};
use crate::models::request::register_request::RegisterRequest;
use crate::models::response::register_response::RegisterResponse;
use std::string::ToString;

pub fn router() -> Router {
    Router::new()
        .route("/register", post(register))
}

#[utoipa::path(
    post,
    path = "/register",
    request_body = RegisterRequest,
    responses(
    (status = 200, body = RegisterResponse)
    )
)]
pub async fn register(CustomJson(registration): CustomJson<RegisterRequest>) -> Result<Json<RegisterResponse>, ApiError> {
    let skey = crypto::get_signing_keypair().await;

    let db = database::get_db_pool()
        .await;

    let user = entity::user::Entity::find_by_id(registration.id)
        .one(&db)
        .await?
        .ok_or(ApiError::VisibleError(
            StatusCode::BAD_REQUEST,
            "Unknown user".to_owned(),
        ))?;
    let user: entity::user::ActiveModel = user.into();

    let dh_su = serialize_ec_point(&registration.dh_su)?;
    let dh_ssu = serialize_ec_point(&registration.dh_ssu)?;

    let to_verify = format!("{}{}{}{}", registration.id, dh_su, dh_ssu, registration.threshold);

    // validate signature
    if !uppit_crypto::verify(&deserialize_pkey(&user.sign_key.unwrap())?, &to_verify, &registration.signature)? {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid signature".to_owned()));
    }

    // check if account pseudonym dh_ssu is already in use:
    let service_accounts = entity::accounts::Entity::find_by_id(&dh_ssu).one(&db).await?;
    if service_accounts.is_some() {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Account is already in use.".to_owned()));
    }

    let user_services = entity::user_services::Entity::find_by_id(&dh_su).one(&db).await?;
    if user_services.is_some() {
        let mut user_services: entity::user_services::ActiveModel = user_services.unwrap().into();
        let ctr = user_services.counter.unwrap();

        // check threshold
        if ctr < registration.threshold as i32 {
            // update
            user_services.counter =  Set(ctr + 1);
            user_services.update(&db).await?;

            // store account in db
            let account = entity::accounts::ActiveModel {
                dh_su: Set(dh_su),
                dh_ssu: Set(dh_ssu),
            };

            account.insert(&db).await?;
        } else {
           return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Threshold for this relying-party is already reached.".to_owned()));
        }
    } else {
        let user_service = entity::user_services::ActiveModel {
            dh_su: Set(dh_su),
            user_id: Set(registration.id),
            counter: Set(1),
        };

        user_service.insert(&db).await?;
    }

    // generate dh_ur
    let dh_u = deserialize_ec_point(&user.dh_key.unwrap())?;
    let r = generate_secret_key()?;
    let dh_ur = compute_dh_point(&dh_u, &r)?;

    // generate dh_sur
    let dh_sur = compute_dh_point(&registration.dh_su, &r)?;

    // generate dh_ssur
    let dh_ssur = compute_dh_point(&registration.dh_ssu, &r)?;

    // sign
    let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur)?, serialize_ec_point(&dh_sur)?, serialize_ec_point(&dh_ssur)?, registration.threshold);

    let auth_server_signature = uppit_crypto::sign(&skey.0, &to_sign)?;

    Ok(Json(RegisterResponse {
        dh_ur,
        dh_sur,
        dh_ssur,
        threshold: registration.threshold,
        auth_server_signature,
    }))
}
