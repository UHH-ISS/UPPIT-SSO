use crate::controller::api_helper::{ApiError, CustomJson};
use crate::crypto::get_uppit_keypair;
use crate::request::login_request2::LoginRequest2;
use crate::request::register_request2::RegisterRequest2;
use crate::response::login_response1::LoginResponse1;
use crate::response::register_response1::RegisterResponse1;
use crate::{crypto, database};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use crypto::get_signing_keypair;
use uppit_crypto::{
    compute_dh_point, deserialize_ec_point, deserialize_skey,
    generate_secret_key, lp_get_group, serialize_ec_point, serialize_skey,
};
use log::error;
use openssl::bn::BigNumContext;
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, SqlErr};
use std::default::Default;
use std::env;

use sea_orm::QueryFilter;

pub fn router() -> Router {
    Router::new()
        .route("/register1", post(register1))
        .route("/register2", post(register2))
        .route("/login1", post(login1))
        .route("/login2", post(login2))
}

#[utoipa::path(
    post,
    path = "/register1",
    request_body = String,
    responses(
    (status = 200, body = RegisterResponse1)
    )
)]
pub async fn register1(username: String) -> Result<Json<RegisterResponse1>, ApiError> {
    let skey = get_signing_keypair().await;

    let db = database::get_db_pool().await;

    let threshold: u32 = env::var("THRESHOLD")
        .expect("THRESHOLD env must be set")
        .parse()
        .map_err(anyhow::Error::new)?;

    // generate k_s
    let k_s = generate_secret_key()?;

    // compute DH_ss
    let dh_s = uppit_crypto::generate_public_key(&get_uppit_keypair().await.0.ec_key()?)?;
    let dh_ss = compute_dh_point(&dh_s, &k_s)?;

    // store dh_ss and k_s
    let user_entity = entity::user::ActiveModel {
        name: Set(username),
        dh_ss: Set(serialize_ec_point(&dh_ss)?),
        ks: Set(serialize_skey(&k_s)?),
        //hashed_password: Default::default(),
        active: Set(false),
        login_challenge: Default::default(),
    };

    // sign everything
    let to_sign = format!("{}{}", threshold, serialize_ec_point(&dh_ss)?);
    let signature = uppit_crypto::sign(&skey.0, &to_sign)?;

    let user_entity = user_entity.insert(&db).await;

    match user_entity {
        Ok(_) => Ok(Json(RegisterResponse1 {
            threshold,
            dh_s,
            dh_ss,
            signature,
        })),
        Err(err) => {
            error!("{}", err);
            match err.sql_err() {
                Some(SqlErr::UniqueConstraintViolation(e)) => Err(ApiError::VisibleError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                )),
                _ => Err(ApiError::VisibleError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong!".to_owned(),
                )),
            }
        }
    }
}

#[utoipa::path(
    post,
    path = "/register2",
    request_body = RegisterRequest2,
    responses(
    (status = 200)
    )
)]
pub async fn register2(CustomJson(request): CustomJson<RegisterRequest2>) -> Result<(), ApiError> {
    let db = database::get_db_pool().await;

    // load identity-provider public key
    //let authenticator_pk;

    let to_verify = format!(
        "{}{}{}{}",
        serialize_ec_point(&request.dh_ur)?,
        serialize_ec_point(&request.dh_sur)?,
        serialize_ec_point(&request.dh_ssur)?,
        request.threshold
    );

    // validate signatures
    /*if !uppit_crypto::verify(&authenticator_pk, &to_verify, &request.signature)? {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid signature".to_owned()));
    }*/

    // validate threshold
    let threshold: u32 = env::var("THRESHOLD")
        .expect("THRESHOLD env must be set")
        .parse()
        .map_err(anyhow::Error::new)?;
    if request.threshold != threshold {
        return Err(ApiError::VisibleError(
            StatusCode::BAD_REQUEST,
            "Invalid threshold".to_owned(),
        ));
    }

    let dh_ss = serialize_ec_point(&request.dh_ss)?;

    let user = entity::user::Entity::find()
        .filter(entity::user::Column::DhSs.eq(&dh_ss))
        .one(&db)
        .await?;
    if user.is_some() {
        let k_s = deserialize_skey(
            &user
                .clone()
                .ok_or(ApiError::VisibleError(
                    StatusCode::BAD_REQUEST,
                    "Missing secret key".to_owned(),
                ))?
                .ks,
        )?;
        let mut user: entity::user::ActiveModel = user.unwrap().into();

        let ks = get_uppit_keypair().await.0.ec_key()?;
        // calculate own versions of secrets
        let dh_sur_check = compute_dh_point(&request.dh_ur, &ks)?;
        let dh_ssur_check = compute_dh_point(&request.dh_sur, &k_s)?;

        // verify with send ones
        let mut ctx = BigNumContext::new()?;
        let group = lp_get_group()?;
        if !dh_sur_check.eq(&group, &request.dh_sur, &mut ctx)? {
            return Err(ApiError::VisibleError(
                StatusCode::BAD_REQUEST,
                "Invalid EcPoint dh_sur".to_owned(),
            ));
        }

        let mut ctx2 = BigNumContext::new()?;
        if !dh_ssur_check.eq(&group, &request.dh_ssur, &mut ctx2)? {
            return Err(ApiError::VisibleError(
                StatusCode::BAD_REQUEST,
                "Invalid EcPoint dh_ssur".to_owned(),
            ));
        }

        // hash password
        //let hashed_password = hash_password(&request.password)?;

        // everything is valid, we can activate the account and store the hashed password
        user.active = Set(true);
        //user.hashed_password = Set(Some(hashed_password));

        user.update(&db).await?;
    } else {
        return Err(ApiError::VisibleError(
            StatusCode::BAD_REQUEST,
            "Unknown account".to_owned(),
        ));
    }

    Ok(())
}

#[utoipa::path(
    post,
    path = "/login1",
    request_body = String,
    responses(
    (status = 200, body = LoginResponse1)
    )
)]
pub async fn login1(username: String) -> Result<Json<LoginResponse1>, ApiError> {
    let skey = get_signing_keypair().await;
    let db = database::get_db_pool().await;

    let user = entity::user::Entity::find_by_id(&username).one(&db).await?;
    if user.is_some() {
        let mut user: entity::user::ActiveModel = user.unwrap().into();

        let r_s = generate_secret_key()?;
        let dh_ss = deserialize_ec_point(&user.dh_ss.clone().unwrap())?;
        let dh_ssr = compute_dh_point(&dh_ss, &r_s)?;

        user.login_challenge = Set(Some(serialize_skey(&r_s)?));

        user.update(&db).await?;

        // sign everything
        let to_sign = (serialize_ec_point(&dh_ssr)?).to_string();
        let signature = uppit_crypto::sign(&skey.0, &to_sign)?;

        Ok(Json(LoginResponse1 { dh_ssr, signature }))
    } else {
        Err(ApiError::VisibleError(
            StatusCode::BAD_REQUEST,
            "Unknown account".to_owned(),
        ))
    }
}

#[utoipa::path(
    post,
    path = "/login2",
    request_body = LoginRequest2,
    responses(
    (status = 200)
    )
)]
pub async fn login2(CustomJson(request): CustomJson<LoginRequest2>) -> Result<(), ApiError> {
    let db = database::get_db_pool().await;

    // load identity-provider public key
    //let authenticator_pk;
    //let to_verify = format!("{}{}{}{}{}", serialize_ec_point(&request.dh_ur)?, serialize_ec_point(&request.dh_sur)?, serialize_ec_point(&request.dh_ssur)?, serialize_ec_point(&request.dh_ssrur)?, request.threshold);
    // validate signatures
    /*if !uppit_crypto::verify(&authenticator_pk, &to_verify, &request.signature)? {
        return Err(ApiError::VisibleError(StatusCode::BAD_REQUEST, "Invalid signature".to_owned()));
    }*/

    let dh_ss = serialize_ec_point(&request.dh_ss)?;

    let user = entity::user::Entity::find()
        .filter(entity::user::Column::DhSs.eq(&dh_ss))
        .one(&db)
        .await?;
    if user.is_some() {
        let mut user: entity::user::ActiveModel = user.unwrap().into();

        let r_s = deserialize_skey(&user.login_challenge.clone().unwrap().unwrap())?;
        let ks = deserialize_skey(&user.ks.clone().unwrap())?;

        let dh_sur_check =
            compute_dh_point(&request.dh_ur, &get_uppit_keypair().await.0.ec_key()?)?;
        let dh_ssur_check = compute_dh_point(&request.dh_sur, &ks)?;
        let dh_ssrur_check = compute_dh_point(&request.dh_ssur, &r_s)?;

        let group = lp_get_group()?;

        let mut ctx = BigNumContext::new()?;
        if !dh_sur_check.eq(&group, &request.dh_sur, &mut ctx)? {
            return Err(ApiError::VisibleError(
                StatusCode::BAD_REQUEST,
                "Invalid challenge result".to_owned(),
            ));
        }

        let mut ctx2 = BigNumContext::new()?;
        if !dh_ssur_check.eq(&group, &request.dh_ssur, &mut ctx2)? {
            return Err(ApiError::VisibleError(
                StatusCode::BAD_REQUEST,
                "Invalid challenge result".to_owned(),
            ));
        }

        let mut ctx3 = BigNumContext::new()?;
        if !dh_ssrur_check.eq(&group, &request.dh_ssrur, &mut ctx3)? {
            return Err(ApiError::VisibleError(
                StatusCode::BAD_REQUEST,
                "Invalid challenge result".to_owned(),
            ));
        }

        // reset challenge
        user.login_challenge = Default::default();
        user.update(&db).await?;

        Ok(())
    } else {
        Err(ApiError::VisibleError(
            StatusCode::BAD_REQUEST,
            "Unknown account".to_owned(),
        ))
    }
}
