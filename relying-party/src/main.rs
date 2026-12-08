use axum::http::Method;
use axum::routing::get_service;
use axum::Router;
use dotenv::dotenv;
use log::{error, info};
use migration::{Migrator, MigratorTrait};
use sea_orm::{DbConn, DbErr};
use std::env;
use tokio::signal;
use tokio::time::{sleep, Duration};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing_subscriber::layer::SubscriberExt;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::controller::uppit_controller;
use crate::crypto::{get_signing_keypair, get_uppit_keypair};
use crate::openapi::ApiDoc;

use crate::certificate::certificate::{Certificate, CertificateData};
use reqwest::Client;
use uppit_crypto::{generate_secure_i64, serialize_ec_point, serialize_pkey};

mod certificate;
mod controller;
mod crypto;
mod database;
mod openapi;
mod request;
mod response;

pub async fn db_con() -> Result<DbConn, DbErr> {
    let db = database::get_db_pool().await;

    Migrator::up(&db, None)
        .await
        .expect("Failed to run migrations");

    Ok(db)
}

async fn create_account_at_authenticator() {
    let sign_key = get_signing_keypair().await;
    let dh_key =
        uppit_crypto::generate_public_key(&get_uppit_keypair().await.0.ec_key().unwrap()).unwrap();
    let id = generate_secure_i64().unwrap();

    let mut to_sign = id.to_string() + &serialize_pkey(&sign_key.1).unwrap();
    let signature1 = uppit_crypto::sign(&sign_key.0, &to_sign).unwrap();

    to_sign += &serialize_ec_point(&dh_key).unwrap();

    let signature2 = uppit_crypto::sign(&sign_key.0, &to_sign).unwrap();

    let certificate = Certificate::new(
        CertificateData::new(id, dh_key, sign_key.1),
        signature2,
        signature1,
        "".to_owned(),
    );

    let client = Client::new();
    let auth_endpoint: String = env::var("IDP_ENDPOINT")
        .expect("IDP_ENDPOINT env must be set")
        .parse()
        .unwrap();
    let auth_api = format!("http://{}/rp", auth_endpoint);

    let mut response = None;
    for attempt in 1..=30 {
        match client.post(&auth_api).json(&certificate).send().await {
            Ok(res) => {
                response = Some(res);
                break;
            }
            Err(err) => {
                if attempt == 30 {
                    panic!(
                        "Could not register Relying Party (RP) at Identity Provider (IdP): {}",
                        err
                    );
                }

                info!("Identity Provider (IdP) is not reachable yet, retrying...");
                sleep(Duration::from_secs(1)).await;
            }
        }
    }

    let response = response.unwrap();

    if response.status().is_success() {
        info!(
            "Relying Party (RP) was registered at the Identity Provider (IdP): {}",
            response.text().await.unwrap()
        );
    } else {
        let response_status = response.status();
        let response_text = response.text().await.unwrap();
        let error_message = "duplicate key value violates unique constraint";

        if !response_text.contains(error_message) {
            error!(
                "{} during registration of Relying Party (RP): {}",
                response_status, response_text
            );
        } else {
            info!("Relying Party (RP) is already registered at the Identity Provider (IdP).");
        }
    }
}

async fn initialize() {
    let _: u32 = env::var("THRESHOLD")
        .expect("THRESHOLD env must be set")
        .parse()
        .unwrap();
    let _: String = env::var("IDP_ENDPOINT")
        .expect("IDP_ENDPOINT env must be set")
        .parse()
        .unwrap();
    get_signing_keypair().await;
    get_uppit_keypair().await;
}

#[tokio::main]
async fn main() {
    dotenv().ok();
    env_logger::init();

    info!("Relying Party (RP) starting...");

    let app_environment = env::var("APP_ENVIRONMENT").unwrap_or("development".to_string());
    let app_host = env::var("APP_HOST").unwrap_or("0.0.0.0".to_string());
    let app_port = env::var("APP_PORT").unwrap_or("80".to_string());

    info!(
        "Server is in {} mode and configured to listen on {}:{}",
        app_environment, app_host, app_port
    );

    initialize().await;

    create_account_at_authenticator().await;

    match db_con().await {
        Ok(_res) => {
            println!("Created DB con and applied migrations!")
        }
        Err(err) => {
            println!("{}", err)
        }
    }

    let cors = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST])
        .allow_origin(Any);

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // axum logs rejections from built-in extractors with the `axum::rejection`
                // target, at `TRACE` level. `axum::rejection=trace` enables showing those events
                "example_tracing_aka_logging=debug,tower_http=debug,axum::rejection=trace".into()
            }),
        )
        .with(tracing_subscriber::fmt::layer());

    let routes = Router::new()
        .nest_service("/", get_service(ServeDir::new("static")))
        .merge(SwaggerUi::new("/swagger-ui").url("/api-doc/openapi.json", ApiDoc::openapi()))
        .merge(uppit_controller::router())
        .layer(cors)
        .layer(TraceLayer::new_for_http());

    let bind_address = app_host + ":" + &app_port;
    let listener = tokio::net::TcpListener::bind(bind_address).await.unwrap();
    axum::serve(listener, routes)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    info!("signal received, starting graceful shutdown");
}
