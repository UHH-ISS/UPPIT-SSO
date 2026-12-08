use axum::http::Method;
use axum::Router;
use axum::routing::get_service;
use dotenv::dotenv;
use log::info;
use migration::{Migrator, MigratorTrait};
use sea_orm::{DbConn, DbErr};
use tokio::signal;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing_subscriber::layer::SubscriberExt;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::controllers::{service_controller, user_controller, registration_controller};
use crate::crypto::get_signing_keypair;
use crate::openapi::ApiDoc;

mod controllers;
mod openapi;
mod models;
mod database;
mod crypto;

pub async fn db_con() -> Result<DbConn, DbErr> {
    let db = database::get_db_pool()
        .await;

    Migrator::up(&db, None)
        .await
        .expect("Failed to run migrations");

    Ok(db)
}

async fn initialize() {
    get_signing_keypair().await;
 // TODO: Create signing key pair etc.
}

#[tokio::main]
async fn main() {
    dotenv().ok();
    env_logger::init();

    info!("Identity Provider (IdP) starting...");

    let app_environment = std::env::var("APP_ENVIRONMENT").unwrap_or("development".to_string());
    let app_host = std::env::var("APP_HOST").unwrap_or("0.0.0.0".to_string());
    let app_port = std::env::var("APP_PORT").unwrap_or("80".to_string());

    info!("Server is in {} mode and configured to listen on {}:{}", app_environment, app_host, app_port);

    initialize().await;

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
        .merge(user_controller::router())
        .merge(service_controller::router())
        .merge(registration_controller::router())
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
