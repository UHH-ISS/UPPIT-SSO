use std::env;

use lazy_static::lazy_static;
use sea_orm::{Database, DatabaseConnection};
use tokio::sync::OnceCell;

lazy_static! {
    static ref DB_POOL: OnceCell<DatabaseConnection> = OnceCell::const_new();
}

async fn init_db_pool() -> DatabaseConnection {
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL env must be set");
    Database::connect(&database_url).await.expect("Failed to create pool")
}

pub async fn get_db_pool() -> DatabaseConnection {
    DB_POOL
        .get_or_init(|| async {
            init_db_pool().await
        })
        .await
        .clone()
}