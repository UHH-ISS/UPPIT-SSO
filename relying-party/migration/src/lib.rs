pub use sea_orm_migration::prelude::*;

pub struct Migrator;

mod m20240718_093756_add_user_table;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20240718_093756_add_user_table::Migration),
        ]
    }
}
