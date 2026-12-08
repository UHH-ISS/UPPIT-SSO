use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.create_table(
            Table::create()
                .table(Service::Table)
                .if_not_exists()
                .col(ColumnDef::new(Service::Id).big_integer().not_null().primary_key())
                .col(ColumnDef::new(Service::DHKey).string_len(128).unique_key().not_null())
                .col(ColumnDef::new(Service::SignKey).string_len(128).unique_key().not_null())
                .to_owned()
        ).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(Service::Table).to_owned())
            .await
    }
}

#[derive(DeriveIden)]
enum Service {
    Table,
    Id,
    DHKey,
    SignKey
}
