use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.create_table(
            Table::create()
                .table(User::Table)
                .if_not_exists()
                .col(ColumnDef::new(User::Name).string_len(128).not_null().primary_key())
                .col(ColumnDef::new(User::DHSs).string_len(128).not_null().unique_key())
                .col(ColumnDef::new(User::Ks).string_len(512).unique_key().not_null())
                //.col(ColumnDef::new(User::HashedPassword).string_len(128))
                .col(ColumnDef::new(User::LoginChallenge).string_len(512))
                .col(ColumnDef::new(User::Active).boolean().not_null())
                .to_owned()
        ).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(User::Table).to_owned())
            .await
    }
}

#[derive(DeriveIden)]
enum User {
    Table,
    Name,
    DHSs,
    Ks,
    //HashedPassword,
    LoginChallenge,
    Active
}
