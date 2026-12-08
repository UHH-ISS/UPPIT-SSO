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
                .col(ColumnDef::new(User::Id).big_integer().not_null().primary_key())
                .col(ColumnDef::new(User::DHKey).string_len(128).unique_key().not_null())
                .col(ColumnDef::new(User::SignKey).string_len(128).unique_key().not_null())
                .to_owned()
        ).await?;

        manager.create_table(
            Table::create()
                .table(UserServices::Table)
                .if_not_exists()
                .col(ColumnDef::new(UserServices::DHSu).string_len(128).not_null().primary_key())
                .col(ColumnDef::new(UserServices::UserId).big_integer().not_null())
                .col(ColumnDef::new(UserServices::Counter).integer().unsigned().not_null())
                .foreign_key(
                    ForeignKey::create()
                        .name("fk-user-service-user_id")
                        .from(UserServices::Table, UserServices::UserId)
                        .to(User::Table, User::Id)
                        .on_delete(ForeignKeyAction::Cascade)
                        .on_update(ForeignKeyAction::Cascade),
                ).to_owned()
        ).await?;

        manager.create_table(
            Table::create()
                .table(Accounts::Table)
                .if_not_exists()
                .col(ColumnDef::new(Accounts::DHSsu).string_len(128).not_null().primary_key())
                .col(ColumnDef::new(UserServices::DHSu).string_len(128).not_null())
                .foreign_key(
                    ForeignKey::create()
                        .name("fk-accounts-dh_su")
                        .from(Accounts::Table, Accounts::DHSu)
                        .to(UserServices::Table, UserServices::DHSu)
                        .on_delete(ForeignKeyAction::Cascade)
                        .on_update(ForeignKeyAction::Cascade),
                ).to_owned()
        ).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(Accounts::Table).to_owned())
            .await?;

        manager
            .drop_table(Table::drop().table(UserServices::Table).to_owned())
            .await?;

        manager
            .drop_table(Table::drop().table(User::Table).to_owned())
            .await
    }
}

#[derive(DeriveIden)]
enum User {
    Table,
    Id,
    DHKey,
    SignKey,
}

#[derive(DeriveIden)]
enum UserServices {
    Table,
    DHSu,
    UserId,
    Counter
}

#[derive(DeriveIden)]
enum Accounts {
    Table,
    DHSsu,
    DHSu
}