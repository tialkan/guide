use laravel::db::seeder;

// GUIDE has no default users: the first administrator is created with `admin:create`...
#[seeder(default, without_events)]
pub async fn database() -> laravel::Result<()> {
    Ok(())
}
