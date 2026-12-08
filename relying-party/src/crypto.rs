use std::error::Error;
use lazy_static::lazy_static;
use openssl::pkey::{PKey, Private, Public};
use tokio::sync::OnceCell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use log::info;


lazy_static! {
    static ref SIGN_KEYPAIR: OnceCell<(PKey<Private>, PKey<Public>)> = OnceCell::const_new();
    static ref ENCRYPTION_KEYPAIR: OnceCell<(PKey<Private>, PKey<Public>)> = OnceCell::const_new();
    // ToDo: generate DHs
    static ref uppit_KEYPAIR: OnceCell<(PKey<Private>, PKey<Public>)> = OnceCell::const_new();
}


fn save_keypair_to_file(private_key: &PKey<Private>, file_path: &str) -> Result<(), Box<dyn Error>> {
    fs::write(file_path, private_key.private_key_to_pem_pkcs8()?)?;

    let permissions = fs::Permissions::from_mode(0o600);
    fs::set_permissions(file_path, permissions)?;

    info!("Saved new key to path: {}", file_path);
    Ok(())
}

fn load_keypair_from_file(file_path: &str) -> Option<(PKey<Private>, PKey<Public>)> {
    let pri_key = file_path.to_owned();

    if !Path::new(&pri_key).exists() {
        return None;
    }

    let pem_data_pri = match fs::read(pri_key) {
        Ok(data) => data,
        Err(_) => {
            return None;
        }
    };

    let private_key = match PKey::private_key_from_pem(&pem_data_pri) {
        Ok(pkey) => pkey,
        Err(_) => {
            return None;
        }
    };

    let public_key = match uppit_crypto::gen_public_key(&private_key) {
        Ok(pkey) => pkey,
        Err(_) => {
            return None
        }
    };

    Some((private_key, public_key))
}

fn init_signing_keypair() -> (PKey<Private>, PKey<Public>) {
    const PATH: &str = "./signing.key";

    let keypair = load_keypair_from_file(PATH).unwrap_or_else(|| {
        let new_keypair = uppit_crypto::generate_keypair().unwrap();
        info!("Generated new keypair.");
        save_keypair_to_file(&new_keypair.0, PATH).unwrap();
        new_keypair
    });

    info!("Loaded key pair from file.");

    keypair
}

fn init_encryption_keypair() -> (PKey<Private>, PKey<Public>) {
    const PATH: &str = "./encryption.key";

    let keypair = load_keypair_from_file(PATH).unwrap_or_else(|| {
        let new_keypair = uppit_crypto::generate_keypair().unwrap();
        info!("Generated new keypair.");
        save_keypair_to_file(&new_keypair.0, PATH).unwrap();
        new_keypair
    });

    info!("Loaded key pair from file.");

    keypair
}

fn init_uppit_keypair() -> (PKey<Private>, PKey<Public>) {
    const PATH: &str = "./uppit.key";

    let keypair = load_keypair_from_file(PATH).unwrap_or_else(|| {
        let new_keypair = uppit_crypto::generate_keypair().unwrap();
        info!("Generated new keypair.");
        save_keypair_to_file(&new_keypair.0, PATH).unwrap();
        new_keypair
    });

    info!("Loaded key pair from file.");

    keypair
}


pub async fn get_signing_keypair() -> (PKey<Private>, PKey<Public>) {
    SIGN_KEYPAIR
        .get_or_init(|| async {
            init_signing_keypair()
        })
        .await
        .clone()
}

pub async fn get_encryption_keypair() -> (PKey<Private>, PKey<Public>) {
    ENCRYPTION_KEYPAIR
        .get_or_init(|| async {
            init_encryption_keypair()
        })
        .await
        .clone()
}

pub async fn get_uppit_keypair() -> (PKey<Private>, PKey<Public>) {
    uppit_KEYPAIR
        .get_or_init(|| async {
            init_uppit_keypair()
        })
        .await
        .clone()
}