use super::*;

#[test]
fn generate_random_number() {
    match generate_secret_key() {
        Ok(rand_num) => {
            println!("{}", rand_num.private_key().to_dec_str().unwrap());
        }
        Err(e) => {
            eprintln!("{}", e);
        }
    }
}

#[test]
fn generate_random_point() {
    let rand_num = generate_secret_key().unwrap();
    let rand_point = generate_public_key(&rand_num).unwrap();

    let group = lp_get_group().unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    let mut x = BigNum::new().unwrap();
    let mut y = BigNum::new().unwrap();


    let _ = rand_point.affine_coordinates_gfp(&group, &mut x, &mut y, &mut ctx);

    println!("x = {}\ny = {}", x.to_dec_str().unwrap(), y.to_dec_str().unwrap());
}

#[test]
fn pointsEq() {
    let rand_num = generate_secret_key().unwrap();
    let rand_point = generate_public_key(&rand_num).unwrap();

    let mut ctx = BigNumContext::new().unwrap();
    let group = lp_get_group().unwrap();

    assert!(rand_point.eq(&group, &rand_point, &mut ctx).unwrap())
}

#[test]
fn test_skey_serialization() {
    let rand_num = generate_secret_key().unwrap();

    let serialized = serialize_skey(&rand_num.clone()).unwrap();
    let deserialized = deserialize_skey(&serialized).unwrap();

    let original_private_key = rand_num.private_key();
    let deserialized_private_key = deserialized.private_key();

    assert_eq!(original_private_key, deserialized_private_key, "Private keys do not match");
}

#[test]
fn test_scenario() {
    // Compute secret keys
    let kc = generate_secret_key().unwrap();
    let ks = generate_secret_key().unwrap();

    // Compute public keys (points on curve)
    let dh_c = generate_public_key(&kc).unwrap();
    let dh_s = generate_public_key(&ks).unwrap();

    // Compute group key
    let dh_sc = compute_dh_point(&dh_s, &kc).unwrap();

    // Lying client
    let kc_lie = generate_secret_key().unwrap();
    let dh_sc_lie = compute_dh_point(&dh_sc, &kc_lie).unwrap();


    // Choose random r
    let r = generate_secret_key().unwrap();

    // Compute more group keys
    let dh_cl = compute_dh_point(&dh_c, &r).unwrap();
    let dh_scl = compute_dh_point(&dh_sc, &r).unwrap();
    let dh_scl_lie = compute_dh_point(&dh_sc_lie, &r).unwrap();


    // Check if everything is fine
    let dh_check = compute_dh_point(&dh_cl, &ks).unwrap();


    // Unit tests
    let group = lp_get_group().unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    assert!(dh_check.eq(&group, &dh_scl, &mut ctx).unwrap());
    assert!(!dh_check.eq(&group, &dh_sc_lie, &mut ctx).unwrap());
    assert!(!dh_scl.eq(&group, &dh_scl_lie, &mut ctx).unwrap());
}

#[test]
fn test_hmac() {
    let kappa = generate_hmac_key().unwrap();
    let kappa2 = generate_hmac_key().unwrap();
    let message = "Foo bar".to_owned();

    let hmac = calculate_hmac(&kappa, &message).unwrap();
    let hmac2 = calculate_hmac(&kappa2, &message).unwrap();

    assert!(verify_hmac(&kappa, &message, &hmac).unwrap());
    assert!(!hmac.eq(&hmac2));
    assert!(!verify_hmac(&kappa, &message, &hmac2).unwrap());
    assert!(!verify_hmac(&kappa2, &message, &hmac).unwrap());
}

#[test]
fn test_hmac_serialization() {
    let kappa = generate_hmac_key().unwrap();
    let serialized = serialize_hmac_key(&kappa).unwrap();
    let deserialized = deserialize_hmac_key(&serialized).unwrap();

    assert!(kappa.raw_private_key().unwrap().eq(&deserialized.raw_private_key().unwrap()))
}

#[test]
fn test_aes() {
    let key = generate_aes_key();
    let iv = generate_iv();
    let message = "Foo bar";

    let ciphertext = encrypt_aes_gcm(&key, &iv, message);
    let plaintext = decrypt_aes_gcm(&key, ciphertext);

    assert!(message.eq(&plaintext))
}
