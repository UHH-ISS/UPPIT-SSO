use criterion::{black_box, criterion_group, criterion_main, Criterion};

use uppit_crypto::{generate_dlog_proof, generate_keypair, generate_public_key, generate_secret_key, serialize_ec_point, serialize_pkey, sign, verify_dlog_proof};

fn create_rp(c: &mut Criterion) {
    let keypair = generate_keypair().unwrap();

    let ks = generate_secret_key().unwrap();
    let dh_s = generate_public_key(&ks).unwrap();
    let dh_s_proof = generate_dlog_proof(&ks).unwrap();

    let id = uppit_crypto::generate_secure_i64().unwrap();

    let to_verify = format!("{}{}", id, serialize_pkey(&keypair.1).unwrap());
    let to_verify_2 = format!("{}{}{}", id, serialize_pkey(&keypair.1).unwrap(), serialize_ec_point(&dh_s).unwrap());
    let signature = sign(&keypair.0, &to_verify).unwrap();

    c.bench_function("IdP: RP Initialization", |b| {
        b.iter(|| {
            uppit_crypto::verify(&keypair.1, &to_verify, &signature).unwrap();
            uppit_crypto::verify(&keypair.1, &to_verify_2, &signature).unwrap();
            verify_dlog_proof(&dh_s, &dh_s_proof).unwrap();

            sign(&keypair.0, &to_verify_2).unwrap()
        });
    });

    c.bench_function("RP: Initialization", |b| {
        b.iter(|| {
            let ks = generate_secret_key().unwrap();
            let dh_s = generate_public_key(&ks).unwrap();
            let dh_s_proof = generate_dlog_proof(&ks).unwrap();
            uppit_crypto::verify(&keypair.1, &to_verify_2, &signature).unwrap();
        });
    });
}

fn configure_criterion() -> Criterion {
    Criterion::default()
        .sample_size(1_000_00)
        //.measurement_time(std::time::Duration::new(60, 0))
}

criterion_group! {
    name = benches;
    config = configure_criterion();
    targets = create_rp
}
criterion_main!(benches);
