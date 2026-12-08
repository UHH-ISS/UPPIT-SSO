use criterion::{criterion_group, criterion_main, Criterion};

use uppit_crypto::{check_for_neutral_point, generate_keypair, generate_public_key, generate_secret_key, serialize_ec_point, serialize_pkey, sign};

fn create_user(c: &mut Criterion) {
    let keypair = generate_keypair().unwrap();

    let ku = generate_secret_key().unwrap();
    let dh_u = generate_public_key(&ku).unwrap();

    let to_verify = format!("{}{}", serialize_ec_point(&dh_u).unwrap(), serialize_pkey(&keypair.1).unwrap());
    let signature = sign(&keypair.0, &to_verify).unwrap();

    c.bench_function("IdP: User Initialization", |b| {
        b.iter(|| {
            uppit_crypto::verify(&keypair.1, &to_verify, &signature).unwrap();
            check_for_neutral_point(&dh_u)
        });
    });

    c.bench_function("User: Initialization", |b| {
        b.iter(|| {
            let ku = generate_secret_key().unwrap();
            let dh_u = generate_public_key(&ku).unwrap();

            let to_verify = format!("{}{}", serialize_ec_point(&dh_u).unwrap(), serialize_pkey(&keypair.1).unwrap());
            let signature = sign(&keypair.0, &to_verify).unwrap();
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
    targets = create_user
}
criterion_main!(benches);