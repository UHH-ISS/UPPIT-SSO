use criterion::{criterion_group, criterion_main, Criterion};
use openssl::bn::BigNumContext;
use uppit_crypto::{compute_dh_point, generate_dlog_proof, generate_keypair, generate_public_key, generate_secret_key, lp_get_group, serialize_ec_point, sign, verify, verify_dlog_proof};

fn login(c: &mut Criterion) {
    // generate all values for created during registration
    let keypair = generate_keypair().unwrap();

    let ks = generate_secret_key().unwrap();
    let dh_s = generate_public_key(&ks).unwrap();

    let ku = generate_secret_key().unwrap();
    let dh_u = generate_public_key(&ks).unwrap();

    let k_ss = generate_secret_key().unwrap();
    let dh_ss = compute_dh_point(&dh_s, &k_ss).unwrap();
    let proof = generate_dlog_proof(&k_ss).unwrap();

    let dh_su = compute_dh_point(&dh_u, &ks).unwrap();
    let dh_ssu = compute_dh_point(&dh_ss, &ku).unwrap();

    c.bench_function("Full: Login", |b| {
        b.iter(|| {
            // RP Part 1
            let r_s = generate_secret_key().unwrap();
            let dh_ssr = compute_dh_point(&dh_ss, &r_s).unwrap();
            let proof = generate_dlog_proof(&k_ss).unwrap();

            // User Part
            let dh_ssru = compute_dh_point(&dh_ssr, &ku).unwrap();
            verify_dlog_proof(&dh_s, &proof).unwrap();

            // IdP Part
            let r_prime = generate_secret_key().unwrap();
            let dh_ur = compute_dh_point(&dh_u, &r_prime).unwrap();
            let dh_sur = compute_dh_point(&dh_su, &r_prime).unwrap();
            let dh_ssur = compute_dh_point(&dh_ssu, &r_prime).unwrap();
            let dh_ssrur = compute_dh_point(&dh_ssru, &r_prime).unwrap();
            let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur).unwrap(), serialize_ec_point(&dh_sur).unwrap(), serialize_ec_point(&dh_ssur).unwrap(), serialize_ec_point(&dh_ssrur).unwrap());
            let signature = sign(&keypair.0, &to_sign).unwrap();

            // RP Part 2
            verify(&keypair.1, &to_sign, &signature).unwrap();
            let dh_sur_check = compute_dh_point(&dh_ur, &ks).unwrap();
            let dh_ssur_check = compute_dh_point(&dh_sur, &ks).unwrap();
            let dh_ssrur_check = compute_dh_point(&dh_ssur, &r_s).unwrap();

            let group = lp_get_group().unwrap();
            let mut ctx = BigNumContext::new().unwrap();
            dh_sur_check.eq(&group, &dh_sur, &mut ctx).unwrap();
            dh_ssur_check.eq(&group, &dh_ssur, &mut ctx).unwrap();
            dh_ssrur_check.eq(&group, &dh_ssrur, &mut ctx).unwrap();
        });
    });


    // User
    let r_s = generate_secret_key().unwrap();
    let dh_ssr = compute_dh_point(&dh_ss, &r_s).unwrap();
    c.bench_function("User: Login", |b| {
        b.iter(|| {
            // User Part
            let dh_ssru = compute_dh_point(&dh_ssr, &ku).unwrap();
            verify_dlog_proof(&dh_s, &proof).unwrap();
        });
    });

    // IdP
    let dh_ssru = compute_dh_point(&dh_ssr, &ku).unwrap();
    c.bench_function("IdP: Login", |b| {
        b.iter(|| {
            // IdP Part
            let r_prime = generate_secret_key().unwrap();
            let dh_ur = compute_dh_point(&dh_u, &r_prime).unwrap();
            let dh_sur = compute_dh_point(&dh_su, &r_prime).unwrap();
            let dh_ssur = compute_dh_point(&dh_ssu, &r_prime).unwrap();
            let dh_ssrur = compute_dh_point(&dh_ssru, &r_prime).unwrap();
            let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur).unwrap(), serialize_ec_point(&dh_sur).unwrap(), serialize_ec_point(&dh_ssur).unwrap(), serialize_ec_point(&dh_ssrur).unwrap());
            let signature = sign(&keypair.0, &to_sign).unwrap();
        });
    });

    // RP Part
    let r_prime = generate_secret_key().unwrap();
    let dh_ur = compute_dh_point(&dh_u, &r_prime).unwrap();
    let dh_sur = compute_dh_point(&dh_su, &r_prime).unwrap();
    let dh_ssur = compute_dh_point(&dh_ssu, &r_prime).unwrap();
    let dh_ssrur = compute_dh_point(&dh_ssru, &r_prime).unwrap();
    let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur).unwrap(), serialize_ec_point(&dh_sur).unwrap(), serialize_ec_point(&dh_ssur).unwrap(), serialize_ec_point(&dh_ssrur).unwrap());
    let signature = sign(&keypair.0, &to_sign).unwrap();
    c.bench_function("RP: Login", |b| {
        b.iter(|| {
            generate_secret_key().unwrap();
            compute_dh_point(&dh_ss, &r_s).unwrap();
            generate_dlog_proof(&k_ss).unwrap();

            // RP Part 2
            verify(&keypair.1, &to_sign, &signature).unwrap();
            let dh_sur_check = compute_dh_point(&dh_ur, &ks).unwrap();
            let dh_ssur_check = compute_dh_point(&dh_sur, &ks).unwrap();
            let dh_ssrur_check = compute_dh_point(&dh_ssur, &r_s).unwrap();

            let group = lp_get_group().unwrap();
            let mut ctx = BigNumContext::new().unwrap();
            dh_sur_check.eq(&group, &dh_sur, &mut ctx).unwrap();
            dh_ssur_check.eq(&group, &dh_ssur, &mut ctx).unwrap();
            dh_ssrur_check.eq(&group, &dh_ssrur, &mut ctx).unwrap();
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
    targets = login
}
criterion_main!(benches);