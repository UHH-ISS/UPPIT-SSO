use criterion::{criterion_group, criterion_main, Criterion};
use openssl::bn::BigNumContext;
use uppit_crypto::{compute_dh_point, generate_dlog_proof, generate_keypair, generate_public_key, generate_secret_key, lp_get_group, serialize_ec_point, sign, verify_dlog_proof};

fn create_account(c: &mut Criterion) {
    let threshold: u32 = 3;
    let keypair = generate_keypair().unwrap();

    let ks = generate_secret_key().unwrap();
    let dh_s = generate_public_key(&ks).unwrap();

    let ku = generate_secret_key().unwrap();
    let dh_u = generate_public_key(&ks).unwrap();

    // RP Part 1
    let k_ss = generate_secret_key().unwrap();
    let dh_ss = compute_dh_point(&dh_s, &k_ss).unwrap();
    let proof = generate_dlog_proof(&k_ss).unwrap();

    c.bench_function("User: Account Creation", |b| {
        b.iter(|| {
            // User Part
            let dh_su = compute_dh_point(&dh_u, &ks).unwrap();
            let dh_ssu = compute_dh_point(&dh_ss, &ku).unwrap();
            verify_dlog_proof(&dh_s, &proof).unwrap();
        });
    });

    // User Part
    let dh_su = compute_dh_point(&dh_u, &ks).unwrap();
    let dh_ssu = compute_dh_point(&dh_ss, &ku).unwrap();
    c.bench_function("IdP: Account Creation", |b| {
        b.iter(|| {
            // IdP Part
            let r = generate_secret_key().unwrap();
            let dh_ur = compute_dh_point(&dh_u, &r).unwrap();
            let dh_sur = compute_dh_point(&dh_su, &r).unwrap();
            let dh_ssur = compute_dh_point(&dh_ssu, &r).unwrap();
            let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur).unwrap(), serialize_ec_point(&dh_sur).unwrap(), serialize_ec_point(&dh_ssur).unwrap(), threshold);
            sign(&keypair.0, &to_sign).unwrap();
        });
    });

    // IdP Part
    let r = generate_secret_key().unwrap();
    let dh_ur = compute_dh_point(&dh_u, &r).unwrap();
    let dh_sur = compute_dh_point(&dh_su, &r).unwrap();
    let dh_ssur = compute_dh_point(&dh_ssu, &r).unwrap();
    let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur).unwrap(), serialize_ec_point(&dh_sur).unwrap(), serialize_ec_point(&dh_ssur).unwrap(), threshold);
    sign(&keypair.0, &to_sign).unwrap();
    c.bench_function("RP: Account Creation", |b| {
        b.iter(|| {
            // simulate k_ss and dh_ss generation
            generate_secret_key().unwrap();
            compute_dh_point(&dh_s, &k_ss).unwrap();
            generate_dlog_proof(&k_ss).unwrap();

            // Service Part 2
            let dh_sur_check = compute_dh_point(&dh_ur, &ks).unwrap();
            let dh_ssur_check = compute_dh_point(&dh_sur, &ks).unwrap();
            let group = lp_get_group().unwrap();
            let mut ctx = BigNumContext::new().unwrap();
            dh_sur_check.eq(&group, &dh_sur, &mut ctx).unwrap();
            dh_ssur_check.eq(&group, &dh_ssur, &mut ctx).unwrap();
        });
    });


    c.bench_function("Full: Account Creation", |b| {
        b.iter(|| {
            // RP Part 1
            let k_ss = generate_secret_key().unwrap();
            let dh_ss = compute_dh_point(&dh_s, &k_ss).unwrap();
            let proof = generate_dlog_proof(&k_ss).unwrap();

            // User Part
            let dh_su = compute_dh_point(&dh_u, &ks).unwrap();
            let dh_ssu = compute_dh_point(&dh_ss, &ku).unwrap();
            verify_dlog_proof(&dh_s, &proof).unwrap();

            // IdP Part
            let r = generate_secret_key().unwrap();
            let dh_ur = compute_dh_point(&dh_u, &r).unwrap();
            let dh_sur = compute_dh_point(&dh_su, &r).unwrap();
            let dh_ssur = compute_dh_point(&dh_ssu, &r).unwrap();
            let to_sign = format!("{}{}{}{}", serialize_ec_point(&dh_ur).unwrap(), serialize_ec_point(&dh_sur).unwrap(), serialize_ec_point(&dh_ssur).unwrap(), threshold);
            sign(&keypair.0, &to_sign).unwrap();

            // RP Part 2
            let dh_sur_check = compute_dh_point(&dh_ur, &ks).unwrap();
            let dh_ssur_check = compute_dh_point(&dh_sur, &ks).unwrap();
            let group = lp_get_group().unwrap();
            let mut ctx = BigNumContext::new().unwrap();
            dh_sur_check.eq(&group, &dh_sur, &mut ctx).unwrap();
            dh_ssur_check.eq(&group, &dh_ssur, &mut ctx).unwrap();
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
    targets = create_account
}
criterion_main!(benches);