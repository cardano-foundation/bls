use std::time::Instant;

pub fn main() {
    tracing_subscriber::fmt::init();

    // The secret witness: eight factors, exactly the SumOfProducts fixture.
    let factors: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    let target_dir = std::env::temp_dir().join("jolt-guest-targets-sop");
    let mut program = guest::compile_sum_of_products(&target_dir.to_string_lossy());

    let t0 = Instant::now();
    let shared_preprocessing = guest::preprocess_shared_sum_of_products(&mut program).unwrap();
    let prover_preprocessing = guest::preprocess_prover_sum_of_products(shared_preprocessing);
    let verifier_preprocessing =
        guest::verifier_preprocessing_from_prover_sum_of_products(&prover_preprocessing);
    println!("preprocessing time: {:.3}s", t0.elapsed().as_secs_f64());

    let prove_sum_of_products = guest::build_prover_sum_of_products(program, prover_preprocessing);
    let verify_sum_of_products = guest::build_verifier_sum_of_products(verifier_preprocessing);

    let t1 = Instant::now();
    let (output, proof, io_device) =
        prove_sum_of_products(jolt_sdk::UntrustedAdvice::new(factors));
    println!("prove time: {:.3}s", t1.elapsed().as_secs_f64());

    jolt_sdk::serialize_and_print_size("proof", "/tmp/jolt-sop.proof", &proof).unwrap();

    let t2 = Instant::now();
    // The verifier is called with the public output only — the factors stay secret.
    verify_sum_of_products(output, io_device.panic, proof).expect("proof verification failed");
    println!("verify time: {:.3}s", t2.elapsed().as_secs_f64());

    assert_eq!(output, 100, "1·2 + 3·4 + 5·6 + 7·8 = 100");
    println!("out = {output} (fixture OK)");
}
