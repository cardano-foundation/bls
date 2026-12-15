#![cfg_attr(feature = "guest", no_std)]

/// SumOfProducts — the same statement as `circom/SumOfProducts`:
///
///   out = a·b + c·d + e·f + g·h
///
/// The eight factors are **private**: they arrive as `UntrustedAdvice`, so the
/// verifier never sees them (only public arguments would appear in the
/// verifier wrapper's signature). `out` is the public output.
///
/// For the fixture `a..h = 1..8` the output is `1·2 + 3·4 + 5·6 + 7·8 = 100`.
/// All values fit in u64, so integer arithmetic coincides with the BLS12-381
/// scalar-field arithmetic of the Circom circuit for this statement.
#[jolt::provable(heap_size = 32768, max_trace_length = 65536)]
fn sum_of_products(factors: jolt::UntrustedAdvice<[u64; 8]>) -> u64 {
    let f = *factors;
    f[0] * f[1] + f[2] * f[3] + f[4] * f[5] + f[6] * f[7]
}
