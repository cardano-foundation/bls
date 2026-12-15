#![cfg_attr(all(target_os = "zkvm", not(feature = "std")), no_main)]
#![cfg_attr(all(target_os = "zkvm", not(feature = "std")), no_std)]

extern crate alloc;

use alloc::format;

openvm::entry!(main);

/// SumOfProducts — the same statement as `circom/SumOfProducts`:
///
///   out = a·b + c·d + e·f + g·h
///
/// Private input: the eight factors (64 bytes, one little-endian u64 each).
/// Public output: `out`, revealed as 32 bytes (little-endian u64, zero-padded).
///
/// For the fixture `a..h = 1..8` the output is `1·2 + 3·4 + 5·6 + 7·8 = 100`.
/// All values fit in u64, so integer arithmetic coincides with the BLS12-381
/// scalar-field arithmetic of the Circom circuit for this statement.
pub fn main() {
    #[cfg(target_os = "zkvm")]
    {
        let bytes = openvm::io::read_vec();
        assert_eq!(bytes.len(), 64, "expected eight little-endian u64 factors");
        let mut f = [0u64; 8];
        for (i, chunk) in bytes.chunks_exact(8).enumerate() {
            f[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        let out = f[0] * f[1] + f[2] * f[3] + f[4] * f[5] + f[6] * f[7];
        openvm::io::println(format!("out = {out}"));
        let mut output = [0u8; 32];
        output[..8].copy_from_slice(&out.to_le_bytes());
        openvm::io::reveal_bytes32(output);
    }

    #[cfg(not(target_os = "zkvm"))]
    {
        let f: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        let out = f[0] * f[1] + f[2] * f[3] + f[4] * f[5] + f[6] * f[7];
        assert_eq!(out, 100, "1·2 + 3·4 + 5·6 + 7·8 = 100");
        println!("out = {out} (fixture OK)");
    }
}
