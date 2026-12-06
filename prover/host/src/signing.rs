//! Hedged ML-DSA-44 signing for the offline signer (FIPS 204 Algorithm 2).
//!
//! `Signer::sign` in ml-dsa 0.1.1 is the optional deterministic variant: rnd
//! is 32 zero bytes. These helpers draw rnd from an RNG instead, which is the
//! FIPS 204 default. Verification is unchanged, because rnd only seeds the
//! private mask, rho'' = H(K || rnd || mu): a hedged signature verifies
//! wherever a deterministic one did, and the guest needs no change. An RNG
//! failure is an error, never a silent fall back to a zero rnd.
//!
//! Copyright (c) 2026 KiiLabs.

use getrandom::{rand_core::TryCryptoRng, SysRng};
use ml_dsa::{MlDsa44, Signature, SigningKey};

/// ML-DSA.Sign with an empty context and rnd drawn from `rng`.
pub fn sign_hedged_with<R: TryCryptoRng + ?Sized>(
    sk: &SigningKey<MlDsa44>,
    msg: &[u8],
    rng: &mut R,
) -> Result<Signature<MlDsa44>, ml_dsa::Error> {
    sk.expanded_key().sign_randomized(msg, &[], rng)
}

/// ML-DSA.Sign with an empty context and rnd from the operating system.
pub fn sign_hedged(sk: &SigningKey<MlDsa44>, msg: &[u8]) -> Result<Signature<MlDsa44>, ml_dsa::Error> {
    sign_hedged_with(sk, msg, &mut SysRng)
}

#[cfg(test)]
mod tests {
    //! Keys here are throwaway ML-DSA-44 keys generated in memory for one
    //! test. They are never written, logged or printed. The OpenSSL check
    //! writes only public keys, messages and signatures.
    use super::*;
    use core::convert::Infallible;
    use getrandom::rand_core::{TryCryptoRng, TryRng};
    use ml_dsa::{Generate, Keypair, SignatureEncoding, Signer, Verifier, VerifyingKey, B32};
    use std::collections::HashSet;

    const SIG_LEN: usize = 2420;

    fn key() -> SigningKey<MlDsa44> {
        SigningKey::<MlDsa44>::generate()
    }

    fn msg(len: usize, tag: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31) ^ tag).collect()
    }

    /// Fills every request with one byte value.
    struct ConstRng(u8);
    impl TryRng for ConstRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(u32::from_le_bytes([self.0; 4]))
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(u64::from_le_bytes([self.0; 8]))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            dst.fill(self.0);
            Ok(())
        }
    }
    impl TryCryptoRng for ConstRng {}

    /// The OS RNG, counting the bytes drawn.
    struct CountingRng(usize);
    impl TryRng for CountingRng {
        type Error = getrandom::Error;
        fn try_next_u32(&mut self) -> Result<u32, getrandom::Error> {
            self.0 += 4;
            SysRng.try_next_u32()
        }
        fn try_next_u64(&mut self) -> Result<u64, getrandom::Error> {
            self.0 += 8;
            SysRng.try_next_u64()
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), getrandom::Error> {
            self.0 += dst.len();
            SysRng.try_fill_bytes(dst)
        }
    }
    impl TryCryptoRng for CountingRng {}

    /// An RNG that always fails.
    struct FailRng;
    impl TryRng for FailRng {
        type Error = getrandom::Error;
        fn try_next_u32(&mut self) -> Result<u32, getrandom::Error> {
            Err(getrandom::Error::UNEXPECTED)
        }
        fn try_next_u64(&mut self) -> Result<u64, getrandom::Error> {
            Err(getrandom::Error::UNEXPECTED)
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), getrandom::Error> {
            Err(getrandom::Error::UNEXPECTED)
        }
    }
    impl TryCryptoRng for FailRng {}

    /// H1. Verifies under the same verifier the guests use, at the journal
    /// lengths the wallet signs (161 KAS, 257 token) and at the edges.
    #[test]
    fn hedged_verifies_across_message_sizes() {
        let sk = key();
        let vk = sk.verifying_key();
        for len in [0usize, 1, 32, 161, 257, 1000, 65_536] {
            let m = msg(len, 7);
            let sig = sign_hedged(&sk, &m).unwrap();
            assert_eq!(sig.to_bytes().len(), SIG_LEN);
            assert!(vk.verify(&m, &sig).is_ok(), "len {len}");
            assert!(vk.verify_with_context(&m, &[], &sig), "len {len}");
        }
    }

    /// H2. Fresh randomness per signature: 64 signatures of one message are
    /// pairwise distinct, and every one verifies.
    #[test]
    fn hedged_is_randomized_per_signature() {
        let sk = key();
        let vk = sk.verifying_key();
        let m = msg(161, 1);
        let mut seen = HashSet::new();
        for _ in 0..64 {
            let sig = sign_hedged(&sk, &m).unwrap();
            assert!(vk.verify(&m, &sig).is_ok());
            assert!(seen.insert(sig.to_bytes().to_vec()), "repeated signature");
        }
    }

    /// H3. With rnd = 0 the hedged path is byte-identical to the
    /// deterministic variant the signer used before, so rnd is the only
    /// difference and every old signature stays valid.
    #[test]
    fn zero_rnd_is_the_previous_deterministic_signature() {
        let sk = key();
        for len in [0usize, 161, 257] {
            let m = msg(len, 3);
            let hedged = sign_hedged_with(&sk, &m, &mut ConstRng(0)).unwrap();
            let old: Signature<MlDsa44> = sk.sign(&m);
            assert_eq!(hedged.to_bytes(), old.to_bytes(), "len {len}");
            let det = sk.expanded_key().sign_deterministic(&m, &[]).unwrap();
            assert_eq!(hedged.to_bytes(), det.to_bytes(), "len {len}");
        }
    }

    /// H4. FIPS 204 Algorithm 2 framing: with a fixed rnd the signature
    /// equals ML-DSA.Sign_internal over M' = 0x00 || 0x00 || M (empty
    /// context), the form ACVP tests and the guest's Verifier reconstructs.
    #[test]
    fn fixed_rnd_matches_sign_internal_with_empty_context() {
        let sk = key();
        let m = msg(161, 9);
        let ours = sign_hedged_with(&sk, &m, &mut ConstRng(0xa5)).unwrap();
        let rnd = B32::from([0xa5u8; 32]);
        let internal = sk.expanded_key().sign_internal(&[&[0u8, 0u8], &m], &rnd);
        assert_eq!(ours.to_bytes(), internal.to_bytes());
    }

    /// H5. Exactly 32 bytes of rnd are drawn per signature, so the
    /// randomness is per signature, not per process or per key.
    #[test]
    fn draws_32_bytes_of_rnd_per_signature() {
        let sk = key();
        let mut rng = CountingRng(0);
        for i in 1..=5 {
            sign_hedged_with(&sk, &msg(161, i as u8), &mut rng).unwrap();
            assert_eq!(rng.0, 32 * i);
        }
    }

    /// H6. An RNG failure fails closed: an error, no signature.
    #[test]
    fn rng_failure_fails_closed() {
        let sk = key();
        assert!(sign_hedged_with(&sk, &msg(161, 2), &mut FailRng).is_err());
    }

    /// H7. The signature is bound to the empty context the guests verify
    /// with, and to the exact message, key and bytes.
    #[test]
    fn rejects_other_context_message_key_and_bytes() {
        let sk = key();
        let vk = sk.verifying_key();
        let other = key().verifying_key();
        let m = msg(161, 4);
        let sig = sign_hedged(&sk, &m).unwrap();
        assert!(!vk.verify_with_context(&m, b"kii", &sig));
        let mut m2 = m.clone();
        m2[160] ^= 1;
        assert!(vk.verify(&m2, &sig).is_err());
        assert!(other.verify(&m, &sig).is_err());
        let mut bytes = sig.to_bytes().to_vec();
        for pos in [0usize, 31, 32, 1000, SIG_LEN - 1] {
            bytes[pos] ^= 0x01;
            let bad = Signature::<MlDsa44>::try_from(bytes.as_slice());
            assert!(bad.map(|s| vk.verify(&m, &s).is_err()).unwrap_or(true), "byte {pos}");
            bytes[pos] ^= 0x01;
        }
    }

    /// The OpenSSL binary to cross-check with: PQ_OPENSSL, else the usual
    /// Homebrew paths, else `openssl` on PATH. It must list ML-DSA-44.
    fn openssl() -> Option<String> {
        let mut c: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("PQ_OPENSSL") {
            c.push(p);
        }
        c.extend(["/opt/homebrew/opt/openssl@3/bin/openssl", "/opt/homebrew/bin/openssl", "openssl"]
            .iter().map(|s| s.to_string()));
        c.into_iter().find(|bin| {
            std::process::Command::new(bin)
                .args(["list", "-signature-algorithms"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("ML-DSA-44"))
                .unwrap_or(false)
        })
    }

    /// SubjectPublicKeyInfo for ML-DSA-44: the fixed DER prefix, with OID
    /// 2.16.840.1.101.3.4.3.17 and no parameters, then the 1312-byte key.
    fn spki_der(vk: &VerifyingKey<MlDsa44>) -> Vec<u8> {
        let pk = vk.encode();
        assert_eq!(pk.len(), 1312);
        let mut d = vec![
            0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00,
        ];
        d.extend_from_slice(pk.as_slice());
        d
    }

    /// H8. An independent implementation (OpenSSL 3.5 or later, native
    /// ML-DSA) accepts our hedged signatures and refuses a tampered one.
    /// Set PQ_SKIP_OPENSSL=1 to skip on a machine without one.
    #[test]
    fn openssl_verifies_hedged_signatures() {
        if std::env::var("PQ_SKIP_OPENSSL").as_deref() == Ok("1") {
            eprintln!("openssl cross-check skipped (PQ_SKIP_OPENSSL=1)");
            return;
        }
        let bin = openssl().expect(
            "no ML-DSA-capable openssl: set PQ_OPENSSL, or PQ_SKIP_OPENSSL=1 to skip");
        let dir = std::env::temp_dir().join(format!("pq-hedged-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sk = key();
        let vk = sk.verifying_key();
        let pk_path = dir.join("pk.der");
        std::fs::write(&pk_path, spki_der(&vk)).unwrap();
        let verify = |m: &[u8], sig: &[u8], name: &str| -> (bool, String) {
            let mp = dir.join(format!("{name}.msg"));
            let sp = dir.join(format!("{name}.sig"));
            std::fs::write(&mp, m).unwrap();
            std::fs::write(&sp, sig).unwrap();
            let o = std::process::Command::new(&bin)
                .args(["pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-rawin"])
                .arg("-inkey").arg(&pk_path)
                .arg("-in").arg(&mp)
                .arg("-sigfile").arg(&sp)
                .output()
                .expect("run openssl");
            (o.status.success(),
             format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
        };
        // No empty message: `pkeyutl -rawin` cannot read a zero-byte file
        // ("Could not allocate 0 bytes"). H1 covers the empty message.
        for (i, len) in [1usize, 161, 257, 4096].iter().enumerate() {
            let m = msg(*len, i as u8);
            let sig = sign_hedged(&sk, &m).unwrap().to_bytes().to_vec();
            let (ok, out) = verify(&m, &sig, &format!("ok{i}"));
            assert!(ok, "openssl rejected len {len}: {out}");
            let det = sk.sign(&m).to_bytes().to_vec();
            let (ok, out) = verify(&m, &det, &format!("det{i}"));
            assert!(ok, "openssl rejected deterministic len {len}: {out}");
            let mut bad = sig.clone();
            bad[100] ^= 0x01;
            assert!(!verify(&m, &bad, &format!("bad{i}")).0, "openssl accepted a tampered signature");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
