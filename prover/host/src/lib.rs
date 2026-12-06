//! Shared helpers for the Kaspa PQ + ZK benchmark bundle.
//!
//! - [`anchor`], assemble a Kaspa KIP-16 tag-0x21 (`OpZkPrecompile`) redeem
//!   script from the eight succinct-proof fields. Vendored verbatim (MIT) from
//!   the `kcp-pq-anchor` crate in `github.com/KaspaKii/Portrait`
//!   (`compliance-patterns/crates/kcp-pq-anchor`).
//! - [`export_tag021_fields`], extract + write those eight fields (as hex)
//!   from a succinct receipt, so a benchmark run leaves the artifacts to anchor.
//! - [`read_tag021_fields`], read them back into [`anchor::PqAnchorScriptFields`].
//!
//! The proving benches use only `export_tag021_fields`; the `anchor_tn10` bin
//! uses `read_tag021_fields` + `anchor::build_pq_anchor_redeem`. See SETUP.md
//! for how the resulting redeem script is anchored on Kaspa testnet-10.

pub mod binding;
pub mod signing;
pub mod v2;

pub mod anchor {
    //! KIP-16 tag-0x21 redeem-script assembly (vendored from `kcp-pq-anchor`).

    /// The KIP-16 proof fields for a tag-0x21 (RISC Zero) `OpZkPrecompile` script.
    pub struct PqAnchorScriptFields {
        pub claim: Vec<u8>,
        pub control_index: u32,
        /// Concatenated 32-byte Merkle path digests (multiple of 32 bytes).
        pub control_digests: Vec<u8>,
        pub seal: Vec<u8>,
        /// SHA-256 of the raw journal bytes (pre-computed).
        pub journal: [u8; 32],
        pub image_id: [u8; 32],
        pub control_id: [u8; 32],
        // hashfn is always Poseidon2 (1); emitted as a 1-byte data push internally.
    }

    /// `OpZkPrecompile` opcode in rusty-kaspa v2.0.0 (Toccata, commit `90dbf07`).
    const OP_ZK_PRECOMPILE: u8 = 0xa6;
    /// RISC Zero succinct-receipt tag for `OpZkPrecompile` (`ZkTag::R0Succinct`).
    const ZK_TAG_R0_SUCCINCT: u8 = 0x21;
    /// `hashfn` id: Poseidon2 (the only id the v2.0.0 tag-0x21 verifier accepts).
    const HASHFN_POSEIDON2: u8 = 1;

    /// Assemble the KIP-16 tag-0x21 redeem script for `fields`.
    ///
    /// Field order matches the pinned engine (`rusty-kaspa` v2.0.0, `90dbf07`):
    /// the eight fields are pushed as
    /// `claim, control_index, control_digests, seal, journal, image_id,
    /// control_id, hashfn`, then the tag byte `0x21`, then `OpZkPrecompile`
    /// (`0xa6`). `hashfn` is a 1-byte data push of `1` (NOT numeric `OP_1`).
    /// The script is invoked with `OpZkPrecompile`, not `OP_0`.
    pub fn build_pq_anchor_redeem(fields: &PqAnchorScriptFields) -> Result<Vec<u8>, PqAnchorError> {
        if fields.control_digests.len() % 32 != 0 {
            return Err(PqAnchorError::ControlDigestsLenNotMultipleOf32);
        }
        let mut script: Vec<u8> = Vec::new();
        push_data(&mut script, &fields.claim);
        push_data(&mut script, &fields.control_index.to_le_bytes());
        push_data(&mut script, &fields.control_digests);
        push_data(&mut script, &fields.seal);
        push_data(&mut script, &fields.journal);
        push_data(&mut script, &fields.image_id);
        push_data(&mut script, &fields.control_id);
        push_data(&mut script, &[HASHFN_POSEIDON2]);
        push_data(&mut script, &[ZK_TAG_R0_SUCCINCT]);
        script.push(OP_ZK_PRECOMPILE);
        Ok(script)
    }

    /// sigOpCount required for a tag-0x21 spend (~25M script units; u8 max).
    pub const fn sigop_count_for_pq_verify() -> u8 {
        255
    }

    /// Push `data` as a minimal Script data push.
    fn push_data(script: &mut Vec<u8>, data: &[u8]) {
        let len = data.len();
        match len {
            0 => script.push(0x00), // OP_0
            1..=75 => {
                script.push(len as u8);
                script.extend_from_slice(data);
            }
            76..=255 => {
                script.push(0x4c); // OP_PUSHDATA1
                script.push(len as u8);
                script.extend_from_slice(data);
            }
            256..=65535 => {
                script.push(0x4d); // OP_PUSHDATA2
                script.push((len & 0xff) as u8);
                script.push((len >> 8) as u8);
                script.extend_from_slice(data);
            }
            _ => {
                script.push(0x4e); // OP_PUSHDATA4
                script.extend_from_slice(&(len as u32).to_le_bytes());
                script.extend_from_slice(data);
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PqAnchorError {
        ControlDigestsLenNotMultipleOf32,
    }

    impl std::fmt::Display for PqAnchorError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::ControlDigestsLenNotMultipleOf32 => {
                    write!(f, "control_digests length must be a multiple of 32 bytes")
                }
            }
        }
    }
    impl std::error::Error for PqAnchorError {}
}

use anchor::PqAnchorScriptFields;
use risc0_zkvm::sha::Digestible;
use risc0_zkvm::Receipt;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

/// Extract the eight KIP-16 tag-0x21 fields from a succinct `receipt` and write
/// them as hex under `dir`. `image_id` is the guest image id (`<GUEST>_ID`).
///
/// Requires a real succinct receipt: call only when not in `RISC0_DEV_MODE`.
pub fn export_tag021_fields(dir: &str, receipt: &Receipt, image_id: [u32; 8]) -> std::io::Result<()> {
    let sr = receipt
        .inner
        .succinct()
        .expect("not a succinct receipt (run without RISC0_DEV_MODE)");
    if sr.hashfn.as_str() != "poseidon2" {
        panic!("unexpected hashfn: {}", sr.hashfn);
    }
    let seal: Vec<u8> = sr.seal.iter().flat_map(|w| w.to_le_bytes()).collect();
    let control_digests: Vec<u8> = sr
        .control_inclusion_proof
        .digests
        .iter()
        .flat_map(|d| d.as_bytes().to_vec())
        .collect();
    let image: Vec<u8> = image_id.iter().flat_map(|x| x.to_le_bytes()).collect();

    fs::create_dir_all(dir)?;
    let w = |n: &str, b: &[u8]| fs::write(Path::new(dir).join(n), hex::encode(b));
    w("claim.hex", sr.claim.digest().as_bytes())?;
    w("control_index.hex", &sr.control_inclusion_proof.index.to_le_bytes())?;
    w("control_digests.hex", &control_digests)?;
    w("seal.hex", &seal)?;
    w("journal.hex", &Sha256::digest(&receipt.journal.bytes))?;
    w("image.hex", &image)?;
    w("control_id.hex", sr.control_id.as_bytes())?;
    w("hashfn.hex", &[1u8])?;
    Ok(())
}

/// Read the eight hex files written by [`export_tag021_fields`] into fields.
pub fn read_tag021_fields(dir: &str) -> PqAnchorScriptFields {
    let read = |n: &str| -> Vec<u8> {
        let s = fs::read_to_string(Path::new(dir).join(n))
            .unwrap_or_else(|_| panic!("missing {n} in {dir}: run a benchmark (real mode) first"));
        hex::decode(s.trim()).unwrap_or_else(|_| panic!("bad hex in {n}"))
    };
    let as32 = |v: Vec<u8>, n: &str| -> [u8; 32] {
        v.try_into().unwrap_or_else(|_| panic!("{n} is not 32 bytes"))
    };
    let ci = read("control_index.hex");
    let control_index = u32::from_le_bytes(ci.try_into().expect("control_index is not 4 bytes"));
    PqAnchorScriptFields {
        claim: read("claim.hex"),
        control_index,
        control_digests: read("control_digests.hex"),
        seal: read("seal.hex"),
        journal: as32(read("journal.hex"), "journal"),
        image_id: as32(read("image.hex"), "image"),
        control_id: as32(read("control_id.hex"), "control_id"),
    }
}

/// Write a layout-3 token leg into a guest environment, after the layout-1
/// context fields, in the order the v1 wallet guest reads them
/// (methods/guest-wallet/src/main.rs). Shared by prove_proposal and
/// prove_vault_tn10 so the two cannot drift. Refuses, as the guest would,
/// a zero covenant id, a non-32-byte owner, an amount that is not 8 bytes,
/// a minter delivery and an unknown state shape.
pub fn write_token_leg(
    envb: &mut risc0_zkvm::ExecutorEnvBuilder<'_>,
    leg: &binding::TokenLeg,
) -> Result<(), String> {
    let hx = |name: &str, s: &str| hex::decode(s).map_err(|e| format!("{name}: {e}"));
    let cov = hx("token_cov_id_hex", &leg.token_cov_id_hex)?;
    let dest_owner = hx("dest_owner_hex", &leg.dest_owner_hex)?;
    let dest_amount_le = hx("dest_amount_le_hex", &leg.dest_amount_le_hex)?;
    if cov.len() != 32 || cov == [0u8; 32] {
        return Err("token covenant id must be 32 non-zero bytes".into());
    }
    if dest_owner.len() != 32 {
        return Err("dest owner must be 32 bytes".into());
    }
    if dest_amount_le.len() != 8 {
        return Err("amount is fixed 8-byte little-endian".into());
    }
    if leg.dest_is_minter != 0 {
        return Err("delivery must not carry isMinter".into());
    }
    if leg.state_shape != 1 && leg.state_shape != 2 {
        return Err("state_shape must be 1 or 2".into());
    }
    let token_in = hx("token_in_spk_hex", &leg.token_in_spk_hex)?;
    let token_out = hx("token_out_spk_hex", &leg.token_out_spk_hex)?;
    let prefix = hx("tmpl_prefix_hex", &leg.tmpl_prefix_hex)?;
    let suffix = hx("tmpl_suffix_hex", &leg.tmpl_suffix_hex)?;
    envb.write(&token_in).map_err(|e| e.to_string())?;
    envb.write(&token_out).map_err(|e| e.to_string())?;
    // Vec, not [u8; 32]: the guest reads Vec<u8>, which is length prefixed,
    // and a fixed array would silently shift every read after it.
    envb.write(&cov).map_err(|e| e.to_string())?;
    envb.write(&prefix).map_err(|e| e.to_string())?;
    envb.write(&suffix).map_err(|e| e.to_string())?;
    envb.write(&dest_owner).map_err(|e| e.to_string())?;
    envb.write(&leg.dest_id_type).map_err(|e| e.to_string())?;
    envb.write(&dest_amount_le).map_err(|e| e.to_string())?;
    envb.write(&leg.dest_is_minter).map_err(|e| e.to_string())?;
    envb.write(&leg.state_shape).map_err(|e| e.to_string())?;
    Ok(())
}
