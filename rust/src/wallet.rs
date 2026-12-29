// SPDX-License-Identifier: Apache-2.0

//! Spend-secret utilities, address derivation, and the separated `parano1d@v2.1.0`
//! `MasterSecret` wallet derivation port.

use crate::codec::{bytes_16_to_u128, decode_hex_32_any_case, secret_bytes_to_array};
use crate::error::{ProverError, ProverErrorCode, ProverResult};
use noid_core::Block128;
use noid_poseidon2b::primitives::{derive_address as derive_addr_inner, SpendSecret};
use zeroize::{Zeroize, Zeroizing};

/// Generate a fresh 32-byte cryptographically random spend secret.
pub fn generate_secret_bytes() -> ProverResult<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *bytes).map_err(|e| {
        ProverError::with_detail(ProverErrorCode::InternalError, "CSPRNG failed", e.to_string())
    })?;
    Ok(bytes)
}

/// Validate that raw secret bytes have the exact 32-byte spend-secret length.
pub fn validate_secret_bytes(bytes: &[u8]) -> bool {
    bytes.len() == 32
}

/// Validate and wrap 32 raw bytes into a zeroizing `SpendSecret`.
pub fn spend_secret_from_bytes(bytes: &[u8]) -> ProverResult<SpendSecret> {
    let mut buf = secret_bytes_to_array(bytes, ProverErrorCode::InvalidSecret, "secret")?;
    let secret = SpendSecret::from_bytes(*buf);
    buf.zeroize();
    Ok(secret)
}

/// Decode a hex spend secret into a zeroizing `SpendSecret` (for Rust helpers/tests).
pub fn spend_secret_from_hex(secret_hex: &str) -> ProverResult<SpendSecret> {
    let mut buf = decode_hex_32_any_case(secret_hex, ProverErrorCode::InvalidSecret, "secret")?;
    let secret = SpendSecret::from_bytes(*buf);
    buf.zeroize();
    Ok(secret)
}

/// Derive the canonical `o1...` bech32m address from a 32-byte raw spend secret.
pub fn derive_address(secret_bytes: &[u8]) -> ProverResult<String> {
    let secret = spend_secret_from_bytes(secret_bytes)?;
    Ok(derive_addr_inner(&secret).to_bech32())
}

/// Convert two 16-byte little-endian `Block128` words back into an `o1...` bech32m address,
/// matching upstream `parano1d_authorization::fields_address` (`bytes[..16] = fields[0].le`,
/// `bytes[16..] = fields[1].le`).
pub fn fields_address(field0_le: &[u8], field1_le: &[u8]) -> ProverResult<String> {
    let f0 = Block128::from(bytes_16_to_u128(field0_le, "field0")?);
    let f1 = Block128::from(bytes_16_to_u128(field1_le, "field1")?);
    Ok(parano1d_authorization::fields_address([f0, f1]).to_bech32())
}

/// `parano1d@v2.1.0` wallet port for `MasterSecret` -> `SpendSecret` derivation.
///
/// NOTE: This derivation is NOT part of `parano1d-authorization` in `parano1d-sdk`.
/// It is ported verbatim from:
/// `ignotusnemo/parano1d@848209d5db75137483cb41a94b310ad11463473f:noid_node/src/wallet/keystore.rs:75-93`.
pub mod master {
    use super::*;
    use noid_core::TowerField;
    use noid_poseidon2b::native::compression::Poseidon2bSponge;
    use zeroize::ZeroizeOnDrop;

    /// Upstream `parano1d` `MAX_WALLET_ADDRESSES` is `100_000` (valid indices `0..=99_999`).
    pub const MAX_ADDRESS_INDEX: u32 = 99_999;
    /// Upstream source URL and line range for `MasterSecret::derive_spend_secret`.
    pub const MASTER_DERIVATION_SOURCE: &str =
        "https://github.com/ignotusnemo/parano1d@848209d5db75137483cb41a94b310ad11463473f:noid_node/src/wallet/keystore.rs:75-93";
    /// Domain separator scalar from `noid_node/src/wallet/keystore.rs:88` (`"noid-deri"`).
    const MASTER_DERIVATION_DOMAIN: u128 = 0x6E6F69642D64657269_u128;

    /// Validate that `address_index` is within `0..=MAX_ADDRESS_INDEX` (`0..=99_999`).
    pub fn validate_address_index(index: u32) -> ProverResult<u32> {
        if index > MAX_ADDRESS_INDEX {
            return Err(ProverError::new(
                ProverErrorCode::InvalidIndex,
                format!("address_index {index} out of range (expected 0..={MAX_ADDRESS_INDEX})"),
            ));
        }
        Ok(index)
    }

    /// Zeroizing 32-byte master secret ported from `ignotusnemo/parano1d@848209d5`
    /// `noid_node/src/wallet/keystore.rs:75-93`.
    ///
    /// Deliberately implements neither `Copy`, `Clone`, `Debug`, nor `Serialize`.
    #[derive(Zeroize, ZeroizeOnDrop)]
    pub struct MasterSecret([u8; 32]);

    impl MasterSecret {
        /// Construct a `MasterSecret` from exactly 32 raw bytes.
        pub fn from_bytes(bytes: &[u8]) -> ProverResult<Self> {
            let mut buf =
                secret_bytes_to_array(bytes, ProverErrorCode::InvalidMasterSecret, "master_secret")?;
            let master = Self(*buf);
            buf.zeroize();
            Ok(master)
        }

        /// Construct a `MasterSecret` from a 64-char hex string (for Rust helpers/tests).
        pub fn from_hex(master_hex: &str) -> ProverResult<Self> {
            let mut buf = decode_hex_32_any_case(
                master_hex,
                ProverErrorCode::InvalidMasterSecret,
                "master_secret",
            )?;
            let master = Self(*buf);
            buf.zeroize();
            Ok(master)
        }

        /// Derive the raw 32-byte spending secret for address index `n` (`0..=99_999`).
        ///
        /// Exact port of `ignotusnemo/parano1d@848209d5db75137483cb41a94b310ad11463473f`
        /// `noid_node/src/wallet/keystore.rs:75-93`:
        /// `spend_secret_n = Poseidon2b(master_lo, master_hi, n, 0x6E6F69642D64657269)`
        pub fn derive_spend_secret_bytes(&self, index: u32) -> ProverResult<Zeroizing<[u8; 32]>> {
            let index = validate_address_index(index)?;
            let mut sponge = Poseidon2bSponge::with_iv([Block128::ZERO; 2]);
            let mut lo = Zeroizing::new([0u8; 16]);
            let mut hi = Zeroizing::new([0u8; 16]);
            lo.copy_from_slice(&self.0[..16]);
            hi.copy_from_slice(&self.0[16..]);
            let mut master_fields = Zeroizing::new([
                Block128::from(u128::from_le_bytes(*lo)),
                Block128::from(u128::from_le_bytes(*hi)),
            ]);
            lo.zeroize();
            hi.zeroize();
            sponge.absorb(master_fields[0]);
            sponge.absorb(master_fields[1]);
            master_fields.zeroize();
            sponge.absorb(Block128::from(index as u128));
            sponge.absorb(Block128::from(MASTER_DERIVATION_DOMAIN));
            Ok(Zeroizing::new(sponge.finalize()))
        }

        /// Derive a zeroizing `SpendSecret` for address index `n` (`0..=99_999`).
        pub fn derive_spend_secret(&self, index: u32) -> ProverResult<SpendSecret> {
            let mut digest = self.derive_spend_secret_bytes(index)?;
            let secret = SpendSecret::from_bytes(*digest);
            digest.zeroize();
            Ok(secret)
        }
    }

    /// Derive the raw 32-byte spend secret from raw `MasterSecret` bytes and index.
    /// Kept Rust-side for parity verification; WASM exports never return derived secrets to JS.
    pub fn derive_spend_secret_bytes(
        master_bytes: &[u8],
        index: u32,
    ) -> ProverResult<Zeroizing<[u8; 32]>> {
        let master = MasterSecret::from_bytes(master_bytes)?;
        master.derive_spend_secret_bytes(index)
    }

    /// Derive the canonical `o1...` bech32m address from raw `MasterSecret` bytes and index.
    pub fn derive_address_from_master(master_bytes: &[u8], index: u32) -> ProverResult<String> {
        let master = MasterSecret::from_bytes(master_bytes)?;
        let secret = master.derive_spend_secret(index)?;
        Ok(derive_addr_inner(&secret).to_bech32())
    }
}
