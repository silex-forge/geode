//! SHA-256, seule fonction de hachage de Géode (D1).
//!
//! Fine enveloppe de la crate auditée `sha2` (la cryptographie n'est
//! jamais écrite dans Géode) : elle isole la dépendance derrière deux
//! fonctions et fixe le type de l'empreinte. L'accélération SHA-NI est
//! choisie par `sha2` à l'exécution quand le processeur l'offre.

use sha2::Digest as _;

/// Longueur d'une empreinte SHA-256, en octets.
pub const DIGEST_LEN: usize = 32;

/// Empreinte SHA-256.
pub type Digest = [u8; DIGEST_LEN];

/// Calcul incrémental d'une empreinte SHA-256.
#[derive(Clone, Default)]
pub struct Sha256(sha2::Sha256);

impl Sha256 {
    /// Nouveau calcul, sans aucun octet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ajoute des octets au message.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Termine le calcul et rend l'empreinte.
    #[must_use]
    pub fn finalize(self) -> Digest {
        self.0.finalize().into()
    }
}

/// Empreinte SHA-256 d'un message entier.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    //! Vecteurs de test de SHA-256 et leurs sources :
    //! - `abc` (un bloc) et le message de 448 bits (deux blocs) : FIPS
    //!   180-2, annexe B.1 et B.2, repris dans « Examples with
    //!   Intermediate Values », `SHA256.pdf` (NIST CSRC,
    //!   <https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values>) ;
    //! - un million de `a` : FIPS 180-2, annexe B.3 ;
    //! - message vide : SHAVS, fichier `SHA256ShortMsg.rsp`, entrée
    //!   `Len = 0` (NIST CAVP,
    //!   <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>) ;
    //! - message de 896 bits : recueil de vecteurs de D. I. Management
    //!   (<https://www.di-mgt.com.au/sha_testvectors.html>), construit sur
    //!   le message d'exemple de SHA-512 de FIPS 180-2.

    use super::*;
    use crate::test_util::hex;

    #[test]
    fn nist_empty_message() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn nist_one_block_abc() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn nist_two_blocks_448_bits() {
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn nist_two_blocks_896_bits() {
        assert_eq!(
            hex(&sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    /// Un million de `a`, fourni par morceaux pour exercer le calcul
    /// incrémental (trop long sous Miri).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn nist_one_million_a_incremental() {
        let chunk = [b'a'; 1000];
        let mut hasher = Sha256::new();
        for _ in 0..1000 {
            hasher.update(&chunk);
        }
        assert_eq!(
            hex(&hasher.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// Toute coupure en trois morceaux (et un morceau vide) d'un message de
    /// 200 octets donne l'empreinte d'un seul tenant (versé depuis la
    /// relecture de G.1).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn every_split_gives_the_same_digest() {
        let message: alloc::vec::Vec<u8> = (0..200u32)
            .map(|i| u8::try_from(i * 13 % 256).unwrap_or(0))
            .collect();
        let whole = sha256(&message);
        for a in 0..=message.len() {
            for b in a..=message.len() {
                let mut hasher = Sha256::new();
                hasher.update(&message[..a]);
                hasher.update(&message[a..b]);
                hasher.update(&[]);
                hasher.update(&message[b..]);
                assert_eq!(hasher.finalize(), whole, "{a} {b}");
            }
        }
    }
}
