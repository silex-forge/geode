//! Clés et signatures hybrides (D16) : Ed25519 **et** SLH-DSA-SHA2-128s,
//! une signature n'étant valide que si les deux le sont.
//!
//! - Clé publique : schéma `u8` ‖ Ed25519 (32 octets) ‖ SLH-DSA (32
//!   octets, schéma hybride seulement). Son identifiant est l'empreinte
//!   SHA-256 de cet encodage, précédée du domaine `geode/v1/key` : il est
//!   recalculé, jamais lu.
//! - Signature : identifiant de clé (32) ‖ Ed25519 (64) ‖ moitié
//!   post-quantique préfixée de sa longueur (exactement
//!   [`SLH_DSA_SIGNATURE_LEN`] octets pour une clé hybride, vide pour une
//!   clé provisoire).
//! - Message signé : domaine `geode/v1/<rôle>` (chaîne préfixée) ‖
//!   SHA-256 du corps de la métadonnée. Une signature de `snapshot` ne
//!   vaut donc rien comme signature de `timestamp`.
//!
//! Q1 (tranchée à G.3) : aucune implantation de SLH-DSA auditée n'existe ;
//! le trait [`PostQuantum`] porte la moitié post-quantique, aucune
//! implantation n'est livrée ([`Unavailable`] refuse tout), et
//! [`Scheme::Ed25519Provisional`] est l'écart provisoire, à retirer avant
//! 1.0.

use alloc::vec::Vec;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use geode_format::canon::{self, Reader, Writer};
use geode_format::sha256::{Digest, Sha256, sha256};

use crate::error::{Error, List};

/// Longueur d'une clé publique Ed25519.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Longueur d'une signature Ed25519.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Longueur d'une clé publique SLH-DSA-SHA2-128s (FIPS 205, table 2).
pub const SLH_DSA_PUBLIC_LEN: usize = 32;
/// Longueur d'une signature SLH-DSA-SHA2-128s (FIPS 205, table 2).
pub const SLH_DSA_SIGNATURE_LEN: usize = 7_856;
/// Domaine de l'identifiant d'une clé.
const KEY_ID_DOMAIN: &[u8] = b"geode/v1/key";
/// Préfixe du domaine d'une signature de rôle.
pub const SIGNATURE_DOMAIN: &str = "geode/v1/";

/// Schéma d'une clé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Ed25519 et SLH-DSA-SHA2-128s, les deux exigés (D16).
    Hybrid,
    /// Ed25519 seul : écart provisoire de Q1, à retirer avant 1.0.
    Ed25519Provisional,
}

impl Scheme {
    /// Valeur encodée.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Hybrid => 1,
            Self::Ed25519Provisional => 2,
        }
    }
}

/// Identifiant d'une clé : SHA-256 de son encodage, avec domaine.
pub type KeyId = Digest;

/// Clé publique, validée à la lecture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// Moitié Ed25519 (point valide, d'ordre non faible).
    ed25519: [u8; ED25519_PUBLIC_LEN],
    /// Moitié SLH-DSA, présente si et seulement si la clé est hybride.
    post_quantum: Option<[u8; SLH_DSA_PUBLIC_LEN]>,
    /// Identifiant, calculé à la construction.
    id: KeyId,
}

/// Refuse un point Ed25519 invalide, d'ordre faible, à composante de
/// torsion, ou qui n'est pas sous son encodage canonique.
///
/// Relecture de G.3 (I-1, M-1) : `verify_strict` équation sans cofacteur
/// et `is_weak` (petit ordre seul) laissaient passer `A + T` (T de
/// torsion), qu'un détenteur du secret de `A` sait signer une fois sur
/// huit : un secret comptait pour deux dans un seuil. Seuls les points du
/// sous-groupe d'ordre premier, sous l'encodage `compress(decompress(b)) ==
/// b`, sont admis ; un point a alors un seul encodage, et une clé un seul
/// identifiant.
fn ed25519_key(bytes: &[u8; ED25519_PUBLIC_LEN]) -> Result<VerifyingKey, Error> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?;
    let point = key.to_edwards();
    if key.is_weak() || !point.is_torsion_free() || point.compress().to_bytes() != *bytes {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

impl PublicKey {
    /// Clé de moitiés `ed25519` et `post_quantum` (hybride si présente).
    ///
    /// # Errors
    /// [`Error::InvalidKey`] si la moitié Ed25519 n'est pas un point
    /// valide d'ordre non faible.
    pub fn new(
        ed25519: [u8; ED25519_PUBLIC_LEN],
        post_quantum: Option<[u8; SLH_DSA_PUBLIC_LEN]>,
    ) -> Result<Self, Error> {
        ed25519_key(&ed25519)?;
        let mut key = Self {
            ed25519,
            post_quantum,
            id: [0; 32],
        };
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_DOMAIN);
        hasher.update(&key.encode());
        key.id = hasher.finalize();
        Ok(key)
    }

    /// Schéma de la clé.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        match self.post_quantum {
            Some(_) => Scheme::Hybrid,
            None => Scheme::Ed25519Provisional,
        }
    }

    /// Identifiant de la clé.
    #[must_use]
    pub const fn id(&self) -> &KeyId {
        &self.id
    }

    /// Moitié Ed25519.
    #[must_use]
    pub const fn ed25519(&self) -> &[u8; ED25519_PUBLIC_LEN] {
        &self.ed25519
    }

    /// Moitié SLH-DSA, pour une clé hybride.
    #[must_use]
    pub const fn post_quantum(&self) -> Option<&[u8; SLH_DSA_PUBLIC_LEN]> {
        self.post_quantum.as_ref()
    }

    /// Vrai si `self` et `other` partagent une moitié (même Ed25519, ou
    /// même SLH-DSA) : ce sont alors, pour un seuil, le même signataire.
    #[must_use]
    pub fn shares_half(&self, other: &Self) -> bool {
        self.ed25519 == other.ed25519
            || matches!((&self.post_quantum, &other.post_quantum), (Some(a), Some(b)) if a == b)
    }

    /// Encodage de la clé (champs, sans préfixe).
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + ED25519_PUBLIC_LEN + SLH_DSA_PUBLIC_LEN);
        out.push(self.scheme().code());
        out.extend_from_slice(&self.ed25519);
        if let Some(pq) = &self.post_quantum {
            out.extend_from_slice(pq);
        }
        out
    }

    /// Écrit la clé.
    ///
    /// # Errors
    /// Ceux de l'écrivain canonique.
    pub fn write(&self, w: &mut Writer) -> canon::Result<()> {
        w.fixed(&self.encode())
    }

    /// Lit et valide une clé.
    ///
    /// # Errors
    /// [`Error::UnsupportedScheme`], [`Error::InvalidKey`], refus de
    /// l'encodage canonique.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let code = r.u8()?;
        let ed25519 = r.fixed::<ED25519_PUBLIC_LEN>()?;
        let post_quantum = if code == Scheme::Hybrid.code() {
            Some(r.fixed::<SLH_DSA_PUBLIC_LEN>()?)
        } else if code == Scheme::Ed25519Provisional.code() {
            None
        } else {
            return Err(Error::UnsupportedScheme { found: code });
        };
        Self::new(ed25519, post_quantum)
    }
}

/// Signature d'une métadonnée par une clé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Identifiant de la clé qui signe.
    pub key: KeyId,
    /// Moitié Ed25519.
    pub ed25519: [u8; ED25519_SIGNATURE_LEN],
    /// Moitié post-quantique : [`SLH_DSA_SIGNATURE_LEN`] octets ou vide.
    pub post_quantum: Vec<u8>,
}

impl Signature {
    /// Écrit la signature.
    ///
    /// # Errors
    /// Ceux de l'écrivain canonique.
    pub fn write(&self, w: &mut Writer) -> canon::Result<()> {
        w.fixed(&self.key)?;
        w.fixed(&self.ed25519)?;
        w.bytes(&self.post_quantum)
    }

    /// Lit une signature ; la moitié post-quantique est vide ou de la
    /// longueur de SLH-DSA-SHA2-128s.
    ///
    /// # Errors
    /// [`Error::SignatureLength`], refus de l'encodage canonique.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let key = r.fixed::<32>()?;
        let ed25519 = r.fixed::<ED25519_SIGNATURE_LEN>()?;
        let post_quantum = r.bytes()?;
        if !post_quantum.is_empty() && post_quantum.len() != SLH_DSA_SIGNATURE_LEN {
            return Err(Error::SignatureLength {
                found: post_quantum.len() as u64,
            });
        }
        Ok(Self {
            key,
            ed25519,
            post_quantum: post_quantum.to_vec(),
        })
    }
}

/// Vérificateur de la moitié post-quantique (SLH-DSA-SHA2-128s).
pub trait PostQuantum {
    /// Vrai si `signature` est une signature valide de `message` par
    /// `public`.
    fn verify(&self, public: &[u8; SLH_DSA_PUBLIC_LEN], message: &[u8], signature: &[u8]) -> bool;

    /// Vrai si toute clé doit être hybride : une clé provisoire (Ed25519
    /// seul) ne vérifie alors jamais (relecture de G.3, S-5). Faux par
    /// défaut tant qu'aucune implantation n'existe (Q1).
    fn requires_hybrid(&self) -> bool {
        false
    }
}

/// Aucune implantation post-quantique (Q1) : refuse toute signature
/// hybride. Échec fermé, jamais ouvert.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unavailable;

impl PostQuantum for Unavailable {
    fn verify(&self, _: &[u8; SLH_DSA_PUBLIC_LEN], _: &[u8], _: &[u8]) -> bool {
        false
    }
}

/// Message signé pour le rôle de domaine `role` (`root`, `targets`,
/// `publisher/<nom>`…) et le corps `body`.
///
/// # Errors
/// Ceux de l'écrivain canonique (domaine trop long).
pub fn message(role: &str, body: &[u8]) -> canon::Result<Vec<u8>> {
    canon::encode(|w| {
        let mut domain = alloc::string::String::from(SIGNATURE_DOMAIN);
        domain.push_str(role);
        w.str(&domain)?;
        w.fixed(&sha256(body))
    })
}

/// Refuse deux clés qui partagent une moitié (relecture de G.3, I-1 et
/// S-5 ; D17 : une clé ne sert qu'à un rôle, et compte une fois). Les
/// encodages étant canoniques, l'égalité d'octets est celle des points.
///
/// # Errors
/// [`Error::KeyReused`].
pub fn check_distinct<'a>(keys: impl Iterator<Item = &'a PublicKey>) -> Result<(), Error> {
    let mut halves: Vec<&[u8; 32]> = Vec::new();
    for key in keys {
        halves.push(&key.ed25519);
        if let Some(pq) = &key.post_quantum {
            halves.push(pq);
        }
    }
    let total = halves.len();
    halves.sort_unstable();
    halves.dedup();
    if halves.len() == total {
        Ok(())
    } else {
        Err(Error::KeyReused)
    }
}

/// Vrai si `signature` est valide pour `key` sur `message` : les deux
/// moitiés de la paire sont vérifiées, et les deux doivent l'être. Une clé
/// provisoire ne vérifie pas si `post_quantum` exige l'hybride.
#[must_use]
pub fn verify(
    key: &PublicKey,
    message: &[u8],
    signature: &Signature,
    post_quantum: &dyn PostQuantum,
) -> bool {
    if signature.key != key.id || (key.post_quantum.is_none() && post_quantum.requires_hybrid()) {
        return false;
    }
    let classical = ed25519_key(&key.ed25519).is_ok_and(|vk| {
        vk.verify_strict(message, &EdSignature::from_bytes(&signature.ed25519))
            .is_ok()
    });
    let quantum = match &key.post_quantum {
        Some(pq) => {
            signature.post_quantum.len() == SLH_DSA_SIGNATURE_LEN
                && post_quantum.verify(pq, message, &signature.post_quantum)
        }
        None => signature.post_quantum.is_empty(),
    };
    classical && quantum
}

/// Clés et seuil d'un rôle : clés triées par identifiant, sans doublon,
/// 1 ≤ seuil ≤ nombre de clés ≤ [`MAX_ROLE_KEYS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleKeys {
    /// Seuil.
    threshold: u8,
    /// Clés, triées par identifiant.
    keys: Vec<PublicKey>,
}

/// Nombre maximal de clés d'un rôle.
pub const MAX_ROLE_KEYS: usize = 16;
/// Nombre maximal de signatures d'une métadonnée autre que `root`.
pub const MAX_SIGNATURES: usize = 16;
/// Nombre maximal de signatures d'une `root` (relecture G.3, M-4) : une
/// rotation de 16 clés vers 16 autres exige deux seuils, jusqu'à 2 × 16.
pub const MAX_ROOT_SIGNATURES: usize = 2 * MAX_ROLE_KEYS;

/// Nombre maximal de signatures d'une métadonnée du rôle `role`.
#[must_use]
pub const fn max_signatures(role: crate::error::RoleKind) -> usize {
    match role {
        crate::error::RoleKind::Root => MAX_ROOT_SIGNATURES,
        _ => MAX_SIGNATURES,
    }
}

impl RoleKeys {
    /// Rôle de seuil `threshold` sur `keys` (triées ici).
    ///
    /// # Errors
    /// [`Error::TooMany`], [`Error::NotSorted`] (doublon),
    /// [`Error::BadThreshold`].
    pub fn new(threshold: u8, mut keys: Vec<PublicKey>) -> Result<Self, Error> {
        keys.sort_by_key(|k| k.id);
        Self::checked(threshold, keys)
    }

    /// Vérifie les règles sur des clés déjà dans l'ordre lu.
    fn checked(threshold: u8, keys: Vec<PublicKey>) -> Result<Self, Error> {
        if keys.len() > MAX_ROLE_KEYS {
            return Err(Error::TooMany {
                list: List::RoleKeys,
                found: keys.len() as u64,
            });
        }
        if !keys
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a.id < b.id))
        {
            return Err(Error::NotSorted {
                list: List::RoleKeys,
            });
        }
        if threshold == 0 || usize::from(threshold) > keys.len() {
            return Err(Error::BadThreshold);
        }
        check_distinct(keys.iter())?;
        Ok(Self { threshold, keys })
    }

    /// Seuil.
    #[must_use]
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Clés, triées par identifiant.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// Vrai si les clés de `self` et `other` sont les mêmes.
    #[must_use]
    pub fn same_keys(&self, other: &Self) -> bool {
        self.keys == other.keys
    }

    /// Écrit le rôle : seuil `u8`, compte `u8`, clés.
    ///
    /// # Errors
    /// Ceux de l'écrivain canonique.
    pub fn write(&self, w: &mut Writer) -> canon::Result<()> {
        w.u8(self.threshold)?;
        w.u8(u8::try_from(self.keys.len()).unwrap_or(u8::MAX))?;
        self.keys.iter().try_for_each(|key| key.write(w))
    }

    /// Lit un rôle ; le compte est borné avant toute lecture de clé.
    ///
    /// # Errors
    /// Ceux de [`RoleKeys::new`] et de [`PublicKey::read`].
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let threshold = r.u8()?;
        let count = r.u8()?;
        if usize::from(count) > MAX_ROLE_KEYS {
            return Err(Error::TooMany {
                list: List::RoleKeys,
                found: u64::from(count),
            });
        }
        let keys = (0..count)
            .map(|_| PublicKey::read(r))
            .collect::<Result<Vec<_>, _>>()?;
        Self::checked(threshold, keys)
    }

    /// Nombre de signatures valides de clés de ce rôle sur `message`, une
    /// clé comptant au plus une fois même si elle signe deux fois ; les
    /// signatures de clés inconnues sont ignorées (TUF \[S1\] 5.4).
    #[must_use]
    pub fn count_valid(
        &self,
        message: &[u8],
        signatures: &[Signature],
        post_quantum: &dyn PostQuantum,
    ) -> u8 {
        let mut counted = [false; MAX_ROLE_KEYS];
        for signature in signatures {
            let Some(index) = self.keys.iter().position(|key| key.id == signature.key) else {
                continue;
            };
            if let (Some(key), Some(seen)) = (self.keys.get(index), counted.get_mut(index))
                && !*seen
                && verify(key, message, signature, post_quantum)
            {
                *seen = true;
            }
        }
        let valid = counted.iter().filter(|seen| **seen).count();
        u8::try_from(valid).unwrap_or(u8::MAX)
    }
}

#[cfg(test)]
mod tests;
