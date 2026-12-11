//! Identifiant d'un cristal calculé en flux (constat M-7) : le contenu
//! arrive par morceaux de taille quelconque, jamais en entier en mémoire.
//!
//! Mémoire bornée et indépendante de la longueur : un bloc partiel et, par
//! niveau, au plus [`ARITY`] empreintes en attente de leur nœud, soit
//! 4 096 + ([`MAX_DEPTH`](super::MAX_DEPTH) + 1) × 128 × 32 octets au plus (40 Kio). Un nœud
//! plein n'est haché qu'à l'arrivée de l'empreinte suivante de son niveau :
//! jusque-là, on ne sait pas s'il est le dernier. À la fin, chaque niveau
//! est replié dans le suivant jusqu'à une seule empreinte, exactement comme
//! l'arbre construit d'un seul tenant.

use alloc::vec::Vec;

use super::{
    ARITY, BLOCK_SIZE, CrystalId, EMPTY_ROOT, MAX_DEPTH, MerkleError, hash_leaf, hash_node,
};
use crate::sha256::Digest;

/// Indice du plus haut niveau de `pending` (MAX_DEPTH, sans perte).
const MAX_LEVEL: usize = MAX_DEPTH as usize;

/// Calcul en flux de l'identifiant d'un cristal.
#[derive(Clone, Debug)]
pub struct IdBuilder {
    /// Longueur reçue.
    len: u64,
    /// Bloc en cours de remplissage (moins de [`BLOCK_SIZE`] octets).
    block: Vec<u8>,
    /// Empreintes en attente, par niveau (0 : feuilles) ; au plus
    /// [`ARITY`] chacun.
    pending: Vec<Vec<Digest>>,
}

impl Default for IdBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl IdBuilder {
    /// Calcul vide.
    #[must_use]
    pub fn new() -> Self {
        Self {
            len: 0,
            block: Vec::with_capacity(BLOCK_SIZE),
            pending: Vec::new(),
        }
    }

    /// Octets reçus jusqu'ici.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Vrai si rien n'a été reçu.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ajoute la suite du contenu.
    ///
    /// # Errors
    /// [`MerkleError::ContentTooLong`] si la longueur totale dépasse
    /// `u64::MAX` (rien n'est alors ajouté).
    pub fn update(&mut self, mut bytes: &[u8]) -> Result<(), MerkleError> {
        let added = u64::try_from(bytes.len()).map_err(|_| MerkleError::ContentTooLong)?;
        self.len = self
            .len
            .checked_add(added)
            .ok_or(MerkleError::ContentTooLong)?;
        while !bytes.is_empty() {
            let room = BLOCK_SIZE.saturating_sub(self.block.len());
            let (now, rest) = bytes.split_at(room.min(bytes.len()));
            if self.block.is_empty() && now.len() == BLOCK_SIZE {
                // Bloc entier : haché sans copie.
                self.push(0, hash_leaf(now));
            } else {
                self.block.extend_from_slice(now);
                if self.block.len() == BLOCK_SIZE {
                    let leaf = hash_leaf(&self.block);
                    self.block.clear();
                    self.push(0, leaf);
                }
            }
            bytes = rest;
        }
        Ok(())
    }

    /// Place `digest` au niveau `level`, après avoir replié dans le niveau
    /// supérieur un nœud plein qui ne peut plus grandir.
    ///
    /// Chaque tour monte d'un niveau ; un repli au niveau `n` suppose
    /// 128ⁿ⁺¹ blocs déjà reçus, donc au plus [`MAX_DEPTH`](super::MAX_DEPTH) + 1 tours pour
    /// une longueur `u64`.
    fn push(&mut self, mut level: usize, mut digest: Digest) {
        // Tours bornés d'avance (MAX_DEPTH + 1) : une condition fausse ne
        // peut pas faire grandir `pending` sans fin.
        for _ in 0..=MAX_DEPTH {
            if self.pending.len() == level {
                self.pending.push(Vec::with_capacity(ARITY));
            }
            let Some(slot) = self.pending.get_mut(level) else {
                return;
            };
            if slot.len() < ARITY {
                slot.push(digest);
                return;
            }
            let full = hash_node(slot);
            slot.clear();
            slot.push(digest);
            digest = full;
            level = level.saturating_add(1);
        }
    }

    /// Termine le calcul et rend l'identifiant du cristal (jamais sa racine
    /// seule, qui ne lie pas la longueur : constat M-6).
    #[must_use]
    pub fn finish(mut self) -> CrystalId {
        if !self.block.is_empty() {
            let leaf = hash_leaf(&self.block);
            self.block.clear();
            self.push(0, leaf);
        }
        let mut root = EMPTY_ROOT;
        // Au plus MAX_DEPTH + 1 niveaux : tours bornés d'avance.
        for level in 0..=MAX_LEVEL {
            let Some(current) = self.pending.get(level) else {
                break;
            };
            // Aucun niveau n'est jamais vide (un repli remet aussitôt une
            // empreinte) : le niveau du haut est le dernier.
            let top = level.saturating_add(1) == self.pending.len();
            if let ([single], true) = (current.as_slice(), top) {
                root = *single;
                break;
            }
            let digest = hash_node(current);
            self.push(level.saturating_add(1), digest);
        }
        CrystalId::from_root(self.len, &root)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::merkle::MAX_DEPTH;

    fn seq(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
    }

    fn streamed(content: &[u8], chunk: usize) -> CrystalId {
        let mut builder = IdBuilder::new();
        for part in content.chunks(chunk.max(1)) {
            builder.update(part).unwrap();
        }
        builder.update(&[]).unwrap();
        assert_eq!(builder.len(), content.len() as u64);
        builder.finish()
    }

    #[test]
    fn matches_whole_content_at_shape_boundaries() {
        let lens: &[usize] = if cfg!(miri) {
            &[0, 1, 4095, 4096, 4097, 2 * 4096 + 3]
        } else {
            &[
                0,
                1,
                4095,
                4096,
                4097,
                8192,
                127 * 4096 + 1,
                128 * 4096,
                128 * 4096 + 1,
                129 * 4096,
                256 * 4096 + 7,
            ]
        };
        for &len in lens {
            let content = seq(len);
            let expected = CrystalId::of(&content);
            for chunk in [1, 7, 4095, 4096, 4097, 100_000] {
                if cfg!(miri) && chunk == 1 && len > 4097 {
                    continue;
                }
                assert_eq!(streamed(&content, chunk), expected, "{len} par {chunk}");
            }
        }
    }

    /// Profondeur 3 (128² + 1 blocs), en morceaux irréguliers.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn matches_at_depth_three() {
        let content = seq((ARITY * ARITY + 1) * BLOCK_SIZE + 9);
        assert_eq!(streamed(&content, 65_537), CrystalId::of(&content));
    }

    #[test]
    fn empty_and_default() {
        assert!(IdBuilder::default().is_empty());
        assert_eq!(IdBuilder::new().finish(), CrystalId::of(&[]));
        let mut one = IdBuilder::new();
        one.update(b"a").unwrap();
        assert!(!one.is_empty());
    }

    /// Mémoire bornée : jamais plus de MAX_DEPTH + 1 niveaux de ARITY
    /// empreintes,
    /// ni plus d'un bloc partiel, quelle que soit la longueur.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn memory_is_bounded() {
        let mut builder = IdBuilder::new();
        let chunk = seq(3 * 4096 + 11);
        for _ in 0..2_000 {
            builder.update(&chunk).unwrap();
            assert!(builder.pending.len() <= MAX_DEPTH as usize + 1);
            assert!(builder.pending.iter().all(|level| !level.is_empty()));
            assert!(builder.pending.iter().all(|level| level.len() <= ARITY));
            assert!(builder.block.len() < BLOCK_SIZE);
            assert!(builder.block.capacity() <= BLOCK_SIZE);
        }
        assert_eq!(builder.pending.len(), 2);
    }

    #[test]
    fn length_overflow_is_refused() {
        let mut builder = IdBuilder::new();
        builder.len = u64::MAX - 1;
        assert_eq!(builder.update(b"ab"), Err(MerkleError::ContentTooLong));
        assert_eq!(builder.len(), u64::MAX - 1);
        assert_eq!(builder.update(b"a"), Ok(()));
        assert_eq!(builder.len(), u64::MAX);
    }
}
