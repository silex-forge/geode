//! Branche d'un bloc et vérification d'un bloc seul (D1, D5).
//!
//! La branche d'un bloc est la suite, niveau par niveau en partant des
//! feuilles, des empreintes **sœurs** de l'empreinte courante dans son
//! nœud (de 0 à 127 par niveau, dans l'ordre, la sienne retirée). Le
//! vérificateur réinsère l'empreinte qu'il a calculée à sa place : il ne
//! fait jamais confiance à une empreinte de la branche pour lui-même. La
//! forme de l'arbre (nombre de niveaux, taille de chaque nœud) se déduit
//! de la longueur seule ; une branche d'une autre longueur est refusée
//! avant tout hachage de nœud.

use alloc::vec::Vec;

use super::parallel::{Sequential, leaves};
use super::{
    ARITY, BLOCK_SIZE, BLOCK_SIZE_U64, CrystalId, EMPTY_ROOT, MerkleError, NODE_PREFIX,
    block_count, hash_leaf, len_u64, next_level,
};
use crate::sha256::{Digest, Sha256};

/// [`ARITY`] en `u64`.
const ARITY_U64: u64 = 128;

/// Profondeur maximale d'un arbre (niveaux de nœuds au-dessus des
/// feuilles) : un contenu de `u64::MAX` octets a 2⁵² blocs, et
/// 128⁸ = 2⁵⁶ ≥ 2⁵².
pub const MAX_DEPTH: u32 = 8;

/// Nombre maximal d'empreintes d'une branche, atteint à `u64::MAX`
/// octets : 7 niveaux de nœuds pleins (127 sœurs chacun) sous une racine
/// de 2⁵² / 128⁷ = 8 enfants (7 sœurs).
pub const MAX_PROOF_LEN: usize = 7 * (ARITY - 1) + 7;

/// Nombre de niveaux de nœuds au-dessus des feuilles d'un contenu de
/// `len` octets (0 pour un contenu vide ou d'un seul bloc).
#[must_use]
pub fn depth(len: u64) -> u32 {
    let mut count = block_count(len);
    let mut levels: u32 = 0;
    while count > 1 {
        count = count.div_ceil(ARITY_U64);
        levels = levels.saturating_add(1);
    }
    levels
}

/// Nombre d'empreintes de la branche du bloc `index` d'un contenu de
/// `len` octets.
///
/// # Errors
/// [`MerkleError::IndexOutOfRange`] si le bloc n'existe pas.
pub fn proof_len(len: u64, index: u64) -> Result<usize, MerkleError> {
    let blocks = check_index(len, index)?;
    let (mut pos, mut count, mut total) = (index, blocks, 0usize);
    while count > 1 {
        let (_, children) = node_shape(pos, count);
        total = total.saturating_add(children.saturating_sub(1));
        pos /= ARITY_U64;
        count = count.div_ceil(ARITY_U64);
    }
    Ok(total)
}

/// Nombre de blocs d'un contenu de `len` octets, si le bloc `index` en
/// fait partie.
fn check_index(len: u64, index: u64) -> Result<u64, MerkleError> {
    let blocks = block_count(len);
    if index < blocks {
        Ok(blocks)
    } else {
        Err(MerkleError::IndexOutOfRange { index, blocks })
    }
}

/// Place de l'empreinte `pos` dans son nœud, au sein d'un niveau de
/// `count` empreintes : (rang dans le nœud, nombre d'enfants du nœud).
/// Les deux valent au plus [`ARITY`].
fn node_shape(pos: u64, count: u64) -> (usize, usize) {
    let offset = pos % ARITY_U64;
    let first = pos.saturating_sub(offset);
    let children = count.saturating_sub(first).min(ARITY_U64);
    (
        usize::try_from(offset).unwrap_or(ARITY),
        usize::try_from(children).unwrap_or(ARITY),
    )
}

/// Longueur exacte du bloc `index` (existant) d'un contenu de `len`
/// octets.
fn expected_block_len(len: u64, index: u64) -> usize {
    let start = index.saturating_mul(BLOCK_SIZE_U64);
    let rest = len.saturating_sub(start).min(BLOCK_SIZE_U64);
    usize::try_from(rest).unwrap_or(BLOCK_SIZE)
}

/// Vérifie le bloc `index` d'un cristal d'identifiant `id` et de longueur
/// `len` contre sa branche, sans allocation et en au plus
/// [`MAX_DEPTH`] + 2 hachages.
///
/// `block` est le bloc exact : 4 096 octets, ou le reste du contenu pour
/// le dernier, jamais complété par l'appelant.
///
/// # Errors
/// - [`MerkleError::IndexOutOfRange`] : le bloc n'existe pas ;
/// - [`MerkleError::BlockLength`] : le bloc n'a pas sa longueur exacte ;
/// - [`MerkleError::ProofLength`] : la branche n'a pas la forme exigée ;
/// - [`MerkleError::Mismatch`] : le tout ne remonte pas à `id`.
pub fn verify_block(
    id: &CrystalId,
    len: u64,
    index: u64,
    block: &[u8],
    proof: &[Digest],
) -> Result<(), MerkleError> {
    let (root, _) = climb(len, index, block, proof)?;
    if CrystalId::from_root(len, &root) == *id {
        Ok(())
    } else {
        Err(MerkleError::Mismatch)
    }
}

/// Remonte du bloc à la racine ; rend la racine calculée et le nombre de
/// nœuds hachés.
fn climb(
    len: u64,
    index: u64,
    block: &[u8],
    proof: &[Digest],
) -> Result<(Digest, u32), MerkleError> {
    let blocks = check_index(len, index)?;
    let expected_block = expected_block_len(len, index);
    if block.len() != expected_block {
        return Err(MerkleError::BlockLength {
            expected: expected_block,
            actual: block.len(),
        });
    }
    let expected = proof_len(len, index)?;
    let wrong_length = MerkleError::ProofLength {
        expected,
        actual: proof.len(),
    };
    if proof.len() != expected {
        return Err(wrong_length);
    }
    let mut hash = hash_leaf(block);
    let (mut rest, mut pos, mut count, mut nodes) = (proof, index, blocks, 0u32);
    while count > 1 {
        let (offset, children) = node_shape(pos, count);
        let (siblings, tail) = rest
            .split_at_checked(children.saturating_sub(1))
            .ok_or(wrong_length)?;
        let (before, after) = siblings.split_at_checked(offset).ok_or(wrong_length)?;
        let mut hasher = Sha256::new();
        hasher.update(&[NODE_PREFIX]);
        before.iter().for_each(|sibling| hasher.update(sibling));
        hasher.update(&hash);
        after.iter().for_each(|sibling| hasher.update(sibling));
        hash = hasher.finalize();
        rest = tail;
        pos /= ARITY_U64;
        count = count.div_ceil(ARITY_U64);
        nodes = nodes.saturating_add(1);
    }
    Ok((hash, nodes))
}

/// Arbre complet d'un contenu, gardé pour produire les branches (outils de
/// l'éditeur, tests). La vérification n'en a pas besoin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleTree {
    /// Longueur du contenu.
    len: u64,
    /// Niveaux, des feuilles (indice 0) à la racine seule ; aucun niveau
    /// pour le contenu vide.
    levels: Vec<Vec<Digest>>,
}

impl MerkleTree {
    /// Construit l'arbre d'un contenu.
    #[must_use]
    pub fn build(content: &[u8]) -> Self {
        let mut levels = Vec::new();
        let mut level = leaves(content, &Sequential);
        while level.len() > 1 {
            let next = next_level(&level);
            levels.push(level);
            level = next;
        }
        if !level.is_empty() {
            levels.push(level);
        }
        Self {
            len: len_u64(content),
            levels,
        }
    }

    /// Longueur du contenu.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Vrai si le contenu est vide.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Racine de l'arbre.
    #[must_use]
    pub fn root(&self) -> Digest {
        self.levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or(EMPTY_ROOT)
    }

    /// Identifiant du cristal.
    #[must_use]
    pub fn id(&self) -> CrystalId {
        CrystalId::from_root(self.len, &self.root())
    }

    /// Branche du bloc `index`.
    ///
    /// # Errors
    /// [`MerkleError::IndexOutOfRange`] si le bloc n'existe pas.
    pub fn proof(&self, index: u64) -> Result<Vec<Digest>, MerkleError> {
        let blocks = check_index(self.len, index)?;
        let out_of_range = MerkleError::IndexOutOfRange { index, blocks };
        let mut pos = usize::try_from(index).map_err(|_| out_of_range)?;
        let mut proof = Vec::with_capacity(proof_len(self.len, index)?);
        let below_root = self.levels.split_last().map_or(&[][..], |(_, rest)| rest);
        for level in below_root {
            let first = pos.saturating_sub(pos % ARITY);
            let end = first.saturating_add(ARITY).min(level.len());
            let before = level.get(first..pos).ok_or(out_of_range)?;
            let after = level.get(pos.saturating_add(1)..end).ok_or(out_of_range)?;
            proof.extend_from_slice(before);
            proof.extend_from_slice(after);
            pos /= ARITY;
        }
        Ok(proof)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::merkle::{leaf, node, root};
    use alloc::vec;

    fn seq(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
    }

    /// Bloc `index` exact d'un contenu.
    fn block(content: &[u8], index: u64) -> &[u8] {
        let start = usize::try_from(index).unwrap() * BLOCK_SIZE;
        &content[start..content.len().min(start + BLOCK_SIZE)]
    }

    #[test]
    fn depth_follows_block_count() {
        assert_eq!(depth(0), 0);
        assert_eq!(depth(1), 0);
        assert_eq!(depth(4096), 0);
        assert_eq!(depth(4097), 1);
        assert_eq!(depth(128 * 4096), 1);
        assert_eq!(depth(128 * 4096 + 1), 2);
        assert_eq!(depth(128 * 128 * 4096), 2);
        assert_eq!(depth(128 * 128 * 4096 + 1), 3);
        assert_eq!(depth(u64::MAX), MAX_DEPTH);
    }

    #[test]
    fn proof_len_follows_shape() {
        assert_eq!(
            proof_len(0, 0),
            Err(MerkleError::IndexOutOfRange {
                index: 0,
                blocks: 0
            })
        );
        assert_eq!(proof_len(4096, 0), Ok(0));
        assert_eq!(
            proof_len(4096, 1),
            Err(MerkleError::IndexOutOfRange {
                index: 1,
                blocks: 1
            })
        );
        assert_eq!(proof_len(4097, 1), Ok(1));
        // 129 blocs : le premier a 127 sœurs puis 1 ; le dernier, seul
        // dans son nœud, 0 puis 1.
        assert_eq!(proof_len(129 * 4096, 0), Ok(128));
        assert_eq!(proof_len(129 * 4096, 128), Ok(1));
        // 128² + 1 blocs : le dernier est seul dans son nœud, son nœud
        // seul au niveau 1, puis une racine de 2 enfants.
        assert_eq!(proof_len((128 * 128 + 1) * 4096, 128 * 128), Ok(1));
        assert_eq!(proof_len((128 * 128 + 1) * 4096, 0), Ok(127 + 127 + 1));
        // La plus longue branche possible tient dans MAX_PROOF_LEN.
        // u64::MAX octets : 2⁵² blocs ; 7 niveaux de nœuds pleins puis une
        // racine de 8 enfants.
        assert_eq!(proof_len(u64::MAX, 0), Ok(7 * 127 + 7));
        assert_eq!(proof_len(u64::MAX, 0), Ok(MAX_PROOF_LEN));
        assert_eq!(MAX_PROOF_LEN, 896);
        assert_eq!(
            proof_len(u64::MAX, block_count(u64::MAX)),
            Err(MerkleError::IndexOutOfRange {
                index: block_count(u64::MAX),
                blocks: block_count(u64::MAX)
            })
        );
    }

    #[test]
    fn empty_tree_has_no_block() {
        let tree = MerkleTree::build(&[]);
        assert!(tree.is_empty());
        assert_eq!(tree.root(), EMPTY_ROOT);
        assert_eq!(tree.id(), CrystalId::of(&[]));
        assert_eq!(
            tree.proof(0),
            Err(MerkleError::IndexOutOfRange {
                index: 0,
                blocks: 0
            })
        );
        assert_eq!(
            verify_block(&tree.id(), 0, 0, &[], &[]),
            Err(MerkleError::IndexOutOfRange {
                index: 0,
                blocks: 0
            })
        );
    }

    #[test]
    fn tree_root_matches_root() {
        for len in [1, 4095, 4096, 4097, 3 * 4096 + 5] {
            let content = seq(len);
            let tree = MerkleTree::build(&content);
            assert!(!tree.is_empty());
            assert_eq!(tree.len(), len as u64);
            assert_eq!(tree.root(), root(&content));
            assert_eq!(tree.id(), CrystalId::of(&content));
        }
    }

    #[test]
    fn single_block_verifies_with_empty_proof() {
        let content = seq(100);
        let id = CrystalId::of(&content);
        let tree = MerkleTree::build(&content);
        assert_eq!(tree.proof(0), Ok(Vec::new()));
        assert_eq!(verify_block(&id, 100, 0, &content, &[]), Ok(()));
        let mut changed = content.clone();
        changed[99] ^= 1;
        assert_eq!(
            verify_block(&id, 100, 0, &changed, &[]),
            Err(MerkleError::Mismatch)
        );
    }

    #[test]
    fn proof_holds_siblings_in_order() {
        let content = seq(3 * 4096);
        let tree = MerkleTree::build(&content);
        let l: Vec<Digest> = (0..3).map(|i| leaf(block(&content, i)).unwrap()).collect();
        assert_eq!(tree.proof(0), Ok(vec![l[1], l[2]]));
        assert_eq!(tree.proof(1), Ok(vec![l[0], l[2]]));
        assert_eq!(tree.proof(2), Ok(vec![l[0], l[1]]));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn every_block_of_two_levels_verifies() {
        let len = 129 * 4096 + 17;
        let content = seq(len);
        let tree = MerkleTree::build(&content);
        let id = tree.id();
        for index in 0..block_count(len as u64) {
            let proof = tree.proof(index).unwrap();
            assert_eq!(proof.len(), proof_len(len as u64, index).unwrap());
            assert_eq!(
                verify_block(&id, len as u64, index, block(&content, index), &proof),
                Ok(()),
                "bloc {index}"
            );
        }
    }

    #[test]
    fn last_block_must_not_be_padded() {
        let content = seq(4096 + 10);
        let tree = MerkleTree::build(&content);
        let mut padded = block(&content, 1).to_vec();
        padded.resize(4096, 0);
        assert_eq!(
            verify_block(&tree.id(), 4106, 1, &padded, &tree.proof(1).unwrap()),
            Err(MerkleError::BlockLength {
                expected: 10,
                actual: 4096
            })
        );
        assert_eq!(
            verify_block(&tree.id(), 4106, 0, &content[..10], &tree.proof(0).unwrap()),
            Err(MerkleError::BlockLength {
                expected: 4096,
                actual: 10
            })
        );
    }

    #[test]
    fn rejects_proof_of_wrong_length() {
        let content = seq(3 * 4096);
        let tree = MerkleTree::build(&content);
        let mut proof = tree.proof(0).unwrap();
        proof.push([0; 32]);
        assert_eq!(
            verify_block(&tree.id(), 3 * 4096, 0, block(&content, 0), &proof),
            Err(MerkleError::ProofLength {
                expected: 2,
                actual: 3
            })
        );
        assert_eq!(
            verify_block(&tree.id(), 3 * 4096, 0, block(&content, 0), &proof[..1]),
            Err(MerkleError::ProofLength {
                expected: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn rejects_changed_index_length_or_sibling() {
        let len = 3 * 4096;
        let content = seq(len);
        let tree = MerkleTree::build(&content);
        let id = tree.id();
        let proof = tree.proof(1).unwrap();
        let b = block(&content, 1);
        assert_eq!(verify_block(&id, len as u64, 1, b, &proof), Ok(()));
        // Autre index : la feuille change de place dans le nœud.
        assert_eq!(
            verify_block(&id, len as u64, 0, b, &proof),
            Err(MerkleError::Mismatch)
        );
        // Autre longueur, même forme : l'identifiant lie la longueur.
        assert_eq!(
            verify_block(&id, len as u64 - 1, 1, b, &proof),
            Err(MerkleError::Mismatch)
        );
        // Autre longueur, autre forme : la branche n'a plus la bonne taille.
        assert_eq!(
            verify_block(&id, len as u64 + 1, 1, b, &proof),
            Err(MerkleError::ProofLength {
                expected: 3,
                actual: 2
            })
        );
        // Sœur modifiée.
        let mut bad = proof.clone();
        bad[1][31] ^= 0x80;
        assert_eq!(
            verify_block(&id, len as u64, 1, b, &bad),
            Err(MerkleError::Mismatch)
        );
        // Sœurs échangées.
        let swapped = vec![proof[1], proof[0]];
        assert_eq!(
            verify_block(&id, len as u64, 1, b, &swapped),
            Err(MerkleError::Mismatch)
        );
    }

    /// Second préimage par confusion feuille / nœud : un identifiant signé
    /// pour une longueur de deux blocs, sur la racine d'un arbre de 129
    /// blocs, ne fait pas accepter les 4 096 octets d'un nœud comme bloc.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn node_bytes_never_verify_as_a_block() {
        let content = seq(129 * 4096);
        let tree = MerkleTree::build(&content);
        let leaves: Vec<Digest> = (0..129)
            .map(|i| leaf(block(&content, i)).unwrap())
            .collect();
        let n0 = node(&leaves[..128]).unwrap();
        let n1 = node(&leaves[128..]).unwrap();
        assert_eq!(node(&[n0, n1]).unwrap(), tree.root());
        let node_bytes: Vec<u8> = leaves[..128].iter().flatten().copied().collect();
        let forged_id = CrystalId::from_root(2 * 4096, &tree.root());
        assert_eq!(
            verify_block(&forged_id, 2 * 4096, 0, &node_bytes, &[n1]),
            Err(MerkleError::Mismatch)
        );
    }

    /// Travail borné : au plus MAX_DEPTH nœuds hachés, même pour la plus
    /// grande longueur.
    #[test]
    fn work_is_bounded_by_max_depth() {
        let len = u64::MAX;
        let index = block_count(len) - 1;
        let proof = vec![[0; 32]; proof_len(len, index).unwrap()];
        let last = vec![0; 4095];
        let (_, nodes) = climb(len, index, &last, &proof).unwrap();
        assert_eq!(nodes, MAX_DEPTH);
        assert_eq!(
            verify_block(&CrystalId([0; 32]), len, index, &last, &proof),
            Err(MerkleError::Mismatch)
        );
        // À la borne + 1, la branche est refusée avant tout hachage.
        let too_long = vec![[0; 32]; MAX_PROOF_LEN + 1];
        assert_eq!(
            verify_block(&CrystalId([0; 32]), len, index, &last, &too_long),
            Err(MerkleError::ProofLength {
                expected: MAX_PROOF_LEN,
                actual: MAX_PROOF_LEN + 1
            })
        );
    }
}
