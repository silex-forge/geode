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
//!
//! Niveaux : 0 pour les feuilles, [`depth`] pour la racine. Une branche
//! « entre » deux niveaux est la partie de la branche complète qui va du
//! niveau de départ jusque sous le niveau d'arrivée : c'est ce qu'il faut
//! pour vérifier un bloc ou un nœud sous un [`TrustedNode`] mis en cache.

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
    // Au plus MAX_DEPTH tours (128⁸ ≥ 2⁵² blocs) : nombre de tours borné.
    for _ in 0..MAX_DEPTH {
        if count <= 1 {
            break;
        }
        count = count.div_ceil(ARITY_U64);
        levels = levels.saturating_add(1);
    }
    levels
}

/// Nombre d'empreintes du niveau `level` d'un contenu de `len` octets (au
/// plus [`MAX_DEPTH`] divisions).
fn level_count(len: u64, level: u32) -> u64 {
    let mut count = block_count(len);
    for _ in 0..level.min(MAX_DEPTH) {
        count = count.div_ceil(ARITY_U64);
    }
    count
}

/// Nombre d'empreintes de la branche du bloc `index` d'un contenu de
/// `len` octets.
///
/// # Errors
/// [`MerkleError::IndexOutOfRange`] si le bloc n'existe pas.
pub fn proof_len(len: u64, index: u64) -> Result<usize, MerkleError> {
    proof_len_between(len, 0, index, depth(len))
}

/// Nombre d'empreintes de la branche de l'empreinte `index` du niveau
/// `level`, jusque sous le niveau `top`.
///
/// # Errors
/// [`MerkleError::LevelOutOfRange`] si `level > top` ou `top` dépasse la
/// hauteur de l'arbre ; [`MerkleError::IndexOutOfRange`] si l'empreinte
/// n'existe pas.
pub fn proof_len_between(len: u64, level: u32, index: u64, top: u32) -> Result<usize, MerkleError> {
    let count = check_node(len, level, index, top)?;
    let (mut pos, mut count, mut total) = (index, count, 0usize);
    for _ in level..top {
        let (_, children) = node_shape(pos, count);
        total = total.saturating_add(children.saturating_sub(1));
        pos /= ARITY_U64;
        count = count.div_ceil(ARITY_U64);
    }
    Ok(total)
}

/// Vérifie qu'une empreinte `(level, index)` existe et que `level ≤ top ≤
/// depth(len)` ; rend le nombre d'empreintes du niveau.
fn check_node(len: u64, level: u32, index: u64, top: u32) -> Result<u64, MerkleError> {
    let height = depth(len);
    if level > top || top > height {
        return Err(MerkleError::LevelOutOfRange {
            level,
            top: top.min(height),
        });
    }
    let count = level_count(len, level);
    if index < count {
        Ok(count)
    } else {
        Err(MerkleError::IndexOutOfRange {
            index,
            blocks: count,
        })
    }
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

/// Empreinte de la feuille du bloc `index`, après avoir vérifié qu'il
/// existe et qu'il a sa longueur exacte.
fn checked_leaf(len: u64, index: u64, block: &[u8]) -> Result<Digest, MerkleError> {
    check_index(len, index)?;
    let expected = expected_block_len(len, index);
    if block.len() != expected {
        return Err(MerkleError::BlockLength {
            expected,
            actual: block.len(),
        });
    }
    Ok(hash_leaf(block))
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
    let leaf = checked_leaf(len, index, block)?;
    climb_between(len, 0, index, leaf, proof, depth(len))
}

/// Remonte de l'empreinte `hash`, à la place `index` du niveau `level`,
/// jusqu'au niveau `top` ; rend l'empreinte calculée à ce niveau et le
/// nombre de nœuds hachés. La branche doit avoir exactement la forme que
/// la longueur impose, vérifiée avant tout hachage.
fn climb_between(
    len: u64,
    level: u32,
    index: u64,
    mut hash: Digest,
    proof: &[Digest],
    top: u32,
) -> Result<(Digest, u32), MerkleError> {
    let count = check_node(len, level, index, top)?;
    let expected = proof_len_between(len, level, index, top)?;
    let wrong_length = MerkleError::ProofLength {
        expected,
        actual: proof.len(),
    };
    if proof.len() != expected {
        return Err(wrong_length);
    }
    let (mut rest, mut pos, mut count, mut nodes) = (proof, index, count, 0u32);
    for _ in level..top {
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

/// Nœud d'un cristal dont l'empreinte est **établie** : la racine, liée à
/// l'identifiant et à la longueur, ou un nœud vérifié sous un nœud établi.
/// Il ne se construit que par vérification ; un lecteur le garde en cache
/// (D5) pour vérifier ensuite les blocs de son sous-arbre avec une branche
/// plus courte, et moins de hachages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedNode {
    /// Cristal auquel le nœud appartient.
    id: CrystalId,
    /// Longueur du cristal (fixe la forme de l'arbre).
    len: u64,
    /// Niveau (0 : feuilles).
    level: u32,
    /// Place dans son niveau.
    index: u64,
    /// Empreinte établie.
    digest: Digest,
}

impl TrustedNode {
    /// Établit la racine `root` d'un cristal contre son identifiant et sa
    /// longueur.
    ///
    /// # Errors
    /// [`MerkleError::Mismatch`] si `root` et `len` ne donnent pas `id`.
    pub fn root(id: &CrystalId, len: u64, root: &Digest) -> Result<Self, MerkleError> {
        if CrystalId::from_root(len, root) != *id {
            return Err(MerkleError::Mismatch);
        }
        Ok(Self {
            id: *id,
            len,
            level: depth(len),
            index: 0,
            digest: *root,
        })
    }

    /// Identifiant du cristal.
    #[must_use]
    pub fn id(&self) -> CrystalId {
        self.id
    }

    /// Longueur du cristal.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Vrai si le cristal est vide.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Niveau du nœud (0 : feuilles).
    #[must_use]
    pub fn level(&self) -> u32 {
        self.level
    }

    /// Place du nœud dans son niveau.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.index
    }

    /// Vrai si l'empreinte `index` du niveau `level` est dans le sous-arbre
    /// de ce nœud (au plus [`MAX_DEPTH`] divisions).
    fn covers(&self, level: u32, index: u64) -> bool {
        let mut pos = index;
        for _ in level..self.level {
            pos /= ARITY_U64;
        }
        pos == self.index
    }

    /// Vérifie `hash` à la place `(level, index)` sous ce nœud.
    fn check_below(
        &self,
        level: u32,
        index: u64,
        hash: Digest,
        proof: &[Digest],
    ) -> Result<(), MerkleError> {
        if level >= self.level {
            return Err(MerkleError::LevelOutOfRange {
                level,
                top: self.level,
            });
        }
        check_node(self.len, level, index, self.level)?;
        if !self.covers(level, index) {
            return Err(MerkleError::NotUnderAnchor);
        }
        let (top, _) = climb_between(self.len, level, index, hash, proof, self.level)?;
        if top == self.digest {
            Ok(())
        } else {
            Err(MerkleError::Mismatch)
        }
    }
}

/// Établit le nœud `(level, index)` d'empreinte `digest` sous le nœud
/// établi `anchor`, par la branche qui va de `level` jusque sous
/// `anchor` (sans allocation, au plus [`MAX_DEPTH`] hachages).
///
/// # Errors
/// - [`MerkleError::LevelOutOfRange`] : `level` n'est pas strictement sous
///   `anchor` ;
/// - [`MerkleError::IndexOutOfRange`] : le nœud n'existe pas ;
/// - [`MerkleError::NotUnderAnchor`] : il n'est pas dans le sous-arbre ;
/// - [`MerkleError::ProofLength`], [`MerkleError::Mismatch`].
pub fn verify_node(
    anchor: &TrustedNode,
    level: u32,
    index: u64,
    digest: &Digest,
    proof: &[Digest],
) -> Result<TrustedNode, MerkleError> {
    anchor.check_below(level, index, *digest, proof)?;
    Ok(TrustedNode {
        level,
        index,
        digest: *digest,
        ..*anchor
    })
}

/// Vérifie le bloc `index` sous le nœud établi `anchor`, par la branche
/// qui va des feuilles jusque sous `anchor` : un bloc dont le nœud parent
/// est en cache coûte deux hachages et une branche de 127 empreintes au
/// plus, au lieu de [`MAX_DEPTH`] + 2 hachages.
///
/// # Errors
/// Ceux de [`verify_block`] et de [`verify_node`] ; un `anchor` de niveau
/// 0 (cristal d'un seul bloc) compare la feuille à son empreinte.
pub fn verify_block_under(
    anchor: &TrustedNode,
    index: u64,
    block: &[u8],
    proof: &[Digest],
) -> Result<(), MerkleError> {
    let leaf = checked_leaf(anchor.len, index, block)?;
    if anchor.level == 0 {
        if !proof.is_empty() {
            return Err(MerkleError::ProofLength {
                expected: 0,
                actual: proof.len(),
            });
        }
        return if leaf == anchor.digest {
            Ok(())
        } else {
            Err(MerkleError::Mismatch)
        };
    }
    anchor.check_below(0, index, leaf, proof)
}

/// Arbre complet d'un contenu, gardé pour produire les branches (outils de
/// l'éditeur, magasin, tests). La vérification n'en a pas besoin.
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
        // Au plus MAX_DEPTH niveaux de nœuds : nombre de tours borné.
        for _ in 0..MAX_DEPTH {
            if level.len() <= 1 {
                break;
            }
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

    /// Racine de l'arbre, **sans** la longueur : elle ne désigne pas le
    /// contenu (deux contenus qui ne diffèrent que par des zéros finaux ont
    /// la même). Seul usage prévu : l'établir par [`TrustedNode::root`].
    #[must_use]
    pub fn unbound_root(&self) -> Digest {
        self.levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or(EMPTY_ROOT)
    }

    /// Identifiant du cristal.
    #[must_use]
    pub fn id(&self) -> CrystalId {
        CrystalId::from_root(self.len, &self.unbound_root())
    }

    /// Empreinte `index` du niveau `level` (0 : feuilles), si elle existe.
    #[must_use]
    pub fn digest(&self, level: u32, index: u64) -> Option<Digest> {
        let level = self.levels.get(usize::try_from(level).ok()?)?;
        level.get(usize::try_from(index).ok()?).copied()
    }

    /// Branche du bloc `index`.
    ///
    /// # Errors
    /// [`MerkleError::IndexOutOfRange`] si le bloc n'existe pas.
    pub fn proof(&self, index: u64) -> Result<Vec<Digest>, MerkleError> {
        self.proof_between(0, index, depth(self.len))
    }

    /// Branche de l'empreinte `index` du niveau `level`, jusque sous le
    /// niveau `top`.
    ///
    /// # Errors
    /// Ceux de [`proof_len_between`].
    pub fn proof_between(
        &self,
        level: u32,
        index: u64,
        top: u32,
    ) -> Result<Vec<Digest>, MerkleError> {
        let count = check_node(self.len, level, index, top)?;
        let out_of_range = MerkleError::IndexOutOfRange {
            index,
            blocks: count,
        };
        let mut pos = usize::try_from(index).map_err(|_| out_of_range)?;
        let mut proof = Vec::with_capacity(proof_len_between(self.len, level, index, top)?);
        let from = usize::try_from(level).map_err(|_| out_of_range)?;
        let to = usize::try_from(top).map_err(|_| out_of_range)?;
        for level in self.levels.get(from..to).ok_or(out_of_range)? {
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
        assert_eq!(tree.unbound_root(), EMPTY_ROOT);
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
            assert_eq!(tree.unbound_root(), root(&content));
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
        assert_eq!(node(&[n0, n1]).unwrap(), tree.unbound_root());
        let node_bytes: Vec<u8> = leaves[..128].iter().flatten().copied().collect();
        let forged_id = CrystalId::from_root(2 * 4096, &tree.unbound_root());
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

    /// Racine établie d'un arbre.
    fn trusted_root(tree: &MerkleTree) -> TrustedNode {
        TrustedNode::root(&tree.id(), tree.len(), &tree.unbound_root()).unwrap()
    }

    #[test]
    fn root_is_trusted_only_with_its_id_and_length() {
        let content = seq(3 * 4096 + 1);
        let tree = MerkleTree::build(&content);
        let anchor = trusted_root(&tree);
        assert_eq!(anchor.id(), tree.id());
        assert_eq!(anchor.len(), tree.len());
        assert!(!anchor.is_empty());
        assert_eq!((anchor.level(), anchor.index()), (1, 0));
        // Autre longueur (même racine), autre racine : refusées.
        let root = tree.unbound_root();
        assert_eq!(
            TrustedNode::root(&tree.id(), tree.len() + 1, &root),
            Err(MerkleError::Mismatch)
        );
        let mut other = root;
        other[0] ^= 1;
        assert_eq!(
            TrustedNode::root(&tree.id(), tree.len(), &other),
            Err(MerkleError::Mismatch)
        );
        let empty = MerkleTree::build(&[]);
        assert!(trusted_root(&empty).is_empty());
    }

    #[test]
    fn block_under_root_matches_verify_block() {
        let len = 5 * 4096 + 3;
        let content = seq(len);
        let tree = MerkleTree::build(&content);
        let anchor = trusted_root(&tree);
        for index in 0..block_count(len as u64) {
            let proof = tree.proof(index).unwrap();
            let b = block(&content, index);
            assert_eq!(verify_block_under(&anchor, index, b, &proof), Ok(()));
            let mut bad = b.to_vec();
            bad[0] ^= 1;
            assert_eq!(
                verify_block_under(&anchor, index, &bad, &proof),
                Err(MerkleError::Mismatch)
            );
        }
    }

    #[test]
    fn single_block_anchor_is_its_leaf() {
        let content = seq(100);
        let tree = MerkleTree::build(&content);
        let anchor = trusted_root(&tree);
        assert_eq!(anchor.level(), 0);
        assert_eq!(verify_block_under(&anchor, 0, &content, &[]), Ok(()));
        assert_eq!(
            verify_block_under(&anchor, 0, &content, &[[0; 32]]),
            Err(MerkleError::ProofLength {
                expected: 0,
                actual: 1
            })
        );
        let mut bad = content.clone();
        bad[5] ^= 1;
        assert_eq!(
            verify_block_under(&anchor, 0, &bad, &[]),
            Err(MerkleError::Mismatch)
        );
        assert_eq!(
            verify_node(&anchor, 0, 0, &leaf(&content).unwrap(), &[]),
            Err(MerkleError::LevelOutOfRange { level: 0, top: 0 })
        );
    }

    /// Lecture avec cache : la racine établie, puis le nœud de niveau 1
    /// d'un bloc, puis le bloc sous ce nœud avec une branche de ses seules
    /// sœurs (deux niveaux, 129 blocs + 17 octets).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn cached_node_verifies_its_blocks_with_a_short_proof() {
        let len = 129 * 4096 + 17;
        let content = seq(len);
        let tree = MerkleTree::build(&content);
        let root = trusted_root(&tree);
        assert_eq!(root.level(), 2);
        for parent in [0u64, 1] {
            let digest = tree.digest(1, parent).unwrap();
            let up = tree.proof_between(1, parent, 2).unwrap();
            assert_eq!(up.len(), 1);
            let cached = verify_node(&root, 1, parent, &digest, &up).unwrap();
            assert_eq!((cached.level(), cached.index()), (1, parent));
            for index in [
                parent * 128,
                parent * 128 + 1,
                (parent * 128 + 127).min(129),
            ] {
                let short = tree.proof_between(0, index, 1).unwrap();
                assert_eq!(
                    short.len(),
                    proof_len_between(len as u64, 0, index, 1).unwrap()
                );
                let b = block(&content, index);
                assert_eq!(verify_block_under(&cached, index, b, &short), Ok(()));
                // Un bloc d'un autre sous-arbre : refusé avant hachage.
                let elsewhere = if parent == 0 { 128 } else { 0 };
                assert_eq!(
                    verify_block_under(&cached, elsewhere, block(&content, elsewhere), &short),
                    Err(MerkleError::NotUnderAnchor)
                );
            }
            // Nœud modifié : refusé ; branche de mauvaise taille : refusée.
            let mut forged = digest;
            forged[3] ^= 0x10;
            assert_eq!(
                verify_node(&root, 1, parent, &forged, &up),
                Err(MerkleError::Mismatch)
            );
            assert_eq!(
                verify_node(&root, 1, parent, &digest, &[]),
                Err(MerkleError::ProofLength {
                    expected: 1,
                    actual: 0
                })
            );
        }
        // Niveau qui n'est pas sous l'ancre, nœud inexistant.
        assert_eq!(
            verify_node(&root, 2, 0, &tree.unbound_root(), &[]),
            Err(MerkleError::LevelOutOfRange { level: 2, top: 2 })
        );
        assert_eq!(
            verify_node(&root, 1, 2, &[0; 32], &[]),
            Err(MerkleError::IndexOutOfRange {
                index: 2,
                blocks: 2
            })
        );
        assert_eq!(
            proof_len_between(len as u64, 0, 0, 3),
            Err(MerkleError::LevelOutOfRange { level: 0, top: 2 })
        );
        assert_eq!(
            proof_len_between(len as u64, 2, 0, 1),
            Err(MerkleError::LevelOutOfRange { level: 2, top: 1 })
        );
        assert_eq!(tree.digest(3, 0), None);
        assert_eq!(tree.digest(1, 2), None);
    }

    /// M-3 : vérification réussie, et refusée, à la profondeur 3 (128² +
    /// 129 blocs + 7 octets, 67 Mio), par la branche complète et sous des
    /// nœuds établis des niveaux 2 et 1.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn verify_succeeds_and_fails_at_depth_three() {
        let len: u64 = (128 * 128 + 129) * 4096 + 7;
        let content: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 7 + 3) % 253).unwrap())
            .collect();
        let tree = MerkleTree::build(&content);
        let id = tree.id();
        assert_eq!(depth(len), 3);
        let root = trusted_root(&tree);
        let blocks = block_count(len);
        for index in [
            0,
            1,
            127,
            128,
            12_345,
            16_383,
            16_384,
            16_384 + 128,
            blocks - 1,
        ] {
            let b = block(&content, index);
            let proof = tree.proof(index).unwrap();
            assert_eq!(verify_block(&id, len, index, b, &proof), Ok(()), "{index}");
            let mut bad = proof.clone();
            let last = bad.len() - 1;
            bad[last][0] ^= 1;
            assert_eq!(
                verify_block(&id, len, index, b, &bad),
                Err(MerkleError::Mismatch),
                "{index}"
            );
            // Sous le nœud de niveau 2, puis sous celui de niveau 1.
            let (i2, i1) = (index / (128 * 128), index / 128);
            let n2 = verify_node(
                &root,
                2,
                i2,
                &tree.digest(2, i2).unwrap(),
                &tree.proof_between(2, i2, 3).unwrap(),
            )
            .unwrap();
            let n1 = verify_node(
                &n2,
                1,
                i1,
                &tree.digest(1, i1).unwrap(),
                &tree.proof_between(1, i1, 2).unwrap(),
            )
            .unwrap();
            for anchor in [&root, &n2, &n1] {
                let short = tree.proof_between(0, index, anchor.level()).unwrap();
                assert_eq!(
                    verify_block_under(anchor, index, b, &short),
                    Ok(()),
                    "{index}"
                );
                let mut changed = b.to_vec();
                changed[b.len() - 1] ^= 0x80;
                assert_eq!(
                    verify_block_under(anchor, index, &changed, &short),
                    Err(MerkleError::Mismatch),
                    "{index}"
                );
            }
        }
    }

    /// Travail borné sous une ancre : au plus `anchor.level` nœuds hachés,
    /// même à la plus grande longueur.
    #[test]
    fn work_under_anchor_is_bounded() {
        let len = u64::MAX;
        let index = block_count(len) - 1;
        for top in [1, 4, MAX_DEPTH] {
            let proof = vec![[0; 32]; proof_len_between(len, 0, index, top).unwrap()];
            let (_, nodes) = climb_between(len, 0, index, [0; 32], &proof, top).unwrap();
            assert_eq!(nodes, top);
        }
    }

    /// Vérification aux plus grandes longueurs : refus typé, jamais de
    /// panique, pour le premier et le dernier bloc (versé depuis la
    /// relecture de G.1).
    #[test]
    fn verify_at_extreme_lengths_never_panics() {
        let id = CrystalId([0; 32]);
        for (len, index, block_len) in [
            (u64::MAX, 0u64, 4096usize),
            (u64::MAX, u64::MAX / 4096, 4095),
            (u64::MAX - 4095, u64::MAX / 4096 - 1, 4096),
            (1, 0, 1),
        ] {
            let block = vec![0; block_len];
            let proof = vec![[0; 32]; proof_len(len, index).unwrap()];
            assert_eq!(
                verify_block(&id, len, index, &block, &proof),
                Err(MerkleError::Mismatch)
            );
        }
    }

    /// Un index hors du contenu est refusé comme tel, avant la longueur du
    /// bloc, avec ou sans ancre.
    #[test]
    fn out_of_range_index_is_refused_before_block_length() {
        let content = seq(2 * 4096 + 5);
        let tree = MerkleTree::build(&content);
        let full = vec![0; 4096];
        let expected = Err(MerkleError::IndexOutOfRange {
            index: 3,
            blocks: 3,
        });
        assert_eq!(
            verify_block(&tree.id(), tree.len(), 3, &full, &[]),
            expected
        );
        let anchor = trusted_root(&tree);
        assert_eq!(verify_block_under(&anchor, 3, &full, &[]), expected);
        let single = MerkleTree::build(&content[..10]);
        assert_eq!(
            verify_block_under(&trusted_root(&single), 1, &full, &[]),
            Err(MerkleError::IndexOutOfRange {
                index: 1,
                blocks: 1
            })
        );
    }
}
