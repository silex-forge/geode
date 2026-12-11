//! Arbre de Merkle des cristaux (D1).
//!
//! Le contenu est découpé en blocs de [`BLOCK_SIZE`] octets, le dernier
//! complété de zéros. Feuille : `SHA-256(0x00 ‖ bloc)`. Nœud :
//! `SHA-256(0x01 ‖ empreintes de ses enfants)`, de 1 à [`ARITY`] enfants,
//! sans remplissage. La séparation des domaines (préfixes distincts) rend
//! impossible de présenter un nœud comme une feuille.

//!
//! La racine d'un contenu d'un seul bloc est sa feuille ; celle du contenu
//! vide est [`EMPTY_ROOT`]. L'identifiant du cristal lie la longueur :
//! `SHA-256(0x02 ‖ longueur en u64 petit-boutiste ‖ racine)`. Deux contenus
//! qui ne diffèrent que par des zéros finaux ont ainsi la même racine
//! (dernier bloc complété de zéros) mais des identifiants différents, et la
//! forme de l'arbre se déduit de la longueur seule.
//!
//! Un cristal est donc **désigné par son identifiant**, jamais par sa
//! racine seule (constat M-6 de la relecture de G.1) : l'API publique ne
//! calcule que des identifiants ([`CrystalId::of`], [`IdBuilder`]), et
//! toute vérification prend l'identifiant **et** la longueur
//! ([`verify_block`], [`TrustedNode::root`]). La seule racine exposée,
//! [`MerkleTree::unbound_root`], le dit dans son nom ; elle ne sert qu'à
//! établir un [`TrustedNode`] contre l'identifiant.
//!
//! Lecture par bloc avec cache (D5, constat M-7) : un [`TrustedNode`] est
//! un nœud dont l'empreinte est établie (la racine contre l'identifiant,
//! puis tout nœud vérifié sous un nœud établi, par [`verify_node`]) ; un
//! bloc se vérifie ensuite sous le plus proche nœud établi
//! ([`verify_block_under`]), avec une branche raccourcie d'autant.

use alloc::vec::Vec;

use crate::sha256::{Digest, Sha256};

mod parallel;
mod proof;
mod stream;

#[cfg(feature = "std")]
pub use parallel::Threads;
pub use parallel::{Executor, Sequential, TASKS_PER_WORKER};
pub use proof::{
    MAX_DEPTH, MAX_PROOF_LEN, MerkleTree, TrustedNode, depth, proof_len, proof_len_between,
    verify_block, verify_block_under, verify_node,
};
pub use stream::IdBuilder;

/// Taille d'un bloc de contenu : une page de Basalte.
pub const BLOCK_SIZE: usize = 4096;

/// Nombre maximal d'enfants d'un nœud : autant d'empreintes qu'en tient
/// un bloc.
pub const ARITY: usize = BLOCK_SIZE / crate::sha256::DIGEST_LEN;

/// Racine du contenu vide : 32 octets nuls.
pub const EMPTY_ROOT: Digest = [0; 32];

/// Préfixe de domaine d'une feuille.
const LEAF_PREFIX: u8 = 0x00;
/// Préfixe de domaine d'un nœud.
const NODE_PREFIX: u8 = 0x01;
/// Préfixe de domaine de l'identifiant d'un cristal.
const ID_PREFIX: u8 = 0x02;

/// [`BLOCK_SIZE`] en `u64`, pour l'arithmétique des longueurs.
const BLOCK_SIZE_U64: u64 = 4096;

/// Identifiant d'un cristal : `SHA-256(0x02 ‖ longueur ‖ racine)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CrystalId(pub Digest);

impl CrystalId {
    /// Identifiant d'un cristal de longueur `len` et de racine `root`.
    #[must_use]
    pub fn from_root(len: u64, root: &Digest) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(&[ID_PREFIX]);
        hasher.update(&len.to_le_bytes());
        hasher.update(root);
        Self(hasher.finalize())
    }

    /// Identifiant d'un contenu entier.
    #[must_use]
    pub fn of(content: &[u8]) -> Self {
        Self::from_root(len_u64(content), &root(content))
    }
}

/// Nombre de blocs d'un contenu de `len` octets (le dernier peut être
/// partiel).
#[must_use]
pub const fn block_count(len: u64) -> u64 {
    len.div_ceil(BLOCK_SIZE_U64)
}

/// Racine de l'arbre d'un contenu. Privée : la racine seule ne lie pas la
/// longueur (constat M-6).
#[must_use]
pub(crate) fn root(content: &[u8]) -> Digest {
    parallel::root_parallel(content, &Sequential)
}

/// Monte d'un niveau d'empreintes jusqu'à la racine ; un niveau vide est
/// celui du contenu vide.
///
/// Au plus [`MAX_DEPTH`] tours : une longueur `u64` fait au plus 2⁵² blocs
/// et 128⁸ = 2⁵⁶. Les boucles de l'arbre ont toutes un nombre de tours
/// borné d'avance : une condition fausse (un mutant, le 2026-12-11) rend un
/// mauvais résultat aussitôt, jamais une boucle sans fin qui alloue.
fn reduce(mut level: Vec<Digest>) -> Digest {
    for _ in 0..MAX_DEPTH {
        if level.len() <= 1 {
            break;
        }
        level = next_level(&level);
    }
    match level.as_slice() {
        [single] => *single,
        _ => EMPTY_ROOT,
    }
}

/// Niveau de nœuds au-dessus d'un niveau d'empreintes.
fn next_level(level: &[Digest]) -> Vec<Digest> {
    level.chunks(ARITY).map(hash_node).collect()
}

/// Longueur d'une tranche en `u64` (sans perte : `usize` fait au plus
/// 64 bits sur les cibles de Silex).
fn len_u64(bytes: &[u8]) -> u64 {
    bytes.len() as u64
}

/// Empreinte d'une feuille d'au plus [`BLOCK_SIZE`] octets (non vérifié :
/// réservé aux appelants qui découpent eux-mêmes).
fn hash_leaf(block: &[u8]) -> Digest {
    let padding = BLOCK_SIZE.saturating_sub(block.len());
    let mut hasher = Sha256::new();
    hasher.update(&[LEAF_PREFIX]);
    hasher.update(block);
    hasher.update(ZEROS.get(..padding).unwrap_or_default());
    hasher.finalize()
}

/// Empreinte d'un nœud (arité non vérifiée : réservé aux appelants qui
/// découpent eux-mêmes par [`ARITY`]).
fn hash_node(children: &[Digest]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(&[NODE_PREFIX]);
    for child in children {
        hasher.update(child);
    }
    hasher.finalize()
}

/// Refus d'une opération sur l'arbre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleError {
    /// Un bloc dépasse [`BLOCK_SIZE`] octets.
    BlockTooLong {
        /// Longueur reçue.
        len: usize,
    },
    /// Un nœud n'a aucun enfant ou plus de [`ARITY`] enfants.
    NodeArity {
        /// Nombre d'enfants reçus.
        children: usize,
    },
    /// L'index désigne un bloc au-delà du dernier.
    IndexOutOfRange {
        /// Index demandé.
        index: u64,
        /// Nombre de blocs du contenu.
        blocks: u64,
    },
    /// Le bloc n'a pas la longueur que la longueur du contenu lui donne
    /// (4 096 octets, ou le reste pour le dernier, jamais complété par
    /// l'appelant).
    BlockLength {
        /// Longueur attendue.
        expected: usize,
        /// Longueur reçue.
        actual: usize,
    },
    /// La branche n'a pas le nombre d'empreintes que la forme de l'arbre
    /// exige.
    ProofLength {
        /// Nombre d'empreintes attendu.
        expected: usize,
        /// Nombre d'empreintes reçu.
        actual: usize,
    },
    /// Le bloc et sa branche ne remontent pas à l'identifiant attendu (ou
    /// au nœud établi).
    Mismatch,
    /// Le niveau demandé n'est pas strictement sous le nœud établi, ou
    /// dépasse la hauteur de l'arbre.
    LevelOutOfRange {
        /// Niveau demandé (0 : feuilles).
        level: u32,
        /// Niveau du nœud établi, ou hauteur de l'arbre.
        top: u32,
    },
    /// Le nœud ou le bloc demandé n'est pas un descendant du nœud établi.
    NotUnderAnchor,
    /// Le contenu dépasse `u64::MAX` octets.
    ContentTooLong,
}

/// Empreinte d'une feuille : `SHA-256(0x00 ‖ bloc complété de zéros)`.
///
/// # Errors
/// [`MerkleError::BlockTooLong`] si `block` dépasse [`BLOCK_SIZE`] octets.
pub fn leaf(block: &[u8]) -> Result<Digest, MerkleError> {
    if block.len() > BLOCK_SIZE {
        return Err(MerkleError::BlockTooLong { len: block.len() });
    }
    Ok(hash_leaf(block))
}

/// Bloc nul, source du remplissage de la dernière feuille.
const ZEROS: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];

/// Empreinte d'un nœud : `SHA-256(0x01 ‖ enfants)`.
///
/// # Errors
/// [`MerkleError::NodeArity`] si `children` est vide ou dépasse [`ARITY`].
pub fn node(children: &[Digest]) -> Result<Digest, MerkleError> {
    if children.is_empty() || children.len() > ARITY {
        return Err(MerkleError::NodeArity {
            children: children.len(),
        });
    }
    Ok(hash_node(children))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    // Valeurs attendues calculées indépendamment par `hashlib` de Python
    // (voir tests/vecteurs/generer.py).
    const LEAF_ZERO: &str = "b587fa297299ce9c602e58292b51379402bf7b1074f6b18679c2fb871c917ca8";
    const LEAF_FF: &str = "bf4de72ee0daaf988d9d3c964e6e3fab6d9ba9f7f3391f02568f2b47e1ab8d19";

    #[test]
    fn leaf_of_zero_block() {
        assert_eq!(hex(&leaf(&[0; BLOCK_SIZE]).unwrap()), LEAF_ZERO);
    }

    #[test]
    fn leaf_of_ff_block() {
        assert_eq!(hex(&leaf(&[0xff; BLOCK_SIZE]).unwrap()), LEAF_FF);
    }

    #[test]
    fn partial_leaf_is_padded_with_zeros() {
        assert_eq!(
            hex(&leaf(b"abc").unwrap()),
            "34116a756fe0d5b55600b1cb0b845b5c4f0b4831249c6b5d246c19828142e11c"
        );
        // Un bloc vide est le bloc nul.
        assert_eq!(hex(&leaf(&[]).unwrap()), LEAF_ZERO);
    }

    #[test]
    fn leaf_refuses_block_longer_than_block_size() {
        assert_eq!(
            leaf(&[0; BLOCK_SIZE + 1]),
            Err(MerkleError::BlockTooLong {
                len: BLOCK_SIZE + 1
            })
        );
    }

    #[test]
    fn node_hashes_children_with_prefix_one() {
        let zero = leaf(&[0; BLOCK_SIZE]).unwrap();
        let ff = leaf(&[0xff; BLOCK_SIZE]).unwrap();
        assert_eq!(
            hex(&node(&[zero, ff]).unwrap()),
            "42115048f8926f89b8e417091184fe6c477dc7894d3df607f2011c232de14a3d"
        );
        assert_eq!(
            hex(&node(&[zero]).unwrap()),
            "d18f5ae36a1efbf3fef95df2b26e51f05b737b54e970e5137f54971c4352c64d"
        );
    }

    #[test]
    fn node_arity_is_bounded() {
        assert_eq!(node(&[]), Err(MerkleError::NodeArity { children: 0 }));
        assert!(node(&[[7; 32]; ARITY]).is_ok());
        assert_eq!(
            node(&[[7; 32]; ARITY + 1]),
            Err(MerkleError::NodeArity {
                children: ARITY + 1
            })
        );
    }

    /// Contenu de motif `i mod 251`, celui des vecteurs figés.
    fn seq(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
    }

    fn leaves(content: &[u8]) -> Vec<Digest> {
        content
            .chunks(BLOCK_SIZE)
            .map(|b| leaf(b).unwrap())
            .collect()
    }

    #[test]
    fn block_count_rounds_up() {
        assert_eq!(block_count(0), 0);
        assert_eq!(block_count(1), 1);
        assert_eq!(block_count(4096), 1);
        assert_eq!(block_count(4097), 2);
        assert_eq!(block_count(u64::MAX), u64::MAX / 4096 + 1);
    }

    #[test]
    fn empty_content_has_null_root() {
        assert_eq!(root(&[]), EMPTY_ROOT);
        assert_eq!(EMPTY_ROOT, [0; 32]);
    }

    #[test]
    fn one_block_root_is_its_leaf() {
        let content = seq(BLOCK_SIZE);
        assert_eq!(root(&content), leaf(&content).unwrap());
        assert_eq!(root(&content[..10]), leaf(&content[..10]).unwrap());
    }

    #[test]
    fn two_blocks_root_is_a_node() {
        let content = seq(BLOCK_SIZE + 1);
        assert_eq!(root(&content), node(&leaves(&content)).unwrap());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn full_node_and_two_levels() {
        let full = seq(ARITY * BLOCK_SIZE);
        assert_eq!(root(&full), node(&leaves(&full)).unwrap());

        let content = seq((ARITY + 1) * BLOCK_SIZE);
        let l = leaves(&content);
        let expected = node(&[node(&l[..ARITY]).unwrap(), node(&l[ARITY..]).unwrap()]).unwrap();
        assert_eq!(root(&content), expected);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn three_levels_for_128_squared_plus_one_blocks() {
        let content = seq((ARITY * ARITY + 1) * BLOCK_SIZE);
        let l = leaves(&content);
        let level1: Vec<Digest> = l.chunks(ARITY).map(|c| node(c).unwrap()).collect();
        assert_eq!(level1.len(), ARITY + 1);
        let expected = node(&[
            node(&level1[..ARITY]).unwrap(),
            node(&level1[ARITY..]).unwrap(),
        ])
        .unwrap();
        assert_eq!(root(&content), expected);
    }

    #[test]
    fn id_binds_length() {
        // Même racine (le dernier bloc est complété de zéros)…
        assert_eq!(root(b"abc"), root(b"abc\0"));
        // … mais pas le même identifiant.
        assert_ne!(CrystalId::of(b"abc"), CrystalId::of(b"abc\0"));
        let r = root(b"abc");
        assert_ne!(CrystalId::from_root(3, &r), CrystalId::from_root(4, &r));
    }

    #[test]
    fn id_is_prefixed_hash_of_length_and_root() {
        let r = root(b"abc");
        let mut message = alloc::vec![ID_PREFIX];
        message.extend_from_slice(&3u64.to_le_bytes());
        message.extend_from_slice(&r);
        assert_eq!(
            CrystalId::from_root(3, &r).0,
            crate::sha256::sha256(&message)
        );
        // L'identifiant n'est ni la racine ni un nœud de la racine.
        assert_ne!(CrystalId::from_root(3, &r).0, r);
        assert_ne!(CrystalId::from_root(3, &r).0, node(&[r]).unwrap());
    }

    /// Second préimage par confusion feuille / nœud : les 4 096 octets
    /// des 128 enfants d'un nœud, présentés comme un bloc, ne donnent pas
    /// l'empreinte du nœud.
    #[test]
    fn node_presented_as_leaf_differs() {
        let children = [[0x5a; 32]; ARITY];
        let as_block: alloc::vec::Vec<u8> = children.iter().flatten().copied().collect();
        assert_eq!(as_block.len(), BLOCK_SIZE);
        assert_ne!(leaf(&as_block).unwrap(), node(&children).unwrap());
    }
}
