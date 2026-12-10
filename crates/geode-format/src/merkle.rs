//! Arbre de Merkle des cristaux (D1).
//!
//! Le contenu est découpé en blocs de [`BLOCK_SIZE`] octets, le dernier
//! complété de zéros. Feuille : `SHA-256(0x00 ‖ bloc)`. Nœud :
//! `SHA-256(0x01 ‖ empreintes de ses enfants)`, de 1 à [`ARITY`] enfants,
//! sans remplissage. La séparation des domaines (préfixes distincts) rend
//! impossible de présenter un nœud comme une feuille.

use crate::sha256::{Digest, Sha256};

/// Taille d'un bloc de contenu : une page de Basalte.
pub const BLOCK_SIZE: usize = 4096;

/// Nombre maximal d'enfants d'un nœud : autant d'empreintes qu'en tient
/// un bloc.
pub const ARITY: usize = BLOCK_SIZE / crate::sha256::DIGEST_LEN;

/// Préfixe de domaine d'une feuille.
const LEAF_PREFIX: u8 = 0x00;
/// Préfixe de domaine d'un nœud.
const NODE_PREFIX: u8 = 0x01;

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
}

/// Empreinte d'une feuille : `SHA-256(0x00 ‖ bloc complété de zéros)`.
///
/// # Errors
/// [`MerkleError::BlockTooLong`] si `block` dépasse [`BLOCK_SIZE`] octets.
pub fn leaf(block: &[u8]) -> Result<Digest, MerkleError> {
    let padding = BLOCK_SIZE
        .checked_sub(block.len())
        .ok_or(MerkleError::BlockTooLong { len: block.len() })?;
    let mut hasher = Sha256::new();
    hasher.update(&[LEAF_PREFIX]);
    hasher.update(block);
    hasher.update(ZEROS.get(..padding).unwrap_or_default());
    Ok(hasher.finalize())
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
    let mut hasher = Sha256::new();
    hasher.update(&[NODE_PREFIX]);
    for child in children {
        hasher.update(child);
    }
    Ok(hasher.finalize())
}

#[cfg(test)]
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
