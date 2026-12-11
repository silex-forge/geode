//! Cibles de fuzzing (G.1 ; celles de G.2 sont dans [`crate::g2`]). Chaque cible tire un cas d'un
//! générateur à graine fixe, l'exécute et vérifie sa propriété ; une
//! violation rend `Err` avec sa description, une panique est attrapée par
//! l'appelant (binaire `geode-fuzz`, tests). Le même cas se rejoue à
//! l'identique depuis sa graine.

use geode_format::canon::CanonError;
use geode_format::merkle::{
    BLOCK_SIZE, CrystalId, MAX_PROOF_LEN, MerkleError, MerkleTree, verify_block,
};

use crate::mutate::{mutate, mutate_once};
use crate::reference;
use crate::rng::Rng;
use crate::schema::Doc;

/// [`BLOCK_SIZE`] en `u64`.
const BLOCK_SIZE_U64: u64 = 4096;

/// Issue d'un cas conforme à sa propriété.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Entrée acceptée (et propriété vérifiée).
    Accepted,
    /// Entrée refusée par une erreur typée, nommée par sa variante : le
    /// binaire compte les issues, pour mesurer ce que la cible atteint.
    Refused(&'static str),
}

/// Nom de la variante d'un refus de l'encodage canonique.
#[must_use]
pub fn canon_kind(error: &CanonError) -> &'static str {
    match error {
        CanonError::Truncated { .. } => "Truncated",
        CanonError::TrailingBytes { .. } => "TrailingBytes",
        CanonError::InvalidUtf8 { .. } => "InvalidUtf8",
        CanonError::DuplicateSection { .. } => "DuplicateSection",
        CanonError::SectionOrder { .. } => "SectionOrder",
        CanonError::UnknownSection { .. } => "UnknownSection",
        CanonError::UnsupportedVersion { .. } => "UnsupportedVersion",
        CanonError::MissingSection { .. } => "MissingSection",
        CanonError::RequestOrder { .. } => "RequestOrder",
        CanonError::TooLong { .. } => "TooLong",
        CanonError::FieldAfterSections => "FieldAfterSections",
    }
}

/// Nom de la variante d'un refus de l'arbre.
#[must_use]
pub fn merkle_kind(error: &MerkleError) -> &'static str {
    match error {
        MerkleError::BlockTooLong { .. } => "BlockTooLong",
        MerkleError::NodeArity { .. } => "NodeArity",
        MerkleError::IndexOutOfRange { .. } => "IndexOutOfRange",
        MerkleError::BlockLength { .. } => "BlockLength",
        MerkleError::ProofLength { .. } => "ProofLength",
        MerkleError::Mismatch => "Mismatch",
        MerkleError::LevelOutOfRange { .. } => "LevelOutOfRange",
        MerkleError::NotUnderAnchor => "NotUnderAnchor",
        MerkleError::ContentTooLong => "ContentTooLong",
    }
}

/// Une cible : tire un cas de `rng`, rend son issue ou la propriété
/// violée.
pub type Target = fn(&mut Rng) -> Result<Verdict, String>;

/// Cibles connues, par nom.
pub const TARGETS: [(&str, Target); 8] = [
    ("canon_decode", canon_decode),
    ("merkle_verify_block", merkle_verify_block),
    ("manifest_parse", crate::g2::manifest_parse),
    ("card_decode", crate::g2::card_decode),
    ("package_read", crate::g2::package_read),
    ("icon_validate", crate::g2::icon_validate),
    ("metadata_decode", crate::g3::metadata_decode),
    ("client_session", crate::g3::client_session),
];

/// `canon_decode` : encodage muté (28 cas sur 32), champs d'un vrai
/// encodage suivis d'une liste de sections bien formée mais tirée au hasard
/// (3 sur 32), octets purement aléatoires (1 sur 32 : ils finissent presque
/// tous en `Truncated`, constat M-4 de la relecture) ; jamais de panique,
/// et tout accepté se ré-encode à l'identique.
///
/// # Errors
/// Description de la propriété violée.
pub fn canon_decode(rng: &mut Rng) -> Result<Verdict, String> {
    let kind = rng.below(32);
    let bytes = if kind == 0 {
        let len = rng.index(96);
        rng.bytes(len)
    } else {
        let value = Doc::arbitrary(rng);
        let mut bytes = value
            .encode()
            .map_err(|e| format!("encodage d'une valeur tirée refusé : {e:?}"))?;
        if kind < 4 {
            bytes.truncate(fields_len(&value));
            bytes.extend_from_slice(&section_list(rng));
        } else {
            mutate(rng, &mut bytes);
        }
        bytes
    };
    check_canon(&bytes)
}

/// Longueur des champs d'un [`Doc`] encodé, avant sa liste de sections.
fn fields_len(value: &Doc) -> usize {
    [1, 2, 4, 8, 4, value.name.len(), 4, value.blob.len()]
        .iter()
        .fold(0usize, |total, part| total.saturating_add(*part))
}

/// Liste de sections bien formée (en-têtes et longueurs justes, étiquettes
/// strictement croissantes) d'étiquettes connues ou non, de charges
/// quelconques : elle passe la vérification de structure et exerce les
/// refus du schéma (section inconnue, exigée absente, charge fausse).
fn section_list(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tag = 0u16;
    for _ in 0..rng.index(5) {
        tag = tag.saturating_add(u16::try_from(rng.index(4)).unwrap_or(0));
        let payload = if tag == 2 && rng.one_in(2) {
            let mut inner = rng.next_u64().to_le_bytes().to_vec();
            inner.extend_from_slice(&[0, 0, 0, 0]);
            inner
        } else {
            let len = rng.index(20);
            rng.bytes(len)
        };
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&payload);
        tag = tag.saturating_add(1);
    }
    out
}

/// Propriété de `canon_decode` sur une entrée donnée.
///
/// # Errors
/// Description de la propriété violée.
pub fn check_canon(bytes: &[u8]) -> Result<Verdict, String> {
    let decoded = Doc::decode(bytes);
    let expected = reference::decode_doc(bytes);
    if decoded.clone().ok() != expected {
        return Err(format!(
            "désaccord avec le décodeur de référence sur {bytes:02x?} : \
             {decoded:?} au lieu de {expected:?}"
        ));
    }
    let value = match decoded {
        Ok(value) => value,
        Err(error) => return Ok(Verdict::Refused(canon_kind(&error))),
    };
    let again = value
        .encode()
        .map_err(|e| format!("ré-encodage refusé : {e:?}"))?;
    if again != bytes {
        return Err(format!(
            "ré-encodage différent : {bytes:02x?} devient {again:02x?}"
        ));
    }
    Ok(Verdict::Accepted)
}

/// Contenu d'essai : souvent quelques blocs, parfois assez pour deux
/// niveaux de nœuds, avec des blocs parfois identiques (contenu nul).
fn content(rng: &mut Rng) -> Vec<u8> {
    let blocks: usize = if rng.one_in(16) { 129 } else { 6 };
    let len = rng.index(blocks.saturating_mul(BLOCK_SIZE).saturating_add(1));
    if rng.one_in(4) {
        vec![0; len]
    } else {
        rng.bytes(len)
    }
}

/// Longueur extrême ou voisine de `len`.
fn other_len(rng: &mut Rng, len: u64) -> u64 {
    let near = rng.below(2 * BLOCK_SIZE_U64);
    let random = rng.next_u64();
    rng.pick(
        &[
            0,
            1,
            u64::MAX,
            u64::MAX - 1,
            len.saturating_add(near),
            len.saturating_sub(near),
            len.saturating_add(1),
            len.saturating_sub(1),
            random,
        ],
        0,
    )
}

/// `merkle_verify_block` : branche et bloc arbitraires ; jamais de
/// panique, et jamais d'acceptation d'un bloc qui n'est pas celui du
/// contenu à cet index (seule une collision de SHA-256 le permettrait).
///
/// # Errors
/// Description de la propriété violée.
pub fn merkle_verify_block(rng: &mut Rng) -> Result<Verdict, String> {
    let content = content(rng);
    let tree = MerkleTree::build(&content);
    let (id, len) = (tree.id(), tree.len());
    let blocks = content.len().div_ceil(BLOCK_SIZE);
    if blocks == 0 || rng.one_in(8) {
        return arbitrary_verify(rng, id, len);
    }
    let index = rng.index(blocks);
    let true_block = |index: usize| {
        let start = index.saturating_mul(BLOCK_SIZE);
        content
            .get(start..content.len().min(start.saturating_add(BLOCK_SIZE)))
            .unwrap_or_default()
    };
    let index_u64 = index as u64;
    let mut block = true_block(index).to_vec();
    let mut proof = tree
        .proof(index_u64)
        .map_err(|e| format!("branche refusée : {e:?}"))?;
    if verify_block(&id, len, index_u64, &block, &proof) != Ok(()) {
        return Err(format!("bloc {index} authentique refusé ({len} octets)"));
    }
    let (mut claimed_id, mut claimed_len, mut claimed_index) = (id, len, index_u64);
    match rng.below(5) {
        0 => mutate_once(rng, &mut block),
        1 => {
            let at = rng.index(proof.len());
            let (byte, bit) = (rng.index(32), rng.below(8));
            match proof.get_mut(at).and_then(|digest| digest.get_mut(byte)) {
                Some(byte) => *byte ^= 1 << bit,
                None => proof.push([0; 32]),
            }
        }
        2 => {
            let (near, random) = (rng.below((blocks as u64).saturating_add(2)), rng.next_u64());
            claimed_index = rng.pick(&[near, u64::MAX, random], 0);
        }
        3 => claimed_len = other_len(rng, len),
        _ => {
            if let Some(byte) = claimed_id.0.get_mut(rng.index(32)) {
                *byte ^= 1 << rng.below(8);
            }
        }
    }
    let result = verify_block(&claimed_id, claimed_len, claimed_index, &block, &proof);
    if let Err(error) = result {
        return Ok(Verdict::Refused(merkle_kind(&error)));
    }
    // Acceptée : ce doit être le vrai bloc à l'index annoncé, sous le vrai
    // identifiant et la vraie longueur (la branche peut différer de celle
    // produite si des blocs identiques la rendent équivalente).
    let genuine = claimed_id == id
        && claimed_len == len
        && usize::try_from(claimed_index)
            .ok()
            .filter(|&i| i < blocks)
            .is_some_and(|i| true_block(i) == block.as_slice());
    if genuine {
        Ok(Verdict::Accepted)
    } else {
        Err(format!(
            "bloc modifié accepté : index {claimed_index}, longueur {claimed_len}, \
             contenu de {len} octets"
        ))
    }
}

/// Entrées entièrement arbitraires : identifiant, longueur, index, bloc et
/// branche tirés sans lien ; doit refuser sans paniquer.
fn arbitrary_verify(rng: &mut Rng, id: CrystalId, len: u64) -> Result<Verdict, String> {
    let claimed_id = if rng.one_in(2) {
        id
    } else {
        let mut random = [0; 32];
        rng.fill(&mut random);
        CrystalId(random)
    };
    let claimed_len = other_len(rng, len);
    let (near, random) = (rng.below(1 << 20), rng.next_u64());
    let index = rng.pick(&[0, 1, u64::MAX, near, random], 0);
    let block_len = rng.pick(&[0, 1, BLOCK_SIZE - 1, BLOCK_SIZE, BLOCK_SIZE + 1], 0);
    let block = rng.bytes(block_len);
    let proof_len = rng.pick(&[0, 1, 2, 127, 128, MAX_PROOF_LEN, MAX_PROOF_LEN + 1], 0);
    let proof: Vec<[u8; 32]> = (0..proof_len)
        .map(|_| {
            let mut digest = [0; 32];
            rng.fill(&mut digest);
            digest
        })
        .collect();
    match verify_block(&claimed_id, claimed_len, index, &block, &proof) {
        Err(error) => Ok(Verdict::Refused(merkle_kind(&error))),
        Ok(()) => Err(format!(
            "entrée arbitraire acceptée : longueur {claimed_len}, index {index}"
        )),
    }
}
