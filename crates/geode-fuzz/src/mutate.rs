//! Mutations ciblées d'un encodage, pour le fuzzing maison : chaque
//! mutation vise une règle du format (longueur, ordre et étiquettes des
//! sections, UTF-8, troncature, octets en trop) plutôt que le hasard pur.

use crate::rng::Rng;

/// Nombre de sortes de mutations.
pub const KINDS: u64 = 10;

/// Applique de une à trois mutations à `bytes`.
pub fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    for _ in 0..=rng.below(3) {
        mutate_once(rng, bytes);
    }
}

/// Position quelconque dans `bytes` (0 si vide).
fn position(rng: &mut Rng, bytes: &[u8]) -> usize {
    rng.index(bytes.len().saturating_add(1))
}

/// Applique une mutation.
pub fn mutate_once(rng: &mut Rng, bytes: &mut Vec<u8>) {
    match rng.below(KINDS) {
        // Un bit retourné.
        0 => {
            let at = rng.index(bytes.len());
            if let Some(byte) = bytes.get_mut(at) {
                *byte ^= 1 << rng.below(8);
            }
        }
        // Un octet extrême.
        1 => {
            let at = rng.index(bytes.len());
            let value = rng.pick(&[0x00, 0xff, 0x7f, 0x80, 0x01], 0);
            if let Some(byte) = bytes.get_mut(at) {
                *byte = value;
            }
        }
        // Troncature.
        2 => bytes.truncate(rng.index(bytes.len())),
        // Octets en trop à la fin.
        3 => {
            let len = rng.index(8).saturating_add(1);
            let extra = rng.bytes(len);
            bytes.extend_from_slice(&extra);
        }
        // Une longueur `u32` extrême écrite n'importe où.
        4 => {
            let at = position(rng, bytes);
            let rest = u32::try_from(bytes.len().saturating_sub(at)).unwrap_or(u32::MAX);
            let len = rng.pick(&[0, 1, u32::MAX, rest, rest.saturating_add(1), 1 << 31], 0);
            overwrite(bytes, at, &len.to_le_bytes());
        }
        // Une section insérée, d'étiquette connue ou non, petite ou
        // extrême.
        5 => {
            let tag = rng.pick(
                &[0u16, 1, 2, 3, 4, 7, 8, 9, 10, 11, u16::MAX, u16::MAX - 1],
                1,
            );
            let len = rng.index(6);
            let payload = rng.bytes(len);
            let mut section = tag.to_le_bytes().to_vec();
            section.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_le_bytes());
            section.extend_from_slice(&payload);
            // À la fin une fois sur deux : c'est là qu'une section ajoutée
            // a le plus de chances de respecter l'ordre.
            let at = if rng.one_in(2) {
                bytes.len()
            } else {
                position(rng, bytes)
            };
            bytes.splice(at..at, section);
        }
        // Une plage dupliquée (sections en double).
        6 => {
            let start = rng.index(bytes.len());
            let end = start.saturating_add(rng.index(16)).min(bytes.len());
            let copy = bytes.get(start..end).unwrap_or_default().to_vec();
            bytes.splice(end..end, copy);
        }
        // Une plage retirée.
        7 => {
            let start = rng.index(bytes.len());
            let end = start
                .saturating_add(rng.index(8))
                .saturating_add(1)
                .min(bytes.len());
            bytes.drain(start..end);
        }
        // UTF-8 invalide ou surlong.
        8 => {
            let bad: [&[u8]; 6] = [
                b"\xc0\xaf",
                b"\xe0\x80\x80",
                b"\xed\xa0\x80",
                b"\xf4\x90\x80\x80",
                b"\xff",
                b"\xe2\x82",
            ];
            let at = position(rng, bytes);
            overwrite(bytes, at, rng.pick(&bad, b"\xff"));
        }
        // Deux octets échangés (désordre).
        _ => {
            let (a, b) = (rng.index(bytes.len()), rng.index(bytes.len()));
            if a < bytes.len() && b < bytes.len() {
                bytes.swap(a, b);
            }
        }
    }
}

/// Écrit `with` à partir de `at`, en prolongeant `bytes` au besoin.
fn overwrite(bytes: &mut Vec<u8>, at: usize, with: &[u8]) {
    let end = at.saturating_add(with.len());
    if bytes.len() < end {
        bytes.resize(end, 0);
    }
    if let Some(target) = bytes.get_mut(at..end) {
        target.copy_from_slice(with);
    }
}
