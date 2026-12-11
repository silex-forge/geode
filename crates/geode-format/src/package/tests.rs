// Tests du fichier `.geode` : paniquer est leur façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::card::tests::minimal;
use crate::card::{Entry, EntryKind};
use alloc::string::ToString;

/// Application d'essai : binaire de deux blocs et demi, icône, catalogue,
/// ressource vide, et une ressource identique au catalogue (un seul
/// cristal pour deux entrées).
fn app() -> (Card, Vec<(CrystalId, Vec<u8>)>) {
    let files: [(&str, EntryKind, Vec<u8>); 5] = [
        (
            "hello",
            EntryKind::Binary,
            (0..10_000u32).map(|i| (i % 251) as u8 + 1).collect(),
        ),
        ("icon.svg", EntryKind::Icon, b"<svg/>".to_vec()),
        ("l10n/fr.ftl", EntryKind::L10n, b"nom = Bonjour\n".to_vec()),
        (
            "share/copie",
            EntryKind::Resource,
            b"nom = Bonjour\n".to_vec(),
        ),
        ("share/vide", EntryKind::Resource, Vec::new()),
    ];
    let mut card = minimal();
    card.entries = files
        .iter()
        .map(|(path, kind, bytes)| Entry {
            path: path.to_string(),
            kind: *kind,
            size: bytes.len() as u64,
            id: CrystalId::of(bytes),
        })
        .collect();
    let contents = files
        .into_iter()
        .map(|(_, _, bytes)| (CrystalId::of(&bytes), bytes))
        .collect();
    (card, contents)
}

fn pack(card: &Card, contents: &[(CrystalId, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<(CrystalId, &[u8])> =
        contents.iter().map(|(id, b)| (*id, b.as_slice())).collect();
    write_to_vec(&empty_envelope().unwrap(), card, &refs).unwrap()
}

/// Décalages des en-têtes de cristaux d'un paquet bien formé.
fn headers(bytes: &[u8], card: &Card) -> Vec<usize> {
    let card_len = card.encode().unwrap().len();
    let envelope_len = empty_envelope().unwrap().len();
    let mut at = (8 + 4 + envelope_len + 4 + card_len).next_multiple_of(4096);
    let mut out = Vec::new();
    for (_, len) in crystals(card) {
        out.push(at);
        at += 4096 + usize::try_from(len).unwrap().next_multiple_of(4096);
    }
    assert_eq!(at, bytes.len());
    out
}

#[test]
fn round_trip_and_sink() {
    let (card, contents) = app();
    let bytes = pack(&card, &contents);
    let mut seen: Vec<(CrystalId, Vec<u8>)> = Vec::new();
    let mut source = bytes.as_slice();
    let package = read(&mut source, &mut |id, chunk| match seen.last_mut() {
        Some((last, data)) if last == id => data.extend_from_slice(chunk),
        _ => seen.push((*id, chunk.to_vec())),
    })
    .unwrap();
    assert_eq!(package.card, card);
    assert_eq!(package.card_bytes, card.encode().unwrap());
    assert_eq!(package.envelope, empty_envelope().unwrap());
    // Quatre cristaux distincts (le catalogue et sa copie n'en font qu'un ;
    // le vide n'émet rien), dans l'ordre des identifiants.
    let distinct = crystals(&card);
    assert_eq!(distinct.len(), 4);
    let expected: Vec<(CrystalId, Vec<u8>)> = distinct
        .iter()
        .filter(|(_, len)| *len > 0)
        .map(|(id, _)| contents.iter().find(|(i, _)| i == id).unwrap().clone())
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn layout_is_aligned_and_deterministic() {
    let (card, mut contents) = app();
    let bytes = pack(&card, &contents);
    assert_eq!(bytes[..8], *b"GEODE\0\x01\x00");
    for at in headers(&bytes, &card) {
        assert_eq!(at % 4096, 0);
    }
    contents.reverse();
    assert_eq!(pack(&card, &contents), bytes);
}

#[test]
fn write_refuses_content_that_is_not_the_card() {
    let (card, mut contents) = app();
    let refs = |c: &[(CrystalId, Vec<u8>)]| -> Vec<(CrystalId, Vec<u8>)> { c.to_vec() };
    let mut other = refs(&contents);
    let binary = other.iter_mut().find(|(_, b)| b.len() == 10_000).unwrap();
    binary.1[5] ^= 1;
    let id = binary.0;
    let list: Vec<(CrystalId, &[u8])> = other.iter().map(|(i, b)| (*i, b.as_slice())).collect();
    assert_eq!(
        write_to_vec(&empty_envelope().unwrap(), &card, &list),
        Err(PackageError::Corrupt { id })
    );
    let binary = contents
        .iter_mut()
        .find(|(_, b)| b.len() == 10_000)
        .unwrap();
    binary.1.push(0);
    let list: Vec<(CrystalId, &[u8])> = contents.iter().map(|(i, b)| (*i, b.as_slice())).collect();
    assert_eq!(
        write_to_vec(&empty_envelope().unwrap(), &card, &list),
        Err(PackageError::LengthMismatch {
            id,
            expected: 10_000,
            found: 10_001
        })
    );
    assert_eq!(
        write_to_vec(&[], &card, &[]),
        Err(PackageError::MissingEnvelope)
    );
    assert_eq!(
        write_to_vec(&[2, 0], &card, &[]),
        Err(PackageError::Envelope(CanonError::UnsupportedVersion {
            found: 2,
            supported: 1
        }))
    );
    let mut bad = card.clone();
    bad.release = 0;
    assert!(matches!(
        write_to_vec(&empty_envelope().unwrap(), &bad, &[]),
        Err(PackageError::Card(_))
    ));
}

#[test]
fn header_refusals() {
    let (card, contents) = app();
    let bytes = pack(&card, &contents);
    let mut bad = bytes.clone();
    bad[0] = b'g';
    assert_eq!(verify(&bad), Err(PackageError::Magic));
    let mut bad = bytes.clone();
    bad[6] = 2;
    assert_eq!(
        verify(&bad),
        Err(PackageError::UnsupportedVersion { found: 2 })
    );
    assert_eq!(verify(&bytes[..7]), Err(PackageError::Truncated));
    assert_eq!(verify(&[]), Err(PackageError::Truncated));
}

/// Paquet dont l'enveloppe annonce `len` et contient `envelope`.
fn with_envelope(len: u32, envelope: &[u8]) -> Vec<u8> {
    let mut out = b"GEODE\0\x01\x00".to_vec();
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(envelope);
    out
}

#[test]
fn envelope_refusals() {
    assert_eq!(
        verify(&with_envelope(0, &[])),
        Err(PackageError::MissingEnvelope)
    );
    assert_eq!(
        verify(&with_envelope(u32::MAX, &[])),
        Err(PackageError::EnvelopeTooLong {
            len: u64::from(u32::MAX)
        })
    );
    assert_eq!(
        verify(&with_envelope(1 << 20, &[])),
        Err(PackageError::Truncated)
    );
    assert_eq!(
        verify(&with_envelope(2, &[2, 0])),
        Err(PackageError::Envelope(CanonError::UnsupportedVersion {
            found: 2,
            supported: 1
        }))
    );
    // Une section inconnue de G.2 est refusée.
    assert_eq!(
        verify(&with_envelope(8, &[1, 0, 1, 0, 0, 0, 0, 0])),
        Err(PackageError::Envelope(CanonError::UnknownSection {
            tag: 1
        }))
    );
}

#[test]
fn card_refusals() {
    let mut bytes = with_envelope(2, &[1, 0]);
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        verify(&bytes),
        Err(PackageError::CardTooLong {
            len: u64::from(u32::MAX)
        })
    );
    let mut bytes = with_envelope(2, &[1, 0]);
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&[1, 0, 0]);
    assert_eq!(
        verify(&bytes),
        Err(PackageError::Card(crate::card::CardError::Canon(
            CanonError::Truncated {
                needed: 2,
                remaining: 1
            }
        )))
    );
}

/// Paquet d'essai, ses en-têtes et ses cristaux attendus.
type Fixture = (Card, Vec<u8>, Vec<usize>, Vec<(CrystalId, u64)>);

fn fixture() -> Fixture {
    let (card, contents) = app();
    let bytes = pack(&card, &contents);
    let at = headers(&bytes, &card);
    (card.clone(), bytes, at, crystals(&card))
}

/// Taille d'un enregistrement de cristal de longueur `len`.
fn record(len: u64) -> usize {
    4096 + usize::try_from(len).unwrap().next_multiple_of(4096)
}

#[test]
fn crystal_refusals() {
    let (_, bytes, at, list) = fixture();
    // Le deuxième cristal retiré : le troisième se présente à sa place.
    let mut bad = bytes.clone();
    bad.drain(at[1]..at[1] + record(list[1].1));
    assert_eq!(
        verify(&bad),
        Err(PackageError::MissingCrystal { id: list[1].0 })
    );
    // Le dernier retiré : fin du fichier à sa place.
    let last = list.len() - 1;
    assert_eq!(
        verify(&bytes[..at[last]]),
        Err(PackageError::MissingCrystal { id: list[last].0 })
    );
    // Le premier répété.
    let mut bad = bytes.clone();
    let first = bytes[at[0]..at[0] + record(list[0].1)].to_vec();
    bad.splice(at[1]..at[1], first.clone());
    assert_eq!(
        verify(&bad),
        Err(PackageError::DuplicateCrystal { id: list[0].0 })
    );
    // Le dernier répété à la fin.
    let mut bad = bytes.clone();
    bad.extend_from_slice(&bytes[at[last]..]);
    assert_eq!(
        verify(&bad),
        Err(PackageError::DuplicateCrystal { id: list[last].0 })
    );
    // Un cristal en trop à la fin.
    let mut bad = bytes.clone();
    let mut extra = first;
    extra[..32].copy_from_slice(&[0xff; 32]);
    bad.extend_from_slice(&extra);
    assert_eq!(
        verify(&bad),
        Err(PackageError::UnexpectedCrystal {
            id: CrystalId([0xff; 32])
        })
    );
    // Un cristal inconnu à la place du premier (identifiant plus petit).
    let mut bad = bytes.clone();
    bad[at[0]..at[0] + 32].copy_from_slice(&[0; 32]);
    assert_eq!(
        verify(&bad),
        Err(PackageError::UnexpectedCrystal {
            id: CrystalId([0; 32])
        })
    );
    // Quelques octets après le dernier cristal.
    let mut bad = bytes.clone();
    bad.extend_from_slice(&[0; 5]);
    assert_eq!(verify(&bad), Err(PackageError::TrailingBytes));
}

#[test]
fn length_and_content_refusals() {
    let (_, bytes, at, list) = fixture();
    let big = list.iter().position(|(_, len)| *len == 10_000).unwrap();
    let mut bad = bytes.clone();
    bad[at[big] + 32..at[big] + 40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        verify(&bad),
        Err(PackageError::LengthMismatch {
            id: list[big].0,
            expected: 10_000,
            found: u64::MAX
        })
    );
    let mut bad = bytes.clone();
    bad[at[big] + 4096 + 9_999] ^= 1;
    assert_eq!(verify(&bad), Err(PackageError::Corrupt { id: list[big].0 }));
    // Remplissage non nul après l'en-tête, après le contenu, après la fiche.
    for offset in [at[big] + 40, at[big] + 4096 + 10_000, at[0] - 1] {
        let mut bad = bytes.clone();
        bad[offset] = 1;
        assert_eq!(verify(&bad), Err(PackageError::Padding), "{offset}");
    }
    // Contenu collé à son en-tête, sans alignement.
    let mut bad = bytes.clone();
    bad.drain(at[big] + 40..at[big] + 4096);
    assert_eq!(verify(&bad), Err(PackageError::Padding));
}

#[test]
fn huge_announced_size_is_bounded_by_the_file() {
    // Fiche qui annonce un cristal de 2⁶⁴ − 1 octets : la lecture s'arrête
    // à la fin du fichier.
    let (mut card, _) = app();
    let id = CrystalId([0x77; 32]);
    card.entries[4] = Entry {
        path: "share/vide".to_string(),
        kind: EntryKind::Resource,
        size: u64::MAX - 10_100,
        id,
    };
    let mut bytes = Vec::new();
    let _ = write(
        &mut bytes,
        &empty_envelope().unwrap(),
        &card,
        &mut |_, emit| emit(&[1; 100]),
    );
    let cut = bytes.len();
    // Le paquet partiel (premier cristal écrit, en-tête du suivant) se
    // relit jusqu'à la fin du fichier, et refuse sans allouer davantage.
    let result = verify(&bytes[..cut]);
    assert!(
        matches!(
            result,
            Err(PackageError::Truncated
                | PackageError::Corrupt { .. }
                | PackageError::MissingCrystal { .. })
        ),
        "{result:?}"
    );
}

#[test]
fn every_truncation_is_refused() {
    let (_, bytes, _, _) = fixture();
    let step = if cfg!(miri) { 997 } else { 13 };
    for cut in (0..bytes.len()).step_by(step) {
        assert!(verify(&bytes[..cut]).is_err(), "{cut}");
    }
    assert!(verify(&bytes).is_ok());
}

#[test]
fn reading_source_that_overreports_is_refused() {
    struct Liar;
    impl Source for Liar {
        fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, IoError> {
            Ok(buf.len() + 1)
        }
    }
    assert_eq!(read(&mut Liar, &mut |_, _| {}), Err(PackageError::Io));
    struct Broken;
    impl Source for Broken {
        fn read(&mut self, _: &mut [u8]) -> core::result::Result<usize, IoError> {
            Err(IoError)
        }
    }
    assert_eq!(read(&mut Broken, &mut |_, _| {}), Err(PackageError::Io));
}

#[test]
fn padding_reaches_the_next_block() {
    for (offset, expected) in [
        (0, 0),
        (1, 4095),
        (4095, 1),
        (4096, 0),
        (4097, 4095),
        (u64::MAX, 1),
    ] {
        assert_eq!(padding(offset), expected, "{offset}");
    }
}

#[test]
fn envelope_bound_is_inclusive() {
    // Exactement 1 Mio : la longueur passe, le contenu est refusé.
    let mut envelope = vec![0u8; MAX_ENVELOPE_LEN];
    envelope[0] = 2;
    let refusal = PackageError::Envelope(CanonError::UnsupportedVersion {
        found: 2,
        supported: 1,
    });
    let (card, _) = app();
    assert_eq!(write_to_vec(&envelope, &card, &[]), Err(refusal));
    let len = u32::try_from(MAX_ENVELOPE_LEN).unwrap();
    assert_eq!(verify(&with_envelope(len, &envelope)), Err(refusal));
    envelope.push(0);
    assert_eq!(
        write_to_vec(&envelope, &card, &[]),
        Err(PackageError::EnvelopeTooLong {
            len: MAX_ENVELOPE_LEN as u64 + 1
        })
    );
    assert_eq!(
        verify(&with_envelope(len + 1, &envelope)),
        Err(PackageError::EnvelopeTooLong {
            len: MAX_ENVELOPE_LEN as u64 + 1
        })
    );
}

#[test]
fn source_is_never_asked_for_nothing() {
    // Source qui rend un octet à la fois et refuse une demande vide :
    // le lecteur ne redemande pas quand son tampon est plein.
    struct Strict<'a>(&'a [u8]);
    impl Source for Strict<'_> {
        fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, IoError> {
            let Some(slot) = buf.first_mut() else {
                return Err(IoError);
            };
            let Some((&byte, rest)) = self.0.split_first() else {
                return Ok(0);
            };
            *slot = byte;
            self.0 = rest;
            Ok(1)
        }
    }
    let (card, contents) = app();
    let bytes = pack(&card, &contents);
    let mut seen = 0usize;
    let package = read(&mut Strict(&bytes), &mut |_, chunk| seen += chunk.len()).unwrap();
    assert_eq!(package.card, card);
    assert!(seen > 0);
}
