//! Tâche 7 du jalon G.1 : bornes vérifiées avant toute allocation ;
//! tâche 10 du jalon G.2 : la lecture d'un paquet n'alloue que de l'ordre
//! de la taille de sa fiche, quelle que soit celle de ses cristaux.
//!
//! Un allocateur global qui compte les allocations de ce fil prouve qu'une
//! longueur annoncée de 4 Gio dans 10 octets est refusée sans rien
//! allouer, que le lecteur n'alloue jamais, et que la vérification d'un
//! bloc n'alloue pas non plus.
//!
//! Seul fichier de Géode où `unsafe` est permis : l'interface
//! `GlobalAlloc` l'exige. L'allocateur délègue tout à `System` et ne fait
//! que compter ; les bibliothèques gardent `#![forbid(unsafe_code)]`.

#![allow(unsafe_code)]
// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use geode_format::canon::{CanonError, Reader, decode};
use geode_format::card::{Entry, EntryKind};
use geode_format::merkle::CrystalId;
use geode_format::merkle::{MerkleTree, verify_block};
use geode_format::package;
use geode_fuzz::g2::{example_card, example_contents};
use geode_fuzz::schema::Doc;

/// Allocateur du système qui compte les allocations du fil courant.
struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

// SAFETY : chaque méthode délègue à `System` avec les mêmes arguments,
// donc en respecte le contrat ; le compteur est une `Cell` propre au fil,
// sans allocation (initialisée par `const`).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        grow(layout.size());
        // SAFETY : contrat de `GlobalAlloc::alloc`, transmis tel quel.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        shrink(layout.size());
        // SAFETY : `ptr` vient de `System.alloc` avec `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        grow(layout.size());
        // SAFETY : contrat de `GlobalAlloc::alloc_zeroed`, transmis tel quel.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        shrink(layout.size());
        grow(new_size);
        // SAFETY : contrat de `GlobalAlloc::realloc`, transmis tel quel.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Octets vivants de ce fil : ajout, et plus haut niveau atteint.
fn grow(size: usize) {
    let live = LIVE.with(|live| {
        live.set(live.get().saturating_add(size));
        live.get()
    });
    PEAK.with(|peak| peak.set(peak.get().max(live)));
}

/// Octets vivants de ce fil : retrait.
fn shrink(size: usize) {
    LIVE.with(|live| live.set(live.get().saturating_sub(size)));
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Nombre d'allocations faites par `run` sur ce fil.
fn allocations<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATIONS.with(Cell::get);
    let value = run();
    let after = ALLOCATIONS.with(Cell::get);
    (value, after - before)
}

#[test]
fn counter_sees_allocations() {
    let (_, count) = allocations(|| std::hint::black_box(vec![1u8; 64]));
    assert_eq!(count, 1);
}

/// Une longueur de 4 Gio annoncée dans 10 octets : refusée, rien alloué,
/// même par un schéma qui copierait la valeur (`to_vec`).
#[test]
fn four_gib_length_in_ten_bytes_is_refused_without_allocation() {
    let mut input = u32::MAX.to_le_bytes().to_vec();
    input.extend_from_slice(&[0xab; 6]);
    assert_eq!(input.len(), 10);
    let (result, count) = allocations(|| decode(&input, |r| r.bytes().map(<[u8]>::to_vec)));
    assert_eq!(
        result,
        Err(CanonError::Truncated {
            needed: u64::from(u32::MAX),
            remaining: 6
        })
    );
    assert_eq!(count, 0);
}

/// Même chose dans une longueur de section.
#[test]
fn four_gib_section_is_refused_without_allocation() {
    let mut input = 1u16.to_le_bytes().to_vec();
    input.extend_from_slice(&u32::MAX.to_le_bytes());
    input.extend_from_slice(&[0; 4]);
    assert_eq!(input.len(), 10);
    let (result, count) = allocations(|| decode(&input, |r| r.sections(|_| Ok(()))));
    assert_eq!(
        result,
        Err(CanonError::Truncated {
            needed: u64::from(u32::MAX),
            remaining: 4
        })
    );
    assert_eq!(count, 0);
}

/// Le lecteur n'alloue jamais, même sur une entrée valide entière.
#[test]
fn reader_never_allocates() {
    let bytes = Doc::arbitrary(&mut geode_fuzz::rng::Rng::new(5))
        .encode()
        .unwrap();
    let (result, count) = allocations(|| {
        decode(&bytes, |r| {
            r.u8()?;
            r.u16()?;
            r.u32()?;
            r.u64()?;
            r.str()?;
            r.bytes()?;
            r.sections(|s| {
                s.required(2, |r| r.u64().map(|_| ()).and_then(|()| skip(r)))?;
                s.section(4, |r| r.bytes().map(|_| ()))?;
                s.section(7, |r| r.str().map(|_| ()))?;
                Ok(())
            })
        })
    });
    assert_eq!(result, Ok(()));
    assert_eq!(count, 0);
}

/// Lit le reste d'une charge de section d'essai (`Inner`).
fn skip(r: &mut Reader<'_>) -> Result<(), CanonError> {
    r.str()?;
    r.sections(|s| {
        s.section(0, |r| r.u32())?;
        s.section(10, |r| r.bytes())?;
        Ok(())
    })
}

/// La vérification d'un bloc n'alloue pas.
#[test]
fn verify_block_never_allocates() {
    let content = vec![0x5a; 3 * 4096 + 1];
    let tree = MerkleTree::build(&content);
    let proof = tree.proof(1).unwrap();
    let (result, count) =
        allocations(|| verify_block(&tree.id(), tree.len(), 1, &content[4096..8192], &proof));
    assert_eq!(result, Ok(()));
    assert_eq!(count, 0);
}

/// Plus haut niveau d'octets vivants pendant `run`, au-dessus de ceux
/// d'avant, sur ce fil.
fn peak_bytes<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(base));
    let value = run();
    let peak = PEAK.with(Cell::get);
    (value, peak - base)
}

/// Paquet de hello augmenté d'une ressource de `size` octets.
fn package_with_resource(size: usize) -> (Vec<u8>, usize) {
    let content: Vec<u8> = (0..size).map(|i| u8::try_from(i % 253).unwrap()).collect();
    let mut card = example_card(0).unwrap();
    card.entries.push(Entry {
        path: "share/gros".to_owned(),
        kind: EntryKind::Resource,
        size: size as u64,
        id: CrystalId::of(&content),
    });
    let mut contents = example_contents(0);
    contents.push((CrystalId::of(&content), &content));
    let envelope = package::empty_envelope().unwrap();
    let bytes = package::write_to_vec(&envelope, &card, &contents).unwrap();
    (bytes, card.encode().unwrap().len())
}

#[test]
fn package_read_allocates_in_the_size_of_the_card_only() {
    let sizes: &[usize] = if cfg!(miri) {
        &[1, 9_000]
    } else {
        &[1, 1 << 20, 16 << 20]
    };
    let mut seen = Vec::new();
    for &size in sizes {
        let (bytes, card_len) = package_with_resource(size);
        let (result, allocated) = peak_bytes(|| package::verify(&bytes));
        assert!(result.is_ok());
        // Au plus haut : fiche lue et décodée, enveloppe, liste des
        // cristaux (quelques fois la taille de la fiche), et le calcul en
        // flux d'un seul cristal à la fois (un bloc et 128 empreintes par
        // niveau, 40 Kio au plus) ; jamais le contenu d'un cristal.
        assert!(
            allocated <= 16 * card_len + (40 << 10),
            "{allocated} octets alloués pour un paquet de {} octets (fiche de {card_len})",
            bytes.len()
        );
        seen.push(allocated);
    }
    // Indépendant de la taille des cristaux à profondeur d'arbre égale
    // (1 Mio et 16 Mio ont deux niveaux de nœuds) : le contenu n'est
    // jamais gardé.
    if !cfg!(miri) {
        assert_eq!(seen[1], seen[2], "{seen:?}");
    }
}

#[test]
fn hostile_package_lengths_allocate_nothing_big() {
    // Enveloppe et fiche annoncées à la borne, sans les octets : rien
    // n'est alloué au-delà de ce qui a été lu.
    let mut bytes = b"GEODE\0\x01\x00".to_vec();
    bytes.extend_from_slice(&(1u32 << 20).to_le_bytes());
    let (result, allocated) = peak_bytes(|| package::verify(&bytes));
    assert_eq!(result.unwrap_err(), package::PackageError::Truncated);
    assert!(allocated < 4096, "{allocated}");
}
