//! Tâche 7 du jalon G.1 : bornes vérifiées avant toute allocation.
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
use geode_format::merkle::{MerkleTree, verify_block};
use geode_fuzz::schema::Doc;

/// Allocateur du système qui compte les allocations du fil courant.
struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY : chaque méthode délègue à `System` avec les mêmes arguments,
// donc en respecte le contrat ; le compteur est une `Cell` propre au fil,
// sans allocation (initialisée par `const`).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY : contrat de `GlobalAlloc::alloc`, transmis tel quel.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY : `ptr` vient de `System.alloc` avec `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY : contrat de `GlobalAlloc::alloc_zeroed`, transmis tel quel.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY : contrat de `GlobalAlloc::realloc`, transmis tel quel.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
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
