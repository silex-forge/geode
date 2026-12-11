// Tests des clés et signatures : paniquer est leur façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::fabrique::{FakePostQuantum, TestKey};
use alloc::vec;
use ed25519_dalek::{Signer as _, SigningKey};

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// RFC 8032, section 7.1, TEST 1 à 3 : clé secrète, clé publique,
/// message, signature.
const RFC8032: [(&str, &str, &[u8], &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        b"",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        &[0x72],
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        &[0xaf, 0x82],
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

fn rfc_signature(key: &PublicKey, sig: [u8; 64]) -> Signature {
    Signature {
        key: *key.id(),
        ed25519: sig,
        post_quantum: vec![],
    }
}

#[test]
fn rfc8032_vectors_sign_and_verify() {
    for (secret, public, msg, sig) in RFC8032 {
        let signing = SigningKey::from_bytes(&unhex(secret));
        assert_eq!(signing.verifying_key().to_bytes(), unhex::<32>(public));
        assert_eq!(signing.sign(msg).to_bytes(), unhex::<64>(sig));
        let key = PublicKey::new(unhex(public), None).unwrap();
        assert!(verify(
            &key,
            msg,
            &rfc_signature(&key, unhex(sig)),
            &Unavailable
        ));
    }
}

#[test]
fn rfc8032_vectors_refuse_any_flipped_bit() {
    let (_, public, msg, sig) = RFC8032[2];
    let key = PublicKey::new(unhex(public), None).unwrap();
    let good: [u8; 64] = unhex(sig);
    for i in [0, 31, 32, 63] {
        let mut bad = good;
        bad[i] ^= 1;
        assert!(!verify(&key, msg, &rfc_signature(&key, bad), &Unavailable));
    }
    assert!(!verify(
        &key,
        &[0xaf, 0x83],
        &rfc_signature(&key, good),
        &Unavailable
    ));
    let other = PublicKey::new(unhex(RFC8032[0].1), None).unwrap();
    let mut signature = rfc_signature(&key, good);
    signature.key = *other.id();
    assert!(!verify(&other, msg, &signature, &Unavailable));
}

#[test]
fn non_canonical_s_is_refused() {
    // S + ℓ (ℓ = ordre du groupe) : même équation, encodage non canonique,
    // refusé par la vérification stricte (malléabilité).
    let (_, public, msg, sig) = RFC8032[0];
    let key = PublicKey::new(unhex(public), None).unwrap();
    let mut bad: [u8; 64] = unhex(sig);
    let ell: [u8; 32] = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(bad[32 + i]) + u16::from(ell[i]) + carry;
        bad[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert!(!verify(&key, msg, &rfc_signature(&key, bad), &Unavailable));
}

#[test]
fn invalid_and_weak_keys_are_refused() {
    // Identité du groupe (ordre 1) : point valide mais faible.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(PublicKey::new(identity, None), Err(Error::InvalidKey));
    // y = 2 n'est sur aucune courbe d'Edwards de Curve25519.
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2;
    assert_eq!(PublicKey::new(off_curve, None), Err(Error::InvalidKey));
}

fn encoded(key: &PublicKey) -> Vec<u8> {
    canon::encode(|w| key.write(w)).unwrap()
}

#[test]
fn keys_roundtrip_and_ids_are_recomputed() {
    let provisional = TestKey::new("a").public();
    let hybrid = TestKey::hybrid("a").public();
    assert_eq!(provisional.scheme(), Scheme::Ed25519Provisional);
    assert_eq!(hybrid.scheme(), Scheme::Hybrid);
    assert_eq!(provisional.ed25519(), hybrid.ed25519());
    assert_ne!(provisional.id(), hybrid.id());
    assert!(provisional.post_quantum().is_none());
    assert!(hybrid.post_quantum().is_some());
    for key in [provisional, hybrid] {
        let bytes = encoded(&key);
        assert_eq!(
            bytes.len(),
            if key.post_quantum().is_some() { 65 } else { 33 }
        );
        assert_eq!(bytes[0], key.scheme().code());
        let read = canon::decode(&bytes, |r| Ok(PublicKey::read(r)))
            .unwrap()
            .unwrap();
        assert_eq!(read, key);
        let mut h = Sha256::new();
        h.update(b"geode/v1/key");
        h.update(&bytes);
        assert_eq!(read.id(), &h.finalize());
    }
}

#[test]
fn unknown_schemes_are_refused() {
    let mut bytes = encoded(&TestKey::new("a").public());
    for code in [0, 3, 255] {
        bytes[0] = code;
        let read = PublicKey::read(&mut Reader::new(&bytes));
        assert_eq!(read, Err(Error::UnsupportedScheme { found: code }));
    }
}

#[test]
fn signature_post_quantum_lengths() {
    for (len, ok) in [
        (0, true),
        (1, false),
        (SLH_DSA_SIGNATURE_LEN - 1, false),
        (SLH_DSA_SIGNATURE_LEN, true),
        (SLH_DSA_SIGNATURE_LEN + 1, false),
    ] {
        let signature = Signature {
            key: [1; 32],
            ed25519: [2; 64],
            post_quantum: vec![3; len],
        };
        let bytes = canon::encode(|w| signature.write(w)).unwrap();
        let read = Signature::read(&mut Reader::new(&bytes));
        if ok {
            assert_eq!(read, Ok(signature));
        } else {
            assert_eq!(read, Err(Error::SignatureLength { found: len as u64 }));
        }
    }
}

#[test]
fn hybrid_needs_both_halves() {
    let key = TestKey::hybrid("h");
    let public = key.public();
    let good = key.sign("root", b"corps");
    let msg = message("root", b"corps").unwrap();
    assert!(verify(&public, &msg, &good, &FakePostQuantum));
    // Sans implantation post-quantique : refus (échec fermé).
    assert!(!verify(&public, &msg, &good, &Unavailable));
    // Moitié post-quantique absente, ou fausse.
    let mut missing = good.clone();
    missing.post_quantum.clear();
    assert!(!verify(&public, &msg, &missing, &FakePostQuantum));
    let mut wrong = good.clone();
    wrong.post_quantum[100] ^= 1;
    assert!(!verify(&public, &msg, &wrong, &FakePostQuantum));
    let mut short = good.clone();
    short.post_quantum.pop();
    assert!(!verify(&public, &msg, &short, &FakePostQuantum));
    // Moitié Ed25519 fausse, post-quantique juste.
    let mut classical = good;
    classical.ed25519[0] ^= 1;
    assert!(!verify(&public, &msg, &classical, &FakePostQuantum));
}

#[test]
fn provisional_refuses_a_post_quantum_half() {
    let key = TestKey::new("p");
    let msg = message("root", b"corps").unwrap();
    let mut signature = key.sign("root", b"corps");
    assert!(verify(&key.public(), &msg, &signature, &FakePostQuantum));
    signature.post_quantum = vec![0; SLH_DSA_SIGNATURE_LEN];
    assert!(!verify(&key.public(), &msg, &signature, &FakePostQuantum));
}

#[test]
fn domains_separate_roles() {
    let key = TestKey::new("k");
    let signature = key.sign("snapshot", b"corps");
    let as_timestamp = message("timestamp", b"corps").unwrap();
    assert!(!verify(
        &key.public(),
        &as_timestamp,
        &signature,
        &Unavailable
    ));
    let msg = message("snapshot", b"corps").unwrap();
    assert!(verify(&key.public(), &msg, &signature, &Unavailable));
    // Le message est le domaine préfixé puis l'empreinte du corps.
    let expected = canon::encode(|w| {
        w.str("geode/v1/snapshot")?;
        w.fixed(&sha256(b"corps"))
    })
    .unwrap();
    assert_eq!(msg, expected);
}

fn keys(n: usize) -> Vec<PublicKey> {
    (0..n)
        .map(|i| TestKey::new(&alloc::format!("k{i}")).public())
        .collect()
}

#[test]
fn role_bounds_and_thresholds() {
    assert_eq!(RoleKeys::new(0, keys(1)), Err(Error::BadThreshold));
    assert_eq!(RoleKeys::new(2, keys(1)), Err(Error::BadThreshold));
    assert_eq!(RoleKeys::new(1, vec![]), Err(Error::BadThreshold));
    let full = RoleKeys::new(16, keys(MAX_ROLE_KEYS)).unwrap();
    assert_eq!(full.threshold(), 16);
    assert_eq!(full.keys().len(), 16);
    assert_eq!(
        RoleKeys::new(1, keys(MAX_ROLE_KEYS + 1)),
        Err(Error::TooMany {
            list: List::RoleKeys,
            found: 17
        })
    );
    let mut twice = keys(2);
    twice.push(twice[0].clone());
    assert_eq!(
        RoleKeys::new(1, twice),
        Err(Error::NotSorted {
            list: List::RoleKeys
        })
    );
}

#[test]
fn role_roundtrip_and_read_refusals() {
    let role = RoleKeys::new(2, keys(3)).unwrap();
    let bytes = canon::encode(|w| role.write(w)).unwrap();
    assert_eq!(bytes[0], 2);
    assert_eq!(bytes[1], 3);
    let read = canon::decode(&bytes, |r| Ok(RoleKeys::read(r))).unwrap();
    assert_eq!(read, Ok(role.clone()));
    // Compte au-delà de la borne : refusé avant de lire la moindre clé.
    let too_many = [1, 17];
    assert_eq!(
        RoleKeys::read(&mut Reader::new(&too_many)),
        Err(Error::TooMany {
            list: List::RoleKeys,
            found: 17
        })
    );
    // Compte à la borne, sans clés derrière : troncature.
    assert!(matches!(
        RoleKeys::read(&mut Reader::new(&[1, 16])),
        Err(Error::Canon(_))
    ));
    // Clés dans le désordre.
    let mut swapped = vec![2, 3];
    let mut parts: Vec<Vec<u8>> = role.keys().iter().map(encoded).collect();
    parts.swap(0, 1);
    parts.iter().for_each(|p| swapped.extend_from_slice(p));
    assert_eq!(
        RoleKeys::read(&mut Reader::new(&swapped)),
        Err(Error::NotSorted {
            list: List::RoleKeys
        })
    );
}

#[test]
fn same_keys_compares_key_sets() {
    let a = RoleKeys::new(1, keys(2)).unwrap();
    let b = RoleKeys::new(2, keys(2)).unwrap();
    let c = RoleKeys::new(1, keys(3)).unwrap();
    assert!(a.same_keys(&b));
    assert!(!a.same_keys(&c));
}

#[test]
fn a_key_counts_once_and_strangers_do_not_count() {
    let signers: Vec<TestKey> = (0..3)
        .map(|i| TestKey::new(&alloc::format!("k{i}")))
        .collect();
    let role = RoleKeys::new(2, signers.iter().map(TestKey::public).collect()).unwrap();
    let msg = message("root", b"corps").unwrap();
    let sign = |k: &TestKey| k.sign("root", b"corps");
    let one = sign(&signers[0]);
    assert_eq!(
        role.count_valid(&msg, core::slice::from_ref(&one), &Unavailable),
        1
    );
    assert_eq!(
        role.count_valid(&msg, &[one.clone(), one.clone()], &Unavailable),
        1
    );
    let stranger = sign(&TestKey::new("intrus"));
    assert_eq!(
        role.count_valid(&msg, &[one.clone(), stranger], &Unavailable),
        1
    );
    let all: Vec<Signature> = signers.iter().map(sign).collect();
    assert_eq!(role.count_valid(&msg, &all, &Unavailable), 3);
    let mut bad = sign(&signers[1]);
    bad.ed25519[5] ^= 1;
    assert_eq!(role.count_valid(&msg, &[bad, one], &Unavailable), 1);
}

#[test]
fn scheme_codes() {
    assert_eq!(Scheme::Hybrid.code(), 1);
    assert_eq!(Scheme::Ed25519Provisional.code(), 2);
}

#[test]
fn hybrid_key_never_verifies_while_the_post_quantum_half_is_missing() {
    // Écart provisoire (Q1) : aucune implantation Rust auditée de
    // SLH-DSA au 2026-12-11. Tant que l'implantation est `Unavailable`,
    // une clé déclarée hybride ne vérifie **jamais**, quelle que soit la
    // seconde moitié présentée : juste, absente, nulle ou de mauvaise
    // taille. Le seuil d'un rôle hybride n'est donc jamais atteint.
    let keys = [TestKey::hybrid("a"), TestKey::hybrid("b")];
    let msg = message("root", b"corps").unwrap();
    let mut presented = vec![];
    for key in &keys {
        let good = key.sign("root", b"corps");
        assert!(verify(&key.public(), &msg, &good, &FakePostQuantum));
        let mut absent = good.clone();
        absent.post_quantum.clear();
        let mut zeros = good.clone();
        zeros.post_quantum = vec![0; SLH_DSA_SIGNATURE_LEN];
        let mut long = good.clone();
        long.post_quantum.push(0);
        for candidate in [&good, &absent, &zeros, &long] {
            assert!(!verify(&key.public(), &msg, candidate, &Unavailable));
        }
        presented.push(good);
    }
    let hybrid = RoleKeys::new(1, keys.iter().map(TestKey::public).collect()).unwrap();
    assert_eq!(hybrid.count_valid(&msg, &presented, &FakePostQuantum), 2);
    assert_eq!(hybrid.count_valid(&msg, &presented, &Unavailable), 0);
}
