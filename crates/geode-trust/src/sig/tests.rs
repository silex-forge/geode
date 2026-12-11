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

// Relecture de G.3, I-1 : un secret `a`, deux clés publiées, `A = aB` et
// `A' = A + T` (T de 8-torsion). Constantes engendrées par la preuve du
// relecteur (`geode-review-g3/preuves/tests/p1_cles_torsion.rs`), signature
// de `A'` forgée avec le seul `a` sur `message("targets", b"corps")`.
const HONEST: &str = "b0c3a553183d5f56452571ba51ecc065d0618323eca0b54ae07791a3f42cec0b";
const MIXED: &str = "ba93879babf7ce6de86de7c220bcd7bdc40e152d414d3147ff76354a3c8abb49";
const SIG_HONEST: &str = "cf17f234f73326dd233a593f88546d88a00deb9bcad2f6a4064b24f2fcb7daf8\
                          0924466fd756b9a5e4b5f74375ddd768c0f9e2442f720817853dcec7cac48308";
const SIG_MIXED: &str = "0b3c0b2a88a1f95e7837c36ee78be4b87feb4bde74e8998b117a9529f85d27b5\
                         f9ab2b540a6e89adb44c99bd8d75e7b8bb872fbd5acf7f32f0394f870c7e060d";

#[test]
fn a_key_with_a_torsion_component_is_refused() {
    let msg = message("targets", b"corps").unwrap();
    let honest: [u8; 32] = unhex(HONEST);
    let mixed: [u8; 32] = unhex(MIXED);
    // Le vecteur est réel : `verify_strict` seul accepte les deux
    // signatures d'un même secret sous deux clés.
    for (public, sig) in [(&honest, SIG_HONEST), (&mixed, SIG_MIXED)] {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(public).unwrap();
        assert!(!vk.is_weak());
        let sig = ed25519_dalek::Signature::from_bytes(&unhex::<64>(sig));
        assert!(vk.verify_strict(&msg, &sig).is_ok());
    }
    // Géode refuse la clé mixte : un seuil de 2 ne s'atteint plus avec un
    // seul secret.
    assert!(PublicKey::new(honest, None).is_ok());
    assert_eq!(PublicKey::new(mixed, None), Err(Error::InvalidKey));
    let mut bytes = vec![Scheme::Ed25519Provisional.code()];
    bytes.extend_from_slice(&mixed);
    assert_eq!(
        PublicKey::read(&mut Reader::new(&bytes)),
        Err(Error::InvalidKey)
    );
    // Les huit points de torsion purs sont refusés aussi.
    for t in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ] {
        assert_eq!(PublicKey::new(unhex(t), None), Err(Error::InvalidKey));
    }
}

#[test]
fn non_canonical_encodings_are_refused() {
    // Relecture de G.3, M-1 : `y + p` (y < 19) décodait pour dix valeurs
    // de `y` ; une valeur, un encodage (D3), y compris pour les clés.
    for y in 0u8..19 {
        let mut non_canonical = [0xffu8; 32];
        non_canonical[0] = 0xed + y;
        non_canonical[31] = 0x7f;
        assert_eq!(PublicKey::new(non_canonical, None), Err(Error::InvalidKey));
        // Même chose avec le bit de signe.
        non_canonical[31] = 0xff;
        assert_eq!(PublicKey::new(non_canonical, None), Err(Error::InvalidKey));
    }
    // Une clé engendrée reste admise sous son seul encodage canonique.
    let key = TestKey::new("canonique").public();
    assert!(PublicKey::new(*key.ed25519(), None).is_ok());
}

#[test]
fn keys_sharing_a_half_never_count_twice() {
    // Relecture de G.3, S-5 : `(ed, pq)` et `(ed, —)` ont deux identifiants
    // mais une seule moitié Ed25519 ; deux clés hybrides peuvent partager
    // la moitié post-quantique. Un rôle refuse de les lister ensemble.
    let provisional = TestKey::new("partage").public();
    let hybrid = TestKey::hybrid("partage").public();
    assert_eq!(
        RoleKeys::new(1, vec![provisional.clone(), hybrid.clone()]),
        Err(Error::KeyReused)
    );
    let other_ed = TestKey::hybrid("autre").public();
    let same_pq = PublicKey::new(*other_ed.ed25519(), hybrid.post_quantum().copied()).unwrap();
    assert_eq!(
        RoleKeys::new(1, vec![hybrid.clone(), same_pq]),
        Err(Error::KeyReused)
    );
    assert!(RoleKeys::new(1, vec![hybrid, other_ed]).is_ok());
    assert!(provisional.shares_half(&TestKey::hybrid("partage").public()));
    assert!(!provisional.shares_half(&TestKey::new("x").public()));
}

/// Politique « hybride exigé » pour les tests.
struct RequireHybrid;

impl PostQuantum for RequireHybrid {
    fn verify(&self, public: &[u8; SLH_DSA_PUBLIC_LEN], message: &[u8], signature: &[u8]) -> bool {
        FakePostQuantum.verify(public, message, signature)
    }
    fn requires_hybrid(&self) -> bool {
        true
    }
}

#[test]
fn a_hybrid_policy_refuses_provisional_keys() {
    // Relecture de G.3, S-5 : quand l'implantation post-quantique existe,
    // un client peut refuser toute clé provisoire (Ed25519 seul).
    let msg = message("root", b"corps").unwrap();
    let provisional = TestKey::new("p");
    let signature = provisional.sign("root", b"corps");
    assert!(verify(
        &provisional.public(),
        &msg,
        &signature,
        &FakePostQuantum
    ));
    assert!(!verify(
        &provisional.public(),
        &msg,
        &signature,
        &RequireHybrid
    ));
    let hybrid = TestKey::hybrid("h");
    let signature = hybrid.sign("root", b"corps");
    assert!(verify(&hybrid.public(), &msg, &signature, &RequireHybrid));
    assert!(!Unavailable.requires_hybrid());
    assert!(!FakePostQuantum.requires_hybrid());
}
