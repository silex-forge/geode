// Tests des métadonnées : paniquer est leur façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::fabrique::{APP, Fabrique, PUBLISHER, TestKey, role};
use crate::sig::{SLH_DSA_SIGNATURE_LEN, Unavailable};
use alloc::format;
use alloc::vec;

fn header(version: u64) -> Header {
    Header {
        version,
        issued: 10,
        expires: 20,
    }
}

fn s(text: &str) -> String {
    text.to_string()
}

#[test]
fn role_codes_roundtrip_and_domains() {
    for (role, code, name) in [
        (RoleKind::Root, 1, "root"),
        (RoleKind::Targets, 2, "targets"),
        (RoleKind::Snapshot, 3, "snapshot"),
        (RoleKind::Timestamp, 4, "timestamp"),
        (RoleKind::Publisher, 5, "publisher"),
    ] {
        assert_eq!(role.code(), code);
        assert_eq!(RoleKind::from_code(code), Some(role));
        assert_eq!(domain(role), name);
    }
    assert_eq!(RoleKind::from_code(0), None);
    assert_eq!(RoleKind::from_code(6), None);
    assert_eq!(publisher_domain("exemple"), "publisher/exemple");
}

fn envelope(body: &[u8], signatures: &[Signature]) -> Vec<u8> {
    canon::encode(|w| {
        w.u16(ENVELOPE_VERSION)?;
        w.bytes(body)?;
        w.u8(u8::try_from(signatures.len()).unwrap())?;
        signatures.iter().try_for_each(|s| s.write(w))
    })
    .unwrap()
}

fn signature(key: u8) -> Signature {
    Signature {
        key: [key; 32],
        ed25519: [0; 64],
        post_quantum: vec![],
    }
}

#[test]
fn signed_roundtrip_sorts_signatures() {
    let signed = Signed {
        body: vec![1, 2, 3],
        signatures: vec![signature(2), signature(1)],
    };
    let bytes = signed.encode().unwrap();
    assert_eq!(bytes, envelope(&[1, 2, 3], &[signature(1), signature(2)]));
    let read = Signed::decode(&bytes, RoleKind::Root, MAX_ROOT_LEN).unwrap();
    assert_eq!(read.body, vec![1, 2, 3]);
    assert_eq!(read.signatures, vec![signature(1), signature(2)]);
}

#[test]
fn signed_refusals() {
    let max = |bytes: &[u8]| bytes.len() as u64;
    let bytes = envelope(&[9], &[signature(1)]);
    assert!(Signed::decode(&bytes, RoleKind::Timestamp, max(&bytes)).is_ok());
    assert_eq!(
        Signed::decode(&bytes, RoleKind::Timestamp, max(&bytes) - 1),
        Err(Error::TooLarge {
            role: RoleKind::Timestamp,
            max: max(&bytes) - 1
        })
    );
    let twice = envelope(&[9], &[signature(1), signature(1)]);
    assert_eq!(
        Signed::decode(&twice, RoleKind::Root, MAX_ROOT_LEN),
        Err(Error::NotSorted {
            list: List::Signatures
        })
    );
    let disorder = envelope(&[9], &[signature(2), signature(1)]);
    assert_eq!(
        Signed::decode(&disorder, RoleKind::Root, MAX_ROOT_LEN),
        Err(Error::NotSorted {
            list: List::Signatures
        })
    );
    // Relecture G.3, M-4 : 16 signatures au plus pour un rôle en ligne ou
    // délégué, 32 (`2 × MAX_ROLE_KEYS`) pour `root`, qui doit pouvoir
    // passer de 16 clés à 16 autres (deux seuils de 9 : 18 signatures).
    for (role, max) in [
        (RoleKind::Timestamp, MAX_SIGNATURES),
        (RoleKind::Snapshot, MAX_SIGNATURES),
        (RoleKind::Targets, MAX_SIGNATURES),
        (RoleKind::Publisher, MAX_SIGNATURES),
        (RoleKind::Root, MAX_ROOT_SIGNATURES),
    ] {
        assert_eq!(max_signatures(role), max);
        let count = u8::try_from(max).unwrap();
        let full: Vec<Signature> = (0..count).map(signature).collect();
        assert!(Signed::decode(&envelope(&[9], &full), role, MAX_ROOT_LEN).is_ok());
        // Un de plus : refusé avant de lire la moindre signature.
        let mut over = envelope(&[9], &[]);
        *over.last_mut().unwrap() = count + 1;
        assert_eq!(
            Signed::decode(&over, role, MAX_ROOT_LEN),
            Err(Error::TooMany {
                list: List::Signatures,
                found: max as u64 + 1
            })
        );
    }
    assert_eq!(MAX_ROOT_SIGNATURES, 2 * crate::sig::MAX_ROLE_KEYS);
    let widest: Vec<Signature> = (0..32).map(signature).collect();
    assert!(
        Signed {
            body: vec![],
            signatures: widest
        }
        .encode()
        .is_ok()
    );
    let over: Vec<Signature> = (0..33).map(signature).collect();
    assert_eq!(
        Signed {
            body: vec![],
            signatures: over
        }
        .encode(),
        Err(Error::TooMany {
            list: List::Signatures,
            found: 33
        })
    );
    assert_eq!(
        Signed {
            body: vec![],
            signatures: vec![signature(1), signature(1)]
        }
        .encode(),
        Err(Error::NotSorted {
            list: List::Signatures
        })
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        Signed::decode(&trailing, RoleKind::Root, MAX_ROOT_LEN),
        Err(Error::Canon(CanonError::TrailingBytes { remaining: 1 }))
    );
    let mut version = bytes;
    version[0] = 2;
    assert_eq!(
        Signed::decode(&version, RoleKind::Root, MAX_ROOT_LEN),
        Err(Error::Canon(CanonError::UnsupportedVersion {
            found: 2,
            supported: 1
        }))
    );
}

#[test]
fn signed_verify_counts_against_threshold() {
    let keys: Vec<TestKey> = (0..3).map(|i| TestKey::new(&format!("r{i}"))).collect();
    let role = role(2, &keys.iter().collect::<Vec<_>>());
    let body = vec![4, 5];
    let sign = |k: &TestKey| k.sign("root", &body);
    let one = Signed {
        body: body.clone(),
        signatures: vec![sign(&keys[0])],
    };
    assert_eq!(
        one.verify(RoleKind::Root, "root", &role, &Unavailable),
        Err(Error::Threshold {
            role: RoleKind::Root,
            valid: 1,
            needed: 2
        })
    );
    let two = Signed {
        body: body.clone(),
        signatures: vec![sign(&keys[0]), sign(&keys[2])],
    };
    assert_eq!(
        two.verify(RoleKind::Root, "root", &role, &Unavailable),
        Ok(())
    );
    assert_eq!(
        two.verify(RoleKind::Targets, "targets", &role, &Unavailable),
        Err(Error::Threshold {
            role: RoleKind::Targets,
            valid: 0,
            needed: 2
        })
    );
}

fn timestamp_body(header: Header) -> Vec<u8> {
    canon::encode(|w| {
        header.write(w, RoleKind::Timestamp)?;
        MetaRef {
            version: 1,
            length: 1,
            digest: [0; 32],
        }
        .write(w)
    })
    .unwrap()
}

#[test]
fn header_rules() {
    let ok = Header {
        version: 1,
        issued: 5,
        expires: 5,
    };
    assert_eq!(Timestamp::decode(&timestamp_body(ok)).unwrap().header, ok);
    for bad in [Header { version: 0, ..ok }, Header { issued: 6, ..ok }] {
        assert_eq!(
            Timestamp::decode(&timestamp_body(bad)),
            Err(Error::InvalidField)
        );
        let timestamp = Timestamp {
            header: bad,
            snapshot: MetaRef::of(1, b"x"),
        };
        assert_eq!(timestamp.encode(), Err(Error::InvalidField));
    }
    let mut wrong = timestamp_body(ok);
    wrong[2] = RoleKind::Snapshot.code();
    assert_eq!(
        Timestamp::decode(&wrong),
        Err(Error::WrongRole {
            expected: RoleKind::Timestamp,
            found: RoleKind::Snapshot
        })
    );
    wrong[2] = 9;
    assert_eq!(Timestamp::decode(&wrong), Err(Error::InvalidField));
    let mut schema = timestamp_body(ok);
    schema[0] = 2;
    assert!(matches!(
        Timestamp::decode(&schema),
        Err(Error::Canon(CanonError::UnsupportedVersion { .. }))
    ));
}

#[test]
fn every_role_checks_its_header_on_encode() {
    let f = Fabrique::honest();
    let bad = Header {
        version: 0,
        issued: 1,
        expires: 1,
    };
    let mut root = f.root.clone();
    root.header = bad;
    assert_eq!(root.encode(), Err(Error::InvalidField));
    let mut targets = f.targets.clone();
    targets.header = bad;
    assert_eq!(targets.encode(), Err(Error::InvalidField));
    let mut publisher = f.publisher.clone();
    publisher.header = bad;
    assert_eq!(publisher.encode(), Err(Error::InvalidField));
    let mut snapshot = f.snapshot.clone().unwrap();
    snapshot.header = bad;
    assert_eq!(snapshot.encode(), Err(Error::InvalidField));
}

#[test]
fn bodies_roundtrip() {
    let f = Fabrique::honest();
    let root = f.root.encode().unwrap();
    assert_eq!(Root::decode(&root).unwrap(), f.root);
    let targets = f.targets.encode().unwrap();
    assert_eq!(Targets::decode(&targets).unwrap(), f.targets);
    let publisher = f.publisher.encode().unwrap();
    assert_eq!(Publisher::decode(&publisher).unwrap(), f.publisher);
    let snapshot = f.snapshot.clone().unwrap();
    assert_eq!(
        Snapshot::decode(&snapshot.encode().unwrap()).unwrap(),
        snapshot
    );
    let timestamp = f.timestamp.unwrap();
    assert_eq!(
        Timestamp::decode(&timestamp.encode().unwrap()).unwrap(),
        timestamp
    );
    // Un corps d'un rôle n'est pas lu comme un autre.
    assert!(matches!(
        Targets::decode(&root),
        Err(Error::WrongRole { .. })
    ));
}

#[test]
fn root_refuses_a_key_in_two_roles() {
    let f = Fabrique::honest();
    let mut root = f.root.clone();
    root.snapshot = role(1, &[&f.timestamp_key]);
    assert_eq!(root.encode(), Err(Error::KeyReused));
    let bytes = canon::encode(|w| {
        root.header.write(w, RoleKind::Root)?;
        root.roles().iter().try_for_each(|r| r.write(w))
    })
    .unwrap();
    assert_eq!(Root::decode(&bytes), Err(Error::KeyReused));
}

#[test]
fn prefixes_and_display_names() {
    assert!(is_prefix("org.exemple."));
    assert!(!is_prefix("org.exemple"));
    assert!(!is_prefix("org..exemple."));
    assert!(!is_prefix("."));
    assert!(is_display("Exemple et fils"));
    assert!(is_display(&"é".repeat(32)));
    assert!(!is_display(&"a".repeat(MAX_DISPLAY_LEN + 1)));
    assert!(is_display(&"a".repeat(MAX_DISPLAY_LEN)));
    assert!(!is_display(""));
    assert!(!is_display("a\u{7}b"));
    assert!(!is_display("a\u{85}b"));
}

/// Relecture G.3, M-7 (preuve p9 retournée) : contrôles bidirectionnels,
/// caractères invisibles et espaces trompeuses sont refusés dans un nom
/// affiché d'éditeur.
#[test]
fn display_names_refuse_bidi_and_invisible_characters() {
    assert!(!is_display("Silex\u{202E}leiciffo"));
    assert!(!is_display("Si\u{200B}lex"));
    assert!(!is_display("\u{2066}Silex\u{2069}"));
    assert!(!is_display("Silex\u{00A0}officiel"));
    assert!(!is_display("Silex\u{FE0F}"));
    // Espaces : une seule entre deux mots, aucune aux bords.
    assert!(!is_display(" Silex"));
    assert!(!is_display("Silex "));
    assert!(!is_display("Silex  officiel"));
    assert!(!is_display(" "));
    assert!(is_display("Silex officiel"));
    assert!(is_display("Société ﺍﻟﻌﺮﺑﻴﺔ"));
}

fn delegation(name: &str, prefixes: &[&str], key: &TestKey) -> Delegation {
    Delegation {
        name: s(name),
        display: s("Nom"),
        epoch: 0,
        prefixes: prefixes.iter().map(|p| s(p)).collect(),
        keys: role(1, &[key]),
    }
}

fn targets(delegations: Vec<Delegation>, withdrawn: Vec<Withdrawn>) -> Targets {
    Targets {
        header: header(1),
        delegations,
        withdrawn,
    }
}

fn check_both(t: &Targets, expected: Error) {
    assert_eq!(t.encode(), Err(expected));
    let bytes = canon::encode(|w| {
        t.header.write(w, RoleKind::Targets)?;
        write_count(w, t.delegations.len())?;
        t.delegations.iter().try_for_each(|d| d.write(w))?;
        write_count(w, t.withdrawn.len())?;
        t.withdrawn.iter().try_for_each(|item| {
            w.str(&item.id)?;
            w.u64(item.release)
        })
    })
    .unwrap();
    assert_eq!(Targets::decode(&bytes), Err(expected));
}

#[test]
fn targets_refusals() {
    let k = TestKey::new("e");
    let ok = targets(vec![delegation("a", &["org.a."], &k)], vec![]);
    assert!(Targets::decode(&ok.encode().unwrap()).is_ok());
    let invalid = |d: Delegation| check_both(&targets(vec![d], vec![]), Error::InvalidName);
    invalid(delegation("A", &["org.a."], &k));
    invalid(delegation("a", &["org.a"], &k));
    let mut d = delegation("a", &["org.a."], &k);
    d.display = String::new();
    invalid(d);
    check_both(
        &targets(vec![delegation("a", &[], &k)], vec![]),
        Error::Empty {
            list: List::Prefixes,
        },
    );
    check_both(
        &targets(vec![delegation("a", &["org.b.", "org.a."], &k)], vec![]),
        Error::NotSorted {
            list: List::Prefixes,
        },
    );
    let names: Vec<String> = (0..17).map(|i| format!("org.p{i:02}.")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(
        targets(vec![delegation("a", &refs[..16], &k)], vec![])
            .encode()
            .is_ok()
    );
    let seventeen = targets(vec![delegation("a", &refs, &k)], vec![]);
    assert_eq!(
        seventeen.encode(),
        Err(Error::TooMany {
            list: List::Prefixes,
            found: 17
        })
    );
    check_both(
        &seventeen,
        Error::TooMany {
            list: List::Prefixes,
            found: 17,
        },
    );
    check_both(
        &targets(
            vec![
                delegation("b", &["org.b."], &k),
                delegation("a", &["org.a."], &k),
            ],
            vec![],
        ),
        Error::NotSorted {
            list: List::Delegations,
        },
    );
    check_both(
        &targets(
            vec![
                delegation("a", &["org.exemple."], &k),
                delegation("b", &["org.exemple.jeux."], &k),
            ],
            vec![],
        ),
        Error::PrefixOverlap,
    );
    let w = |id: &str, release| Withdrawn { id: s(id), release };
    check_both(&targets(vec![], vec![w("Org.a", 1)]), Error::InvalidName);
    check_both(&targets(vec![], vec![w("org.a", 0)]), Error::InvalidField);
    check_both(
        &targets(vec![], vec![w("org.a", 2), w("org.a", 1)]),
        Error::NotSorted {
            list: List::Withdrawn,
        },
    );
    assert!(
        targets(vec![], vec![w("org.a", 1), w("org.a", 2), w("org.b", 1)])
            .encode()
            .is_ok()
    );
}

#[test]
fn targets_neighbouring_prefixes_do_not_overlap() {
    let k = TestKey::new("e");
    let t = targets(
        vec![
            delegation("a", &["org.ex.", "org.exemple."], &k),
            delegation("b", &["org.exemples."], &TestKey::new("f")),
        ],
        vec![],
    );
    assert!(Targets::decode(&t.encode().unwrap()).is_ok());
    assert_eq!(t.delegation_for("org.exemples.x").unwrap().name, "b");
    assert_eq!(t.delegation_for("org.exemple.x").unwrap().name, "a");
    assert_eq!(t.delegation_for("org.ex.x").unwrap().name, "a");
    assert!(t.delegation_for("org.exemplex").is_none());
}

/// Corps de `targets` qui annonce `n` délégations sans en écrire.
fn announced(n: u32, list: List) -> Vec<u8> {
    canon::encode(|w| {
        header(1).write(w, RoleKind::Targets)?;
        if list == List::Withdrawn {
            w.u32(0)?;
        }
        w.u32(n)
    })
    .unwrap()
}

#[test]
fn targets_counts_are_bounded_before_reading() {
    for list in [List::Delegations, List::Withdrawn] {
        let max = if list == List::Delegations {
            MAX_DELEGATIONS
        } else {
            MAX_WITHDRAWN
        };
        let n = u32::try_from(max).unwrap();
        assert_eq!(
            Targets::decode(&announced(n + 1, list)),
            Err(Error::TooMany {
                list,
                found: u64::from(n + 1)
            })
        );
        assert!(matches!(
            Targets::decode(&announced(n, list)),
            Err(Error::Canon(CanonError::Truncated { .. }))
        ));
        assert!(matches!(
            Targets::decode(&announced(u32::MAX, list)),
            Err(Error::TooMany { .. })
        ));
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn targets_lists_are_bounded_on_encode() {
    let k = TestKey::new("e");
    let many: Vec<Delegation> = (0..=MAX_DELEGATIONS)
        .map(|i| delegation(&format!("p{i:05}"), &[&format!("org.p{i:05}.")], &k))
        .collect();
    assert_eq!(
        targets(many, vec![]).encode(),
        Err(Error::TooMany {
            list: List::Delegations,
            found: 4097
        })
    );
    let withdrawn: Vec<Withdrawn> = (0..=MAX_WITHDRAWN as u64)
        .map(|release| Withdrawn {
            id: s("org.a"),
            release: release + 1,
        })
        .collect();
    assert_eq!(
        targets(vec![], withdrawn).encode(),
        Err(Error::TooMany {
            list: List::Withdrawn,
            found: 4097
        })
    );
}

#[test]
fn withdrawn_lookup() {
    let t = targets(
        vec![],
        vec![
            Withdrawn {
                id: s("org.a"),
                release: 2,
            },
            Withdrawn {
                id: s("org.b"),
                release: 1,
            },
        ],
    );
    assert!(t.is_withdrawn("org.a", 2));
    assert!(!t.is_withdrawn("org.a", 1));
    assert!(!t.is_withdrawn("org.b", 2));
    assert!(t.is_withdrawn("org.b", 1));
}

fn card(id: &str, release: u64, length: u64) -> CardTarget {
    CardTarget {
        id: s(id),
        release,
        length,
        crystal: CrystalId([3; 32]),
    }
}

fn publisher(cards: Vec<CardTarget>) -> Publisher {
    Publisher {
        header: header(1),
        name: s(PUBLISHER),
        cards,
    }
}

fn publisher_both(p: &Publisher, expected: Error) {
    assert_eq!(p.encode(), Err(expected));
    let bytes = canon::encode(|w| {
        p.header.write(w, RoleKind::Publisher)?;
        w.str(&p.name)?;
        write_count(w, p.cards.len())?;
        p.cards.iter().try_for_each(|c| {
            w.str(&c.id)?;
            w.u64(c.release)?;
            w.u64(c.length)?;
            w.fixed(&c.crystal.0)
        })
    })
    .unwrap();
    assert_eq!(Publisher::decode(&bytes), Err(expected));
}

#[test]
fn publisher_refusals() {
    let max = MAX_CARD_LEN as u64;
    let ok = publisher(vec![card(APP, 1, max), card("org.exemple.z", 1, 1)]);
    assert_eq!(Publisher::decode(&ok.encode().unwrap()).unwrap(), ok);
    assert_eq!(ok.card("org.exemple.z").unwrap().length, 1);
    assert!(ok.card("org.exemple.y").is_none());
    publisher_both(&publisher(vec![card(APP, 0, 1)]), Error::InvalidField);
    publisher_both(&publisher(vec![card(APP, 1, 0)]), Error::InvalidField);
    publisher_both(&publisher(vec![card(APP, 1, max + 1)]), Error::InvalidField);
    publisher_both(&publisher(vec![card("x", 1, 1)]), Error::InvalidName);
    let mut named = publisher(vec![]);
    named.name = s("-x");
    publisher_both(&named, Error::InvalidName);
    publisher_both(
        &publisher(vec![card("org.exemple.z", 1, 1), card(APP, 1, 1)]),
        Error::NotSorted { list: List::Cards },
    );
    publisher_both(
        &publisher(vec![card(APP, 1, 1), card(APP, 2, 1)]),
        Error::NotSorted { list: List::Cards },
    );
    let many: Vec<CardTarget> = (0..=MAX_CARDS)
        .map(|i| card(&format!("org.exemple.a{i:05}"), 1, 1))
        .collect();
    assert_eq!(
        publisher(many).encode(),
        Err(Error::TooMany {
            list: List::Cards,
            found: 4097
        })
    );
    let announced = canon::encode(|w| {
        header(1).write(w, RoleKind::Publisher)?;
        w.str(PUBLISHER)?;
        w.u32(4097)
    })
    .unwrap();
    assert_eq!(
        Publisher::decode(&announced),
        Err(Error::TooMany {
            list: List::Cards,
            found: 4097
        })
    );
}

fn meta(version: u64, length: u64) -> MetaRef {
    MetaRef {
        version,
        length,
        digest: [1; 32],
    }
}

fn snapshot_both(snapshot: &Snapshot, expected: Error) {
    assert_eq!(snapshot.encode(), Err(expected));
    let bytes = canon::encode(|w| {
        snapshot.header.write(w, RoleKind::Snapshot)?;
        snapshot.targets.write(w)?;
        write_count(w, snapshot.publishers.len())?;
        snapshot.publishers.iter().try_for_each(|(name, m)| {
            w.str(name)?;
            m.write(w)
        })
    })
    .unwrap();
    assert_eq!(Snapshot::decode(&bytes), Err(expected));
}

#[test]
fn snapshot_refusals() {
    let snap = |targets: MetaRef, publishers: Vec<(&str, MetaRef)>| Snapshot {
        header: header(1),
        targets,
        publishers: publishers.into_iter().map(|(n, m)| (s(n), m)).collect(),
    };
    let ok = snap(
        meta(1, MAX_META_LEN),
        vec![("a", meta(2, 1)), ("b", meta(1, 1))],
    );
    assert_eq!(Snapshot::decode(&ok.encode().unwrap()).unwrap(), ok);
    assert_eq!(ok.publisher("a"), Some(&meta(2, 1)));
    assert_eq!(ok.publisher("c"), None);
    for bad in [meta(0, 1), meta(1, 0), meta(1, MAX_META_LEN + 1)] {
        snapshot_both(&snap(bad, vec![]), Error::InvalidField);
        snapshot_both(&snap(meta(1, 1), vec![("a", bad)]), Error::InvalidField);
        let timestamp = Timestamp {
            header: header(1),
            snapshot: bad,
        };
        assert_eq!(timestamp.encode(), Err(Error::InvalidField));
        let body = canon::encode(|w| {
            header(1).write(w, RoleKind::Timestamp)?;
            bad.write(w)
        })
        .unwrap();
        assert_eq!(Timestamp::decode(&body), Err(Error::InvalidField));
    }
    snapshot_both(
        &snap(meta(1, 1), vec![("A", meta(1, 1))]),
        Error::InvalidName,
    );
    snapshot_both(
        &snap(meta(1, 1), vec![("b", meta(1, 1)), ("a", meta(1, 1))]),
        Error::NotSorted {
            list: List::Publishers,
        },
    );
    let names: Vec<String> = (0..=MAX_DELEGATIONS).map(|i| format!("p{i:05}")).collect();
    let many = Snapshot {
        header: header(1),
        targets: meta(1, 1),
        publishers: names.iter().map(|n| (n.clone(), meta(1, 1))).collect(),
    };
    assert_eq!(
        many.encode(),
        Err(Error::TooMany {
            list: List::Publishers,
            found: 4097
        })
    );
    let announced = canon::encode(|w| {
        header(1).write(w, RoleKind::Snapshot)?;
        meta(1, 1).write(w)?;
        w.u32(4097)
    })
    .unwrap();
    assert_eq!(
        Snapshot::decode(&announced),
        Err(Error::TooMany {
            list: List::Publishers,
            found: 4097
        })
    );
}

#[test]
fn meta_ref_of_a_file() {
    let m = MetaRef::of(3, b"abc");
    assert_eq!(m.version, 3);
    assert_eq!(m.length, 3);
    assert_eq!(m.digest, sha256(b"abc"));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn hybrid_signatures_fit_the_bounds() {
    // Trois signatures hybrides tiennent dans une racine, une dans
    // `timestamp` (D23).
    let f = Fabrique::hybrid();
    let root = f.root_file(1);
    assert!(root.len() as u64 <= MAX_ROOT_LEN);
    assert!(root.len() > 2 * SLH_DSA_SIGNATURE_LEN);
    let timestamp = &f.files["metadata/timestamp.bin"];
    assert!(timestamp.len() as u64 <= MAX_TIMESTAMP_LEN);
    assert!(timestamp.len() > SLH_DSA_SIGNATURE_LEN);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn worst_case_hybrid_envelopes_fit_the_bounds() {
    // Place réservée à la seconde signature (SLH-DSA-SHA2-128s) : la plus
    // grosse `root` et le plus gros `timestamp` que le format admet —
    // seize clés hybrides par rôle, seize signatures hybrides — tiennent
    // sous les bornes de D23, de sorte que SLH-DSA entre sans changement
    // de format ni de borne. Coûts unitaires mesurés sur les encodages
    // réels, puis extrapolés au pire cas.
    let f = Fabrique::hybrid();
    let key = TestKey::hybrid("mesure");
    let signature = key.sign("root", b"corps");
    let signature_len = canon::encode(|w| signature.write(w)).unwrap().len();
    assert_eq!(signature_len, 32 + 64 + 4 + SLH_DSA_SIGNATURE_LEN);
    let key_len = canon::encode(|w| key.public().write(w)).unwrap().len();
    assert_eq!(key_len, 1 + 32 + 32);

    let worst = |file: &[u8], role: RoleKind, keys: usize| {
        let signed = Signed::decode(file, role, u64::MAX).unwrap();
        let n = signed.signatures.len();
        let envelope = file.len() - signed.body.len() - n * signature_len;
        let body = signed.body.len() - keys * key_len;
        envelope + body + max_body_keys(role) * key_len + max_signatures(role) * signature_len
    };
    let root_file = f.root_file(1);
    let root = Root::decode(
        &Signed::decode(&root_file, RoleKind::Root, u64::MAX)
            .unwrap()
            .body,
    )
    .unwrap();
    let root_keys: usize = [&root.root, &root.targets, &root.snapshot, &root.timestamp]
        .iter()
        .map(|r| r.keys().len())
        .sum();
    let worst_root = worst(&root_file, RoleKind::Root, root_keys);
    assert!(worst_root as u64 <= MAX_ROOT_LEN, "{worst_root}");
    let worst_timestamp = worst(&f.files["metadata/timestamp.bin"], RoleKind::Timestamp, 0);
    assert!(
        worst_timestamp as u64 <= MAX_TIMESTAMP_LEN,
        "{worst_timestamp}"
    );
}

/// Nombre maximal de clés publiques dans le corps d'un rôle.
fn max_body_keys(role: RoleKind) -> usize {
    match role {
        RoleKind::Root => 4 * crate::sig::MAX_ROLE_KEYS,
        _ => 0,
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn every_list_admits_exactly_its_maximum() {
    // Le maximum est admis, un de plus est refusé (tests voisins) : les
    // bornes sont des `>`, pas des `>=`.
    let k = TestKey::new("e");
    let prefixes: Vec<String> = (0..MAX_PREFIXES).map(|i| format!("org.p{i:02}.")).collect();
    let refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    let one = targets(vec![delegation("a", &refs, &k)], vec![]);
    assert!(Targets::decode(&one.encode().unwrap()).is_ok());

    let many: Vec<Delegation> = (0..MAX_DELEGATIONS)
        .map(|i| {
            delegation(
                &format!("p{i:05}"),
                &[&format!("org.p{i:05}.")],
                &TestKey::new(&format!("k{i}")),
            )
        })
        .collect();
    assert!(targets(many, vec![]).encode().is_ok());
    let withdrawn: Vec<Withdrawn> = (0..MAX_WITHDRAWN as u64)
        .map(|release| Withdrawn {
            id: s("org.a"),
            release: release + 1,
        })
        .collect();
    assert!(targets(vec![], withdrawn).encode().is_ok());

    let cards: Vec<CardTarget> = (0..MAX_CARDS)
        .map(|i| card(&format!("org.exemple.a{i:05}"), 1, 1))
        .collect();
    assert!(publisher(cards).encode().is_ok());

    let names: Vec<String> = (0..MAX_DELEGATIONS).map(|i| format!("p{i:05}")).collect();
    let snapshot = Snapshot {
        header: header(1),
        targets: meta(1, 1),
        publishers: names.iter().map(|n| (n.clone(), meta(1, 1))).collect(),
    };
    assert!(snapshot.encode().is_ok());
}

#[test]
fn a_key_serves_a_single_delegation() {
    // Relecture de G.3, M-2 : D17 vaut aussi pour les éditeurs.
    let k = TestKey::new("e");
    let shared = targets(
        vec![
            delegation("a", &["org.a."], &k),
            delegation("b", &["org.b."], &k),
        ],
        vec![],
    );
    check_both(&shared, Error::KeyReused);
    // Même secret sous une moitié partagée (clé provisoire et hybride).
    let half = targets(
        vec![
            delegation("a", &["org.a."], &k),
            delegation("b", &["org.b."], &TestKey::hybrid("e")),
        ],
        vec![],
    );
    check_both(&half, Error::KeyReused);
}
