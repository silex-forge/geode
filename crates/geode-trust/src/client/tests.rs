// Tests du déroulé du client et des attaques connues sur les dépôts de
// paquets (plan G.3, tableau des tests d'attaque) : un vecteur par test,
// l'erreur exacte attendue. Paniquer est la façon d'échouer d'un test.
//
// Sous Miri, seuls le dépôt honnête et les données sans fin tournent : le
// reste signe et vérifie des centaines de fois (des heures sous Miri) dans
// un code sans `unsafe` ; le code `unsafe` des dépendances
// (`curve25519-dalek`, `sha2`) est déjà exercé par ces deux tests et par
// ceux des signatures. Hors Miri, tout tourne.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::fabrique::{
    APP, DAY, EPOCH, EndlessTransport, Fabrique, FakePostQuantum, MemoryTransport, PUBLISHER,
    TestKey, card, card_bytes, card_target, role, signed,
};
use crate::meta::{Delegation, Header, Withdrawn};
use crate::sig::Unavailable;
use alloc::string::ToString;
use alloc::vec;

fn options(now: u64) -> Options {
    Options {
        now,
        offline: false,
    }
}

fn client(f: &Fabrique) -> TrustState {
    TrustState::import(&f.root_file(1), &Unavailable).unwrap()
}

fn update(state: &mut TrustState, f: &Fabrique, now: u64) -> Result<Session> {
    state.update(&mut f.transport(), &Unavailable, options(now))
}

/// Publie `root` signée par `signers` (clés clonées).
fn publish_root(f: &mut Fabrique, root: Root, signers: &[TestKey]) {
    let refs: Vec<&TestKey> = signers.iter().collect();
    f.publish_root(root, &refs);
}

/// Les deux premières clés `root` de `f`.
fn two_root_keys(f: &Fabrique) -> Vec<TestKey> {
    f.root_keys[..2].to_vec()
}

#[test]
fn honest_repository_is_accepted() {
    let f = Fabrique::honest();
    let mut state = client(&f);
    assert_eq!(state.repository(), &sha256(&f.root_file(1)));
    let session = update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.timestamp(), f.timestamp.as_ref());
    assert_eq!(state.snapshot(), f.snapshot.as_ref());
    assert_eq!(session.targets(), &f.targets);
    assert_eq!(session.snapshot(), f.snapshot.as_ref().unwrap());
    let resolved = session
        .resolve(&mut f.transport(), &Unavailable, APP, session.updated_at())
        .unwrap();
    assert_eq!(resolved.publisher, PUBLISHER);
    assert_eq!(resolved.display, "Exemple et fils");
    assert_eq!(resolved.repository, *state.repository());
    assert!(!resolved.withdrawn);
    assert_eq!(resolved.card, card_target(&card(APP, PUBLISHER, 1)));
    assert_eq!(resolved.check_install(None), Ok(()));
    let bytes = card_bytes(&card(APP, PUBLISHER, 1));
    assert_eq!(resolved.verify_card(&bytes), Ok(card(APP, PUBLISHER, 1)));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn hybrid_repository_needs_the_post_quantum_half() {
    let f = Fabrique::hybrid();
    let mut state = TrustState::import(&f.root_file(1), &FakePostQuantum).unwrap();
    let session = state
        .update(&mut f.transport(), &FakePostQuantum, options(EPOCH))
        .unwrap();
    assert!(
        session
            .resolve(
                &mut f.transport(),
                &FakePostQuantum,
                APP,
                session.updated_at()
            )
            .is_ok()
    );
    // Sans implantation post-quantique, rien n'est accepté (échec fermé).
    assert_eq!(
        TrustState::import(&f.root_file(1), &Unavailable),
        Err(Error::Threshold {
            role: RoleKind::Root,
            valid: 0,
            needed: 2
        })
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn every_request_carries_its_bound() {
    let f = Fabrique::honest();
    let mut state = client(&f);
    let mut transport = f.transport();
    let session = state
        .update(&mut transport, &Unavailable, options(EPOCH))
        .unwrap();
    session
        .resolve(&mut transport, &Unavailable, APP, session.updated_at())
        .unwrap();
    let ts = f.timestamp.unwrap();
    let snapshot = f.snapshot.unwrap();
    let expected = vec![
        ("metadata/root/2.root.bin".to_string(), MAX_ROOT_LEN),
        ("metadata/timestamp.bin".to_string(), MAX_TIMESTAMP_LEN),
        ("metadata/1.snapshot.bin".to_string(), ts.snapshot.length),
        (
            "metadata/1.targets.bin".to_string(),
            snapshot.targets.length,
        ),
        (
            "metadata/publisher/exemple/1.targets.bin".to_string(),
            snapshot.publishers[0].1.length,
        ),
    ];
    assert_eq!(transport.requests, expected);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn import_needs_a_self_signed_threshold() {
    let mut f = Fabrique::honest();
    let root = f.root.clone();
    let one = vec![f.root_keys[0].clone()];
    publish_root(&mut f, root, &one);
    assert_eq!(
        TrustState::import(&f.root_file(1), &Unavailable),
        Err(Error::Threshold {
            role: RoleKind::Root,
            valid: 1,
            needed: 2
        })
    );
    assert!(matches!(
        TrustState::import(b"pas une racine", &Unavailable),
        Err(Error::Canon(_))
    ));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn import_does_not_check_expiry_but_update_does() {
    let f = Fabrique::honest();
    let mut state = client(&f);
    let late = EPOCH + 366 * DAY;
    assert_eq!(
        update(&mut state, &f, late),
        Err(Error::Expired {
            role: RoleKind::Root
        })
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_failed_update_changes_nothing() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    let before = state.clone();
    let mut root = f.next_root();
    root.timestamp = role(1, &[&TestKey::new("timestamp-2")]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    // La racine 2 est valide, mais `timestamp` est encore signé par
    // l'ancienne clé : échec, et l'état garde la racine 1.
    assert!(matches!(
        update(&mut state, &f, EPOCH),
        Err(Error::Threshold {
            role: RoleKind::Timestamp,
            ..
        })
    ));
    assert_eq!(state, before);
}

/// Dépôt honnête après trois rotations de `root` (dont une de ses
/// propres clés) et deux de `timestamp` : critère de fin de G.3.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn three_root_rotations_and_two_timestamp_rotations() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    // Rotation 1 : nouvelle clé `timestamp`.
    let new_ts = TestKey::new("timestamp-2");
    let mut root = f.next_root();
    root.timestamp = role(1, &[&new_ts]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    f.timestamp_key = new_ts;
    f.now += DAY / 2;
    f.publish();
    update(&mut state, &f, f.now).unwrap();
    assert_eq!(state.root().header.version, 2);
    // Rotation 2 : la clé root-3 est remplacée par root-4 ; signée par un
    // seuil des anciennes clés (root-1, root-3) et des nouvelles (root-1,
    // root-4).
    let root4 = TestKey::new("root-4");
    let mut root = f.next_root();
    root.root = role(2, &[&f.root_keys[0], &f.root_keys[1], &root4]);
    let signers = vec![
        f.root_keys[0].clone(),
        f.root_keys[2].clone(),
        root4.clone(),
    ];
    publish_root(&mut f, root, &signers);
    f.root_keys[2] = root4;
    // Rotation 3 : nouvelle clé `timestamp` encore.
    let new_ts = TestKey::new("timestamp-3");
    let mut root = f.next_root();
    root.timestamp = role(1, &[&new_ts]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    f.timestamp_key = new_ts;
    f.now += DAY / 2;
    f.publish();
    let session = update(&mut state, &f, f.now).unwrap();
    assert_eq!(state.root().header.version, 4);
    assert_eq!(state.timestamp().unwrap().header.version, 3);
    assert!(
        session
            .resolve(&mut f.transport(), &Unavailable, APP, session.updated_at())
            .is_ok()
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn next_root_needs_both_thresholds() {
    let mut f = Fabrique::honest();
    let new_keys: Vec<TestKey> = (0..3)
        .map(|i| TestKey::new(&format!("neuve-{i}")))
        .collect();
    let mut root = f.next_root();
    root.root = role(2, &new_keys.iter().collect::<Vec<_>>());
    // Signée par les nouvelles clés seulement : le seuil de N manque.
    let mut only_new = f.clone();
    publish_root(&mut only_new, root.clone(), &new_keys[..2]);
    assert_eq!(
        update(&mut client(&only_new), &only_new, EPOCH),
        Err(Error::Threshold {
            role: RoleKind::Root,
            valid: 0,
            needed: 2
        })
    );
    // Signée par les anciennes seulement : le seuil de N + 1 manque.
    let mut only_old = f.clone();
    let keys = two_root_keys(&f);
    publish_root(&mut only_old, root.clone(), &keys);
    assert_eq!(
        update(&mut client(&only_old), &only_old, EPOCH),
        Err(Error::Threshold {
            role: RoleKind::Root,
            valid: 0,
            needed: 2
        })
    );
    // Les deux : acceptée.
    let mut both = keys;
    both.extend_from_slice(&new_keys[..2]);
    publish_root(&mut f, root, &both);
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.root().header.version, 2);
}

/// Relecture G.3, M-4 (preuve p7 retournée) : une racine pleine (16 clés,
/// seuil 9) passe en une étape à 16 autres clés (seuil 9) : 18 signatures.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_full_root_rotates_to_disjoint_keys_in_one_step() {
    let mut f = Fabrique::honest();
    let keys = |tag: &str| -> Vec<TestKey> {
        (0..16)
            .map(|i| TestKey::new(&format!("{tag}-{i}")))
            .collect()
    };
    let (first, second) = (keys("pleine"), keys("disjointe"));
    let mut root = f.next_root();
    root.root = role(9, &first.iter().collect::<Vec<_>>());
    let mut signers = two_root_keys(&f);
    signers.extend_from_slice(&first[..9]);
    publish_root(&mut f, root, &signers);
    let mut root = f.next_root();
    root.root = role(9, &second.iter().collect::<Vec<_>>());
    let mut signers = first[..9].to_vec();
    signers.extend_from_slice(&second[..9]);
    publish_root(&mut f, root, &signers);
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.root().header.version, 3);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn root_versions_never_jump_nor_recede() {
    for found in [3, 1] {
        let mut f = Fabrique::honest();
        let mut root = f.next_root();
        root.header.version = found;
        let bytes = signed(
            root.encode().unwrap(),
            meta::domain(RoleKind::Root),
            &f.root_keys.iter().take(2).collect::<Vec<_>>(),
        );
        f.files
            .insert("metadata/root/2.root.bin".to_string(), bytes);
        assert_eq!(
            update(&mut client(&f), &f, EPOCH),
            Err(Error::RootVersion { expected: 2, found })
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn root_chain_is_bounded_per_update() {
    let mut f = Fabrique::honest();
    let keys = two_root_keys(&f);
    for _ in 0..MAX_ROOT_STEPS + 1 {
        let root = f.next_root();
        publish_root(&mut f, root, &keys);
    }
    let mut state = client(&f);
    let mut transport = f.transport();
    state
        .update(&mut transport, &Unavailable, options(EPOCH))
        .unwrap();
    assert_eq!(state.root().header.version, 1 + MAX_ROOT_STEPS);
    let roots = transport
        .requests
        .iter()
        .filter(|(path, _)| path.starts_with("metadata/root/"))
        .count();
    assert_eq!(roots as u64, MAX_ROOT_STEPS);
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.root().header.version, 2 + MAX_ROOT_STEPS);
}

/// Transport qui sert un dépôt, sauf `path` qu'il remplace par un flot
/// sans fin.
struct Endless {
    inner: MemoryTransport,
    path: &'static str,
    endless: EndlessTransport,
}

impl Transport for Endless {
    fn fetch(&mut self, path: &str, sink: &mut Sink) -> core::result::Result<(), Fetch> {
        if path == self.path {
            self.endless.fetch(path, sink)
        } else {
            self.inner.fetch(path, sink)
        }
    }
}

/// Attaque « données sans fin » (A1) : `timestamp` de 1 Gio, coupé à sa
/// borne de 16 Kio ; de même pour une racine (64 Kio) et pour `snapshot`
/// (sa longueur signée).
#[test]
fn attack_endless_data_is_cut_at_the_bound() {
    let f = Fabrique::honest();
    for (path, role, max) in [
        ("metadata/root/2.root.bin", RoleKind::Root, MAX_ROOT_LEN),
        (
            "metadata/timestamp.bin",
            RoleKind::Timestamp,
            MAX_TIMESTAMP_LEN,
        ),
        (
            "metadata/1.snapshot.bin",
            RoleKind::Snapshot,
            f.timestamp.unwrap().snapshot.length,
        ),
    ] {
        let mut transport = Endless {
            inner: f.transport(),
            path,
            endless: EndlessTransport::default(),
        };
        let result = client(&f).update(&mut transport, &Unavailable, options(EPOCH));
        assert_eq!(result, Err(Error::TooLarge { role, max }));
        assert!(transport.endless.served <= max);
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn sink_refuses_past_its_bound() {
    let mut sink = Sink::new(5);
    assert_eq!(sink.max(), 5);
    assert_eq!(sink.push(&[1, 2]), Ok(()));
    assert_eq!(sink.push(&[3, 4, 5]), Ok(()));
    assert_eq!(sink.push(&[]), Ok(()));
    assert_eq!(sink.push(&[6]), Err(Overflow));
    // Une fois coupé, plus rien n'entre.
    assert_eq!(sink.push(&[]), Err(Overflow));
    assert_eq!(sink.bytes, vec![1, 2, 3, 4, 5]);
    let mut sink = Sink::new(1);
    assert_eq!(sink.push(&[1, 2]), Err(Overflow));
    assert!(sink.bytes.is_empty());
}

/// Transport qui échoue sur un chemin, ou n'importe lequel.
struct Failing {
    inner: MemoryTransport,
    path: &'static str,
    error: Fetch,
}

impl Transport for Failing {
    fn fetch(&mut self, path: &str, sink: &mut Sink) -> core::result::Result<(), Fetch> {
        if path == self.path {
            return Err(self.error);
        }
        self.inner.fetch(path, sink)
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn transport_failures_are_reported_by_role() {
    let f = Fabrique::honest();
    for (path, role) in [
        ("metadata/root/2.root.bin", RoleKind::Root),
        ("metadata/timestamp.bin", RoleKind::Timestamp),
        ("metadata/1.snapshot.bin", RoleKind::Snapshot),
        ("metadata/1.targets.bin", RoleKind::Targets),
    ] {
        let mut failing = Failing {
            inner: f.transport(),
            path,
            error: Fetch::Failed,
        };
        assert_eq!(
            client(&f).update(&mut failing, &Unavailable, options(EPOCH)),
            Err(Error::Transport { role })
        );
        if role != RoleKind::Root {
            failing.error = Fetch::NotFound;
            assert_eq!(
                client(&f).update(&mut failing, &Unavailable, options(EPOCH)),
                Err(Error::Missing { role })
            );
        }
    }
    let mut state = client(&f);
    let session = update(&mut state, &f, EPOCH).unwrap();
    let mut failing = Failing {
        inner: f.transport(),
        path: "metadata/publisher/exemple/1.targets.bin",
        error: Fetch::NotFound,
    };
    assert_eq!(
        session.resolve(&mut failing, &Unavailable, APP, session.updated_at()),
        Err(Error::Missing {
            role: RoleKind::Publisher
        })
    );
}

/// Attaque « gel » (A1, A3) : `timestamp` rejoué après son expiration.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_freeze_replayed_timestamp_expires() {
    let f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(
        update(&mut state, &f, EPOCH + DAY),
        Err(Error::Expired {
            role: RoleKind::Timestamp
        })
    );
    // Une seconde avant l'expiration : encore frais.
    assert!(update(&mut state, &f, EPOCH + DAY - 1).is_ok());
}

/// Mode hors ligne explicite (D22) : expirations non exigées, retour
/// arrière toujours refusé.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn offline_mode_accepts_expired_but_never_rollback() {
    let mut f = Fabrique::honest();
    let old = f.clone();
    let offline = Options {
        now: EPOCH + 400 * DAY,
        offline: true,
    };
    let mut state = client(&f);
    let session = state
        .update(&mut f.transport(), &Unavailable, offline)
        .unwrap();
    assert!(
        session
            .resolve(&mut f.transport(), &Unavailable, APP, session.updated_at())
            .is_ok()
    );
    f.publish();
    state
        .update(&mut f.transport(), &Unavailable, offline)
        .unwrap();
    assert_eq!(
        state.update(&mut old.transport(), &Unavailable, offline),
        Err(Error::Rollback {
            role: RoleKind::Timestamp,
            trusted: 2,
            offered: 1
        })
    );
}

/// Attaque « horloge reculée » : l'heure locale avant la plus haute date
/// vue ne rouvre pas une métadonnée expirée.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_clock_set_back_does_not_reopen_expired_metadata() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    f.now = EPOCH + 3 * DAY;
    let root = f.next_root();
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    // `timestamp` 1 expire à EPOCH + 1 jour ; la racine 2 a été émise à
    // EPOCH + 3 jours : avec une horloge réglée sur EPOCH, il est expiré.
    assert_eq!(
        update(&mut state, &f, EPOCH),
        Err(Error::Expired {
            role: RoleKind::Timestamp
        })
    );
    f.publish();
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.highest_issued(), EPOCH + 3 * DAY);
}

/// Attaque « retour arrière » (A1, A2) : `timestamp` ou `snapshot` de
/// version inférieure.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_rollback_of_timestamp_and_snapshot() {
    let mut f = Fabrique::honest();
    let v1 = f.clone();
    f.publish();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(
        update(&mut state, &v1, EPOCH),
        Err(Error::Rollback {
            role: RoleKind::Timestamp,
            trusted: 2,
            offered: 1
        })
    );
    // `timestamp` 3 qui désigne l'ancien `snapshot` 1.
    let mut ts = f.timestamp.unwrap();
    ts.header.version = 3;
    ts.snapshot = v1.timestamp.unwrap().snapshot;
    let mut mixed = f.clone();
    mixed.files.insert(
        "metadata/timestamp.bin".to_string(),
        signed(
            ts.encode().unwrap(),
            meta::domain(RoleKind::Timestamp),
            &[&f.timestamp_key],
        ),
    );
    assert_eq!(
        update(&mut state, &mixed, EPOCH),
        Err(Error::Rollback {
            role: RoleKind::Snapshot,
            trusted: 2,
            offered: 1
        })
    );
}

/// Re-signe `snapshot` après `edit`, et `timestamp` qui le désigne.
fn resign_snapshot(f: &mut Fabrique, edit: impl FnOnce(&mut Snapshot)) {
    let mut snapshot = f.snapshot.clone().unwrap();
    edit(&mut snapshot);
    let file = signed(
        snapshot.encode().unwrap(),
        meta::domain(RoleKind::Snapshot),
        &[&f.snapshot_key],
    );
    let mut ts = f.timestamp.unwrap();
    ts.snapshot = MetaRef::of(ts.snapshot.version, &file);
    f.files.insert(
        format!("metadata/{}.snapshot.bin", ts.snapshot.version),
        file,
    );
    f.files.insert(
        "metadata/timestamp.bin".to_string(),
        signed(
            ts.encode().unwrap(),
            meta::domain(RoleKind::Timestamp),
            &[&f.timestamp_key],
        ),
    );
    f.snapshot = Some(snapshot);
    f.timestamp = Some(ts);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn snapshot_never_lets_a_targets_recede_or_vanish() {
    let mut f = Fabrique::honest();
    f.publish();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    f.publish();
    let mut lower = f.clone();
    resign_snapshot(&mut lower, |s| s.targets.version = 1);
    assert_eq!(
        update(&mut state.clone(), &lower, EPOCH),
        Err(Error::Rollback {
            role: RoleKind::Targets,
            trusted: 2,
            offered: 1
        })
    );
    let mut publisher = f.clone();
    resign_snapshot(&mut publisher, |s| s.publishers[0].1.version = 1);
    assert_eq!(
        update(&mut state.clone(), &publisher, EPOCH),
        Err(Error::Rollback {
            role: RoleKind::Publisher,
            trusted: 2,
            offered: 1
        })
    );
    let mut vanished = f.clone();
    resign_snapshot(&mut vanished, |s| s.publishers.clear());
    assert_eq!(
        update(&mut state.clone(), &vanished, EPOCH),
        Err(Error::NotInSnapshot)
    );
    assert!(update(&mut state, &f, EPOCH).is_ok());
}

/// Relecture G.3, M-3 (preuve p6 retournée) : une fois la délégation
/// retirée par `targets`, `snapshot` peut cesser de citer l'éditeur ; sans
/// le retrait, l'éditeur reste exigé (test précédent).
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_revoked_publisher_may_leave_the_snapshot() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    f.targets.delegations.clear();
    f.publish();
    resign_snapshot(&mut f, |s| s.publishers.clear());
    let session = update(&mut state, &f, EPOCH).unwrap();
    assert!(session.targets().delegations.is_empty());
    assert!(state.snapshot().unwrap().publishers.is_empty());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn snapshot_is_checked_against_timestamp_before_its_signature() {
    let f = Fabrique::honest();
    let path = "metadata/1.snapshot.bin";
    let mut altered = f.clone();
    altered.files.get_mut(path).unwrap()[40] ^= 1;
    assert_eq!(
        update(&mut client(&altered), &altered, EPOCH),
        Err(Error::HashMismatch {
            role: RoleKind::Snapshot
        })
    );
    let mut short = f.clone();
    short.files.get_mut(path).unwrap().pop();
    assert_eq!(
        update(&mut client(&short), &short, EPOCH),
        Err(Error::LengthMismatch {
            role: RoleKind::Snapshot
        })
    );
    let mut long = f.clone();
    long.files.get_mut(path).unwrap().push(0);
    assert!(matches!(
        update(&mut client(&long), &long, EPOCH),
        Err(Error::TooLarge {
            role: RoleKind::Snapshot,
            ..
        })
    ));
    let mut other = f;
    resign_snapshot(&mut other, |s| s.header.version = 7);
    assert_eq!(
        update(&mut client(&other), &other, EPOCH),
        Err(Error::VersionMismatch {
            role: RoleKind::Snapshot,
            expected: 1,
            found: 7
        })
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn expired_snapshot_and_targets_are_refused() {
    let mut f = Fabrique::honest();
    f.now = EPOCH - 10 * DAY;
    f.publish();
    // `timestamp` d'aujourd'hui, mais `snapshot` (7 jours) expiré.
    let snapshot = f.snapshot.clone().unwrap();
    f.now = EPOCH;
    let mut ts = f.timestamp.unwrap();
    ts.header.issued = EPOCH;
    ts.header.expires = EPOCH + DAY;
    f.files.insert(
        "metadata/timestamp.bin".to_string(),
        signed(
            ts.encode().unwrap(),
            meta::domain(RoleKind::Timestamp),
            &[&f.timestamp_key],
        ),
    );
    assert_eq!(snapshot.header.expires, EPOCH - 3 * DAY);
    assert_eq!(
        update(&mut client(&f), &f, EPOCH),
        Err(Error::Expired {
            role: RoleKind::Snapshot
        })
    );
    // `snapshot` frais, `targets` expiré.
    let mut g = Fabrique::honest();
    g.targets.header.expires = 0;
    let mut targets = g.targets.clone();
    targets.header = Header {
        version: 1,
        issued: EPOCH - DAY,
        expires: EPOCH,
    };
    let file = signed(
        targets.encode().unwrap(),
        meta::domain(RoleKind::Targets),
        &[&g.targets_keys[0]],
    );
    g.files
        .insert("metadata/1.targets.bin".to_string(), file.clone());
    resign_snapshot(&mut g, |s| s.targets = MetaRef::of(1, &file));
    assert_eq!(
        update(&mut client(&g), &g, EPOCH),
        Err(Error::Expired {
            role: RoleKind::Targets
        })
    );
}

/// Attaque « mélange » (A2) : `targets` d'un instantané servi avec le
/// `snapshot` d'un autre.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_mix_and_match_targets_from_another_snapshot() {
    let mut f = Fabrique::honest();
    let first = f.files["metadata/1.targets.bin"].clone();
    f.publish();
    let mut mixed = f.clone();
    // Le `targets` 1 servi sous le nom du 2 : ni la longueur ni
    // l'empreinte de `snapshot` 2.
    mixed
        .files
        .insert("metadata/2.targets.bin".to_string(), first.clone());
    let result = update(&mut client(&mixed), &mixed, EPOCH);
    assert!(matches!(
        result,
        Err(Error::HashMismatch {
            role: RoleKind::Targets
        } | Error::LengthMismatch {
            role: RoleKind::Targets
        })
    ));
    // `snapshot` re-signé (clé volée) qui désigne `targets` 1 sous le
    // numéro 2 : la version lue n'est pas celle désignée.
    let mut forged = f.clone();
    forged
        .files
        .insert("metadata/2.targets.bin".to_string(), first.clone());
    resign_snapshot(&mut forged, |s| s.targets = MetaRef::of(2, &first));
    assert_eq!(
        update(&mut client(&forged), &forged, EPOCH),
        Err(Error::VersionMismatch {
            role: RoleKind::Targets,
            expected: 2,
            found: 1
        })
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn every_delegation_must_be_in_snapshot() {
    let mut f = Fabrique::honest();
    resign_snapshot(&mut f, |s| s.publishers.clear());
    assert_eq!(
        update(&mut client(&f), &f, EPOCH),
        Err(Error::NotInSnapshot)
    );
}

/// Attaque « installation arbitraire » (A1, A2) : métadonnée non signée,
/// ou signée par une clé inconnue.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_arbitrary_installation_unsigned_or_unknown_key() {
    let f = Fabrique::honest();
    for keys in [vec![], vec![TestKey::new("inconnue")]] {
        let mut forged = f.clone();
        let refs: Vec<&TestKey> = keys.iter().collect();
        let body = forged.publisher.encode().unwrap();
        let file = signed(body, &meta::publisher_domain(PUBLISHER), &refs);
        forged.files.insert(
            "metadata/publisher/exemple/1.targets.bin".to_string(),
            file.clone(),
        );
        resign_snapshot(&mut forged, |s| {
            s.publishers[0].1 = MetaRef::of(1, &file);
        });
        let session = update(&mut client(&forged), &forged, EPOCH).unwrap();
        assert_eq!(
            session.resolve(
                &mut forged.transport(),
                &Unavailable,
                APP,
                session.updated_at()
            ),
            Err(Error::Threshold {
                role: RoleKind::Publisher,
                valid: 0,
                needed: 1
            })
        );
    }
    // `timestamp` signé par la clé de `snapshot`, ou par la bonne clé au
    // domaine de `snapshot`.
    for (key, domain) in [
        (&f.snapshot_key, "timestamp"),
        (&f.timestamp_key, "snapshot"),
    ] {
        let mut forged = f.clone();
        let body = f.timestamp.unwrap().encode().unwrap();
        forged.files.insert(
            "metadata/timestamp.bin".to_string(),
            signed(body, domain, &[key]),
        );
        assert_eq!(
            update(&mut client(&forged), &forged, EPOCH),
            Err(Error::Threshold {
                role: RoleKind::Timestamp,
                valid: 0,
                needed: 1
            })
        );
    }
}

/// Re-signe la métadonnée de l'éditeur après `edit`, par `key`, et
/// `snapshot` qui la désigne.
fn resign_publisher(f: &mut Fabrique, key: &TestKey, edit: impl FnOnce(&mut Publisher)) {
    let mut publisher = f.publisher.clone();
    edit(&mut publisher);
    let file = signed(
        publisher.encode().unwrap(),
        &meta::publisher_domain(PUBLISHER),
        &[key],
    );
    let version = f.snapshot.as_ref().unwrap().publishers[0].1.version;
    f.files.insert(
        format!("metadata/publisher/exemple/{version}.targets.bin"),
        file.clone(),
    );
    resign_snapshot(f, |s| s.publishers[0].1 = MetaRef::of(version, &file));
}

fn resolve(f: &Fabrique, id: &str) -> Result<Resolved> {
    let session = update(&mut client(f), f, EPOCH)?;
    session.resolve(&mut f.transport(), &Unavailable, id, session.updated_at())
}

/// Attaque « clé d'éditeur volée » (A4) : signature hors des préfixes
/// délégués.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_stolen_publisher_key_outside_its_prefixes() {
    let mut f = Fabrique::honest();
    assert_eq!(resolve(&f, "org.autre.x"), Err(Error::NotDelegated));
    let key = f.publisher_key.clone();
    resign_publisher(&mut f, &key, |p| {
        p.cards
            .insert(0, card_target(&card("org.autre.x", PUBLISHER, 1)));
    });
    assert_eq!(resolve(&f, APP), Err(Error::OutsideDelegation));
    assert_eq!(resolve(&f, "org.autre.x"), Err(Error::NotDelegated));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn publisher_metadata_refusals() {
    let f = Fabrique::honest();
    let key = f.publisher_key.clone();
    let mut absent = f.clone();
    resign_publisher(&mut absent, &key, |p| p.cards.clear());
    assert_eq!(resolve(&absent, APP), Err(Error::UnknownApp));
    let mut renamed = f.clone();
    resign_publisher(&mut renamed, &key, |p| p.name = "autre".to_string());
    assert_eq!(resolve(&renamed, APP), Err(Error::NameMismatch));
    let mut version = f.clone();
    resign_publisher(&mut version, &key, |p| p.header.version = 5);
    assert_eq!(
        resolve(&version, APP),
        Err(Error::VersionMismatch {
            role: RoleKind::Publisher,
            expected: 1,
            found: 5
        })
    );
    let mut expired = f.clone();
    resign_publisher(&mut expired, &key, |p| {
        p.header.issued = EPOCH - DAY;
        p.header.expires = EPOCH;
    });
    assert_eq!(
        resolve(&expired, APP),
        Err(Error::Expired {
            role: RoleKind::Publisher
        })
    );
    let session = client(&expired)
        .update(
            &mut expired.transport(),
            &Unavailable,
            Options {
                now: EPOCH,
                offline: true,
            },
        )
        .unwrap();
    assert!(
        session
            .resolve(
                &mut expired.transport(),
                &Unavailable,
                APP,
                session.updated_at()
            )
            .is_ok()
    );
    let mut altered = f.clone();
    altered
        .files
        .get_mut("metadata/publisher/exemple/1.targets.bin")
        .unwrap()[50] ^= 1;
    assert_eq!(
        resolve(&altered, APP),
        Err(Error::HashMismatch {
            role: RoleKind::Publisher
        })
    );
    // Délégation absente de `snapshot` : refusée dès la mise à jour.
    let mut missing = f;
    missing.targets.delegations.push(Delegation {
        name: "zeta".to_string(),
        display: "Zêta".to_string(),
        epoch: 0,
        prefixes: vec!["org.zeta.".to_string()],
        keys: role(1, &[&TestKey::new("zeta")]),
    });
    missing.publish();
    assert_eq!(resolve(&missing, APP), Err(Error::NotInSnapshot));
}

/// Attaque « compromission sous le seuil » (A10) : une seule clé `root`
/// sur trois volée ne fait pas de racine.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_one_stolen_root_key_out_of_three() {
    let mut f = Fabrique::honest();
    let thief = TestKey::new("voleur");
    let mut root = f.next_root();
    root.root = role(1, &[&f.root_keys[2]]);
    root.targets = role(1, &[&thief]);
    let signers = vec![f.root_keys[2].clone()];
    publish_root(&mut f, root, &signers);
    assert_eq!(
        update(&mut client(&f), &f, EPOCH),
        Err(Error::Threshold {
            role: RoleKind::Root,
            valid: 1,
            needed: 2
        })
    );
}

/// Attaque « avance rapide » (A3) : avec les clés en ligne volées, le
/// voleur fait retenir `timestamp` et `snapshot` de version 2⁶³ et une
/// date d'émission lointaine ; après rotation de ces clés par `root`, le
/// client oublie ce qu'il a retenu et récupère.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_fast_forward_then_recovery_by_rotation() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    let huge = 1u64 << 63;
    let mut evil = f.clone();
    // Depuis 0.5.3 (relecture de G.3, I-2), une émission en ligne ne
    // dépasse pas l'heure de base de plus de `MAX_CLOCK_SKEW` : l'avance
    // rapide ne porte plus que sur les versions.
    let far = EPOCH + MAX_CLOCK_SKEW;
    resign_snapshot(&mut evil, |s| {
        s.header = Header {
            version: huge,
            issued: far,
            expires: far + DAY,
        };
    });
    let snapshot_file = evil.files[&format!("metadata/{}.snapshot.bin", 1)].clone();
    evil.files.insert(
        format!("metadata/{huge}.snapshot.bin"),
        snapshot_file.clone(),
    );
    let ts = Timestamp {
        header: Header {
            version: huge,
            issued: far,
            expires: far + DAY,
        },
        snapshot: MetaRef::of(huge, &snapshot_file),
    };
    evil.files.insert(
        "metadata/timestamp.bin".to_string(),
        signed(
            ts.encode().unwrap(),
            meta::domain(RoleKind::Timestamp),
            &[&f.timestamp_key],
        ),
    );
    update(&mut state, &evil, EPOCH).unwrap();
    assert_eq!(state.timestamp().unwrap().header.version, huge);
    assert_eq!(state.highest_issued(), far);
    // Sans rotation, le dépôt honnête paraît reculer, et il est gelé.
    f.publish();
    assert_eq!(
        update(&mut state.clone(), &f, EPOCH),
        Err(Error::Rollback {
            role: RoleKind::Timestamp,
            trusted: huge,
            offered: 2
        })
    );
    // Rotation des clés `timestamp` et `snapshot` par `root`.
    let ts_key = TestKey::new("timestamp-2");
    let snap_key = TestKey::new("snapshot-2");
    let mut root = f.next_root();
    root.timestamp = role(1, &[&ts_key]);
    root.snapshot = role(1, &[&snap_key]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    f.timestamp_key = ts_key;
    f.snapshot_key = snap_key;
    f.publish();
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.timestamp().unwrap().header.version, 3);
    assert_eq!(state.highest_issued(), EPOCH);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn rotating_only_the_snapshot_key_also_forgets() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    f.publish();
    update(&mut state, &f, EPOCH).unwrap();
    let key = TestKey::new("snapshot-2");
    let mut root = f.next_root();
    root.snapshot = role(1, &[&key]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    f.snapshot_key = key;
    // Le dépôt repart à la version 1 de `snapshot` et `timestamp`.
    f.snapshot = None;
    f.timestamp = None;
    f.publish();
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.snapshot().unwrap().header.version, 1);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn no_rotation_keeps_what_was_seen() {
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    f.now = EPOCH + 10;
    f.publish();
    update(&mut state, &f, EPOCH).unwrap();
    // Nouvelle racine qui ne change que `targets` : rien n'est oublié.
    let mut root = f.next_root();
    root.targets = role(1, &[&f.targets_keys[0]]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    let old = Fabrique {
        files: {
            let mut files = f.files.clone();
            files.insert(
                "metadata/timestamp.bin".to_string(),
                Fabrique::honest().files["metadata/timestamp.bin"].clone(),
            );
            files
        },
        ..f.clone()
    };
    assert!(matches!(
        update(&mut state, &old, EPOCH),
        Err(Error::Rollback {
            role: RoleKind::Timestamp,
            ..
        })
    ));
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.highest_issued(), EPOCH + 10);
}

fn installed(repository: Digest, publisher: &str, release: u64) -> Installed {
    Installed {
        repository,
        publisher: publisher.to_string(),
        epoch: 0,
        release,
    }
}

/// Relecture G.3, I-3 (preuve p3 retournée) : une clé d'éditeur volée
/// publie `u64::MAX` ; `targets` remplace la clé et lève l'époque de la
/// délégation, et le correctif honnête `release = 2` s'installe.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_new_epoch_lifts_the_floor_left_by_a_stolen_publisher_key() {
    let mut f = Fabrique::honest();
    let key = f.publisher_key.clone();
    resign_publisher(&mut f, &key, |p| {
        p.cards = vec![card_target(&card(APP, PUBLISHER, u64::MAX))];
    });
    let hostile = resolve(&f, APP).unwrap();
    assert_eq!(hostile.epoch, 0);
    let pinned = Installed {
        repository: hostile.repository,
        publisher: hostile.publisher.clone(),
        epoch: hostile.epoch,
        release: hostile.card.release,
    };

    // Réponse de D18 : nouvelle clé, publication hostile retirée, époque 1.
    let new_key = TestKey::new("exemple-neuve");
    f.publisher_key = new_key.clone();
    let delegation = f.targets.delegations.first_mut().unwrap();
    delegation.keys = role(1, &[&new_key]);
    delegation.epoch = 1;
    f.targets.withdrawn = vec![Withdrawn {
        id: APP.into(),
        release: u64::MAX,
    }];
    f.publisher.cards = vec![card_target(&card(APP, PUBLISHER, 2))];
    f.publish();
    let fix = resolve(&f, APP).unwrap();
    assert_eq!(fix.epoch, 1);
    assert_eq!(fix.check_install(Some(&pinned)), Ok(()));
}

/// L'époque est un plancher : une époque plus basse est refusée quel que
/// soit le numéro, une époque égale exige un numéro plus grand.
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn the_epoch_is_a_floor_checked_before_the_release() {
    let mut f = Fabrique::honest();
    f.targets.delegations.first_mut().unwrap().epoch = 5;
    f.publish();
    let resolved = resolve(&f, APP).unwrap();
    let repo = resolved.repository;
    let at = |epoch, release| Installed {
        epoch,
        ..installed(repo, PUBLISHER, release)
    };
    assert_eq!(resolved.check_install(Some(&at(4, u64::MAX))), Ok(()));
    assert_eq!(resolved.check_install(Some(&at(5, 0))), Ok(()));
    assert_eq!(
        resolved.check_install(Some(&at(5, 1))),
        Err(Error::ReleaseRollback {
            installed: 1,
            offered: 1
        })
    );
    assert_eq!(
        resolved.check_install(Some(&at(6, 0))),
        Err(Error::EpochRollback {
            installed: 6,
            offered: 5
        })
    );
}

/// L'époque est signée par `targets` : la clé de l'éditeur seule ne peut
/// pas la changer (elle n'apparaît pas dans les métadonnées d'éditeur).
#[test]
fn the_epoch_survives_its_encoding() {
    let f = Fabrique::honest();
    let mut targets = f.targets.clone();
    targets.delegations.first_mut().unwrap().epoch = u64::MAX;
    let bytes = targets.encode().unwrap();
    assert_eq!(Targets::decode(&bytes).unwrap(), targets);
}

/// Attaques « fiche plus ancienne » (retour arrière par application) et
/// « confusion de dépôts » (même identifiant servi par un second dépôt).
#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_older_card_and_repository_confusion() {
    let mut f = Fabrique::honest();
    let repo = sha256(&f.root_file(1));
    let key = f.publisher_key.clone();
    resign_publisher(&mut f, &key, |p| {
        p.cards = vec![card_target(&card(APP, PUBLISHER, 3))];
    });
    let resolved = resolve(&f, APP).unwrap();
    assert_eq!(
        resolved.check_install(Some(&installed(repo, PUBLISHER, 2))),
        Ok(())
    );
    for release in [3, 4] {
        assert_eq!(
            resolved.check_install(Some(&installed(repo, PUBLISHER, release))),
            Err(Error::ReleaseRollback {
                installed: release,
                offered: 3
            })
        );
    }
    assert_eq!(
        resolved.check_install(Some(&installed([9; 32], PUBLISHER, 1))),
        Err(Error::PinnedRepository)
    );
    assert_eq!(
        resolved.check_install(Some(&installed(repo, "autre", 1))),
        Err(Error::PinnedPublisher)
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn withdrawn_cards_are_reported() {
    let mut f = Fabrique::honest();
    f.targets.withdrawn = vec![Withdrawn {
        id: APP.to_string(),
        release: 1,
    }];
    f.publish();
    assert!(resolve(&f, APP).unwrap().withdrawn);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn received_card_is_checked() {
    let mut f = Fabrique::honest();
    let good = card_bytes(&card(APP, PUBLISHER, 1));
    let resolved = resolve(&f, APP).unwrap();
    assert_eq!(
        resolved.verify_card(&good[1..]),
        Err(Error::LengthMismatch {
            role: RoleKind::Publisher
        })
    );
    let mut altered = good.clone();
    altered[10] ^= 1;
    assert_eq!(
        resolved.verify_card(&altered),
        Err(Error::HashMismatch {
            role: RoleKind::Publisher
        })
    );
    // Désignation signée d'octets qui ne sont pas une fiche.
    let key = f.publisher_key.clone();
    let junk = vec![0u8; 40];
    let mut junk_f = f.clone();
    resign_publisher(&mut junk_f, &key, |p| {
        p.cards = vec![CardTarget {
            id: APP.to_string(),
            release: 1,
            length: 40,
            crystal: CrystalId::of(&junk),
        }];
    });
    assert!(matches!(
        resolve(&junk_f, APP).unwrap().verify_card(&junk),
        Err(Error::Card(_))
    ));
    // Fiches signées qui ne disent pas la même chose que la désignation.
    for other in [
        card("org.exemple.autre", PUBLISHER, 1),
        card(APP, PUBLISHER, 2),
        card(APP, "autre", 1),
    ] {
        let bytes = card_bytes(&other);
        resign_publisher(&mut f, &key, |p| {
            p.cards = vec![CardTarget {
                id: APP.to_string(),
                ..card_target(&other)
            }];
            p.cards[0].release = 1;
        });
        assert_eq!(
            resolve(&f, APP).unwrap().verify_card(&bytes),
            Err(Error::CardMismatch)
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_publisher_key_is_never_a_top_level_key() {
    // Relecture de G.3, M-2 (preuve p5) : une clé `root` ou la clé en
    // ligne `timestamp` déléguée comme clé d'éditeur est refusée.
    for stolen in [0, 1] {
        let mut f = Fabrique::honest();
        let key = if stolen == 0 {
            f.root_keys[0].clone()
        } else {
            f.timestamp_key.clone()
        };
        f.targets.delegations[0].keys = role(1, &[&key]);
        f.publish();
        let mut state = client(&f);
        assert_eq!(
            update(&mut state, &f, f.now).map(|_| ()),
            Err(Error::KeyReused)
        );
    }
}

/// Racine suivante qui remplace toutes les clés autres que `root`, émise à
/// `f.now`, valable `seconds` secondes (secours de D18).
fn rescue(f: &mut Fabrique, seconds: u64) {
    f.targets_keys = vec![
        TestKey::new("targets-neuve-1"),
        TestKey::new("targets-neuve-2"),
    ];
    f.snapshot_key = TestKey::new("snapshot-neuve");
    f.timestamp_key = TestKey::new("timestamp-neuve");
    let mut next = f.next_root();
    next.header.expires = f.now + seconds;
    next.targets = role(1, &f.targets_keys.iter().collect::<Vec<_>>());
    next.snapshot = role(1, &[&f.snapshot_key]);
    next.timestamp = role(1, &[&f.timestamp_key]);
    let keys = two_root_keys(f);
    publish_root(f, next, &keys);
    f.publish();
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn attack_stolen_online_keys_cannot_push_the_clock_ahead() {
    // Relecture de G.3, I-2 (preuves p2) : avec les clés `targets`,
    // `snapshot` et `timestamp` volées, un jeu « émis » dans dix ans, ou
    // dans 80 jours, est refusé ; l'état n'est pas touché et le dépôt
    // honnête continue.
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    for ahead in [3_650 * DAY, 80 * DAY, MAX_CLOCK_SKEW + 1] {
        let mut attacker = f.clone();
        attacker.now = EPOCH + ahead;
        attacker.publish();
        assert_eq!(
            update(&mut state, &attacker, EPOCH).map(|_| ()),
            Err(Error::IssuedInFuture {
                role: RoleKind::Timestamp
            }),
            "{ahead}"
        );
        assert_eq!(state.highest_issued(), EPOCH);
    }
    // La borne est atteinte, pas dépassée.
    let mut attacker = f.clone();
    attacker.now = EPOCH + MAX_CLOCK_SKEW;
    attacker.publish();
    update(&mut state, &attacker, EPOCH).unwrap();
    assert_eq!(state.highest_issued(), EPOCH + MAX_CLOCK_SKEW);
    // Le dépôt honnête des jours suivants passe (ses versions dépassent
    // celles du voleur) : le gel par l'horloge est fini (preuve p2,
    // troisième test, inversée).
    for day in [1, 10, 79] {
        f.now = EPOCH + day * DAY;
        f.timestamp.as_mut().unwrap().header.version += 1;
        f.snapshot.as_mut().unwrap().header.version += 1;
        f.publish();
        update(&mut state, &f, f.now).unwrap();
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_rescue_root_resets_the_reference_before_its_freshness_check() {
    // Relecture de G.3, I-2 : l'oubli des états de `timestamp` et
    // `snapshot` après rotation précède le contrôle de fraîcheur de la
    // racine. Ici l'heure de référence a été avancée d'une heure (le
    // maximum) par des clés volées, et la racine de secours expire avant :
    // elle est acceptée, et l'heure de référence revient à son émission.
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    update(&mut state, &f, EPOCH).unwrap();
    let mut attacker = f.clone();
    attacker.now = EPOCH + MAX_CLOCK_SKEW;
    attacker.publish();
    update(&mut state, &attacker, EPOCH).unwrap();
    f.now = EPOCH + 60;
    rescue(&mut f, 1_800);
    update(&mut state, &f, EPOCH + 120).unwrap();
    assert_eq!(state.root().header.version, 2);
    assert_eq!(state.highest_issued(), EPOCH + 60);
    assert_eq!(state.highest_root_issued(), EPOCH + 60);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_client_without_a_clock_must_say_it_is_offline() {
    // Relecture de G.3, M-6 (preuve p8) : sans horloge, une heure de
    // référence figée rendrait le gel sans fin ; la mise à jour en ligne
    // est refusée, et le mode hors ligne explicite n'admet jamais de
    // retour arrière.
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    assert_eq!(update(&mut state, &f, 0).map(|_| ()), Err(Error::NoClock));
    let offline = Options {
        now: 0,
        offline: true,
    };
    let session = state
        .update(&mut f.transport(), &Unavailable, offline)
        .unwrap();
    assert_eq!(state.highest_issued(), EPOCH, "hors ligne, rien n'avance");
    assert_eq!(
        session
            .resolve(&mut f.transport(), &Unavailable, APP, 0)
            .map(|r| r.card.id),
        Ok(APP.to_string())
    );
    let online = update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(
        online
            .resolve(&mut f.transport(), &Unavailable, APP, 0)
            .map(|_| ()),
        Err(Error::NoClock)
    );
    // Deux ans plus tard, avec une horloge : l'instantané du premier jour
    // est expiré (il était accepté pour toujours sans horloge).
    let old = f.clone();
    f.publish();
    let mut later = state.clone();
    assert_eq!(
        update(&mut later, &old, EPOCH + 730 * DAY).map(|_| ()),
        Err(Error::Expired {
            role: RoleKind::Root
        })
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn a_session_judges_freshness_when_it_resolves() {
    // Relecture de G.3, M-8 : une `Session` gardée au-delà de l'expiration
    // de `timestamp` ne résout plus rien.
    let f = Fabrique::honest();
    let mut state = client(&f);
    let session = update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(session.updated_at(), EPOCH);
    assert!(
        session
            .resolve(&mut f.transport(), &Unavailable, APP, EPOCH + DAY - 1)
            .is_ok()
    );
    assert_eq!(
        session
            .resolve(&mut f.transport(), &Unavailable, APP, EPOCH + DAY)
            .map(|_| ()),
        Err(Error::Expired {
            role: RoleKind::Timestamp
        })
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn raising_a_threshold_alone_also_forgets() {
    // Relecture de G.3, M-9 : relever le seuil de `timestamp` sans changer
    // ses clés (réponse à un vol présumé) fait oublier la version avancée
    // par le voleur.
    let mut f = Fabrique::honest();
    let mut state = client(&f);
    let second = TestKey::new("timestamp-bis");
    let mut root = f.next_root();
    root.timestamp = role(1, &[&f.timestamp_key, &second]);
    let keys = two_root_keys(&f);
    publish_root(&mut f, root, &keys);
    f.publish();
    update(&mut state, &f, EPOCH).unwrap();
    // Le voleur de la clé `timestamp` avance la version.
    let mut evil = f.clone();
    for _ in 0..5 {
        evil.publish();
    }
    update(&mut state, &evil, EPOCH).unwrap();
    let stolen = state.timestamp().unwrap().header.version;
    // Même clés, seuil 2 ; le dépôt repart à une version plus basse,
    // signée par les deux clés.
    let mut root = f.next_root();
    root.timestamp = role(2, &[&f.timestamp_key, &second]);
    publish_root(&mut f, root, &keys);
    f.publish();
    let ts = f.timestamp.unwrap();
    assert!(ts.header.version < stolen);
    f.files.insert(
        "metadata/timestamp.bin".to_string(),
        signed(
            ts.encode().unwrap(),
            meta::domain(RoleKind::Timestamp),
            &[&f.timestamp_key, &second],
        ),
    );
    update(&mut state, &f, EPOCH).unwrap();
    assert_eq!(state.timestamp().unwrap().header.version, ts.header.version);
}

/// Resigne `targets` après `edit`, et la chaîne au-dessus.
fn resign_targets(f: &mut Fabrique, edit: impl FnOnce(&mut Targets)) {
    edit(&mut f.targets);
    let file = signed(
        f.targets.encode().unwrap(),
        meta::domain(RoleKind::Targets),
        &[&f.targets_keys[0]],
    );
    let version = f.targets.header.version;
    f.files
        .insert(format!("metadata/{version}.targets.bin"), file.clone());
    resign_snapshot(f, |s| s.targets = MetaRef::of(version, &file));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signatures et listes longues : heures sous Miri ; code sûr, `unsafe` des dépendances couvert par les autres tests"
)]
fn snapshot_and_targets_issuance_raise_the_reference() {
    // Relecture de G.3, M-10 (mutants M18 et M31) : l'émission de
    // `snapshot` et celle de `targets` font monter l'heure de référence.
    for (snapshot_ahead, targets_ahead) in [(100, 0), (0, 200)] {
        let mut f = Fabrique::honest();
        let mut state = client(&f);
        resign_targets(&mut f, |t| t.header.issued = EPOCH + targets_ahead);
        resign_snapshot(&mut f, |s| s.header.issued = EPOCH + snapshot_ahead);
        update(&mut state, &f, EPOCH).unwrap();
        assert_eq!(
            state.highest_issued(),
            EPOCH + snapshot_ahead.max(targets_ahead)
        );
    }
}
