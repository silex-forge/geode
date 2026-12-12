//! Fabrique de dépôts de test : clés, racines, délégations, versions et
//! expirations à volonté (plan G.3, livrable « fabrique »).
//!
//! **Clés de test seulement** : chaque clé est dérivée de façon
//! déterministe d'une étiquette publique (`geode/v1/CLE-DE-TEST/<étiquette>`)
//! ; elle n'a aucune valeur et ne doit jamais signer un vrai dépôt. Aucune
//! clé privée réelle n'existe dans le dépôt de Géode.
//!
//! `FakePostQuantum` est un **faux** schéma post-quantique, pour tester
//! la règle « les deux moitiés, toujours » sans implantation de SLH-DSA :
//! n'importe qui peut forger ses signatures, il ne sert qu'aux tests.

// Code de test : une fabrique invalide est une erreur du test, qui panique.
#![allow(clippy::missing_panics_doc, clippy::indexing_slicing)]

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey};
use geode_format::card::{Arch, Card, Declarations, Entry, EntryKind, Quota};
use geode_format::merkle::CrystalId;
use geode_format::sha256::{Sha256, sha256};

use crate::client::{Fetch, Sink, Transport};
use crate::meta::{
    self, CardTarget, Delegation, Header, MetaRef, Publisher, Root, Signed, Snapshot, Targets,
    Timestamp,
};
use crate::sig::{
    PostQuantum, PublicKey, RoleKeys, SLH_DSA_PUBLIC_LEN, SLH_DSA_SIGNATURE_LEN, Signature, message,
};
use crate::{Error, RoleKind};

/// Heure de départ des dépôts de test (2027-01-15, secondes UNIX).
pub const EPOCH: u64 = 1_800_000_000;
/// Un jour, en secondes.
pub const DAY: u64 = 86_400;

/// Faux schéma post-quantique (tests seulement, forgeable).
#[derive(Clone, Copy, Debug, Default)]
pub struct FakePostQuantum;

/// Signature du faux schéma : SHA-256 en mode compteur de la clé publique
/// et du message.
fn fake_signature(public: &[u8; SLH_DSA_PUBLIC_LEN], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SLH_DSA_SIGNATURE_LEN);
    let mut counter: u32 = 0;
    while out.len() < SLH_DSA_SIGNATURE_LEN {
        let mut h = Sha256::new();
        h.update(b"geode/v1/FAUX-PQ");
        h.update(public);
        h.update(msg);
        h.update(&counter.to_le_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(SLH_DSA_SIGNATURE_LEN);
    out
}

impl PostQuantum for FakePostQuantum {
    fn verify(&self, public: &[u8; SLH_DSA_PUBLIC_LEN], msg: &[u8], signature: &[u8]) -> bool {
        fake_signature(public, msg) == signature
    }
}

/// Clé de test, dérivée de son étiquette.
#[derive(Clone, Debug)]
pub struct TestKey {
    /// Moitié Ed25519.
    signing: SigningKey,
    /// Moitié du faux schéma post-quantique (clé hybride).
    post_quantum: Option<[u8; SLH_DSA_PUBLIC_LEN]>,
    /// Clé publique, calculée une fois (la validation du point coûte, et
    /// beaucoup sous Miri).
    public: PublicKey,
}

/// Graine de la clé de test d'étiquette `label`.
fn seed(kind: &str, label: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"geode/v1/CLE-DE-TEST/");
    h.update(kind.as_bytes());
    h.update(b"/");
    h.update(label.as_bytes());
    h.finalize()
}

impl TestKey {
    /// Clé provisoire (Ed25519 seul) d'étiquette `label`.
    #[must_use]
    pub fn new(label: &str) -> Self {
        Self::with(SigningKey::from_bytes(&seed("ed25519", label)), None)
    }

    /// Clé de moitiés `signing` et `post_quantum`.
    fn with(signing: SigningKey, post_quantum: Option<[u8; SLH_DSA_PUBLIC_LEN]>) -> Self {
        let public = match PublicKey::new(signing.verifying_key().to_bytes(), post_quantum) {
            Ok(key) => key,
            Err(_) => unreachable!("une clé Ed25519 engendrée est valide"),
        };
        Self {
            signing,
            post_quantum,
            public,
        }
    }

    /// Clé hybride (Ed25519 et faux schéma post-quantique).
    #[must_use]
    pub fn hybrid(label: &str) -> Self {
        Self::with(
            SigningKey::from_bytes(&seed("ed25519", label)),
            Some(seed("faux-pq", label)),
        )
    }

    /// Clé publique.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.public.clone()
    }

    /// Signe le corps `body` au domaine `domain`.
    #[must_use]
    pub fn sign(&self, domain: &str, body: &[u8]) -> Signature {
        let msg = message(domain, body).unwrap_or_default();
        Signature {
            key: *self.public.id(),
            ed25519: self.signing.sign(&msg).to_bytes(),
            post_quantum: self
                .post_quantum
                .map(|pq| fake_signature(&pq, &msg))
                .unwrap_or_default(),
        }
    }
}

/// Rôle de seuil `threshold` sur les clés `keys`.
#[must_use]
pub fn role(threshold: u8, keys: &[&TestKey]) -> RoleKeys {
    match RoleKeys::new(threshold, keys.iter().map(|k| k.public()).collect()) {
        Ok(role) => role,
        Err(error) => unreachable!("rôle de test invalide : {error:?}"),
    }
}

/// Enveloppe du corps `body` signée au domaine `domain` par `keys`.
#[must_use]
pub fn signed(body: Vec<u8>, domain: &str, keys: &[&TestKey]) -> Vec<u8> {
    let signatures = keys.iter().map(|k| k.sign(domain, &body)).collect();
    match (Signed { body, signatures }).encode() {
        Ok(bytes) => bytes,
        Err(error) => unreachable!("enveloppe de test invalide : {error:?}"),
    }
}

/// Corps encodé, ou panique (fabrique de test).
fn body(encoded: Result<Vec<u8>, Error>) -> Vec<u8> {
    match encoded {
        Ok(bytes) => bytes,
        Err(error) => unreachable!("corps de test invalide : {error:?}"),
    }
}

/// Fiche valide minimale de l'application `id` de l'éditeur `publisher`.
#[must_use]
pub fn card(id: &str, publisher: &str, release: u64) -> Card {
    let entry = |path: &str, kind, size| Entry {
        path: path.to_string(),
        kind,
        size,
        id: CrystalId([7; 32]),
    };
    Card {
        id: id.to_string(),
        publisher: publisher.to_string(),
        version: String::from("1.0.0"),
        release,
        abi: (1, 0),
        arch: Arch::X86_64,
        entries: vec![
            entry("hello", EntryKind::Binary, 10),
            entry("icon.svg", EntryKind::Icon, 100),
            entry("l10n/fr.ftl", EntryKind::L10n, 50),
        ],
        main_binary: String::from("hello"),
        helpers: vec![],
        declarations: Declarations::default(),
        quota: Quota {
            memory: 1,
            cpu: 1,
            cpus: 1,
            config: 0,
            cache: 0,
            data: 0,
        },
        languages: vec![String::from("fr")],
        fallback: String::from("fr"),
        icon: String::from("icon.svg"),
        provenance: None,
    }
}

/// Fiche encodée.
#[must_use]
pub fn card_bytes(card: &Card) -> Vec<u8> {
    match card.encode() {
        Ok(bytes) => bytes,
        Err(error) => unreachable!("fiche de test invalide : {error:?}"),
    }
}

/// Désignation d'une fiche encodée.
#[must_use]
pub fn card_target(card: &Card) -> CardTarget {
    let bytes = card_bytes(card);
    CardTarget {
        id: card.id.clone(),
        release: card.release,
        length: bytes.len() as u64,
        crystal: CrystalId::of(&bytes),
    }
}

/// Dépôt de test honnête, que les tests d'attaque corrompent.
#[derive(Clone, Debug)]
pub struct Fabrique {
    /// Heure de la prochaine signature.
    pub now: u64,
    /// Clés `root` (seuil 2 sur 3).
    pub root_keys: Vec<TestKey>,
    /// Clés `targets` (seuil 1 sur 2).
    pub targets_keys: Vec<TestKey>,
    /// Clé `snapshot`.
    pub snapshot_key: TestKey,
    /// Clé `timestamp`.
    pub timestamp_key: TestKey,
    /// Clé de l'éditeur `exemple` (préfixe `org.exemple.`).
    pub publisher_key: TestKey,
    /// Dernière racine publiée.
    pub root: Root,
    /// Corps de `targets` à publier.
    pub targets: Targets,
    /// Corps de l'éditeur à publier.
    pub publisher: Publisher,
    /// Dernier `snapshot` publié.
    pub snapshot: Option<Snapshot>,
    /// Dernier `timestamp` publié.
    pub timestamp: Option<Timestamp>,
    /// Fichiers du dépôt (D29).
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Nom de l'éditeur de test.
pub const PUBLISHER: &str = "exemple";
/// Application de test.
pub const APP: &str = "org.exemple.hello";

impl Fabrique {
    /// Dépôt honnête : racine 1, puis une publication de chaque rôle,
    /// avec la fiche de [`APP`] au numéro 1.
    #[must_use]
    pub fn honest() -> Self {
        Self::with_keys(TestKey::new)
    }

    /// Dépôt honnête dont toutes les clés sont hybrides.
    #[must_use]
    pub fn hybrid() -> Self {
        Self::with_keys(TestKey::hybrid)
    }

    fn with_keys(key: impl Fn(&str) -> TestKey) -> Self {
        let root_keys = vec![key("root-1"), key("root-2"), key("root-3")];
        let targets_keys = vec![key("targets-1"), key("targets-2")];
        let snapshot_key = key("snapshot-1");
        let timestamp_key = key("timestamp-1");
        let publisher_key = key("exemple-1");
        let now = EPOCH;
        let root = Root {
            header: Header {
                version: 1,
                issued: now,
                expires: now.saturating_add(365 * DAY),
            },
            root: role(2, &root_keys.iter().collect::<Vec<_>>()),
            targets: role(1, &targets_keys.iter().collect::<Vec<_>>()),
            snapshot: role(1, &[&snapshot_key]),
            timestamp: role(1, &[&timestamp_key]),
        };
        let targets = Targets {
            header: Header {
                version: 0,
                issued: now,
                expires: now,
            },
            delegations: vec![Delegation {
                name: PUBLISHER.to_string(),
                display: String::from("Exemple et fils"),
                epoch: 0,
                prefixes: vec![String::from("org.exemple.")],
                keys: role(1, &[&publisher_key]),
            }],
            withdrawn: vec![],
        };
        let publisher = Publisher {
            header: targets.header,
            name: PUBLISHER.to_string(),
            cards: vec![card_target(&card(APP, PUBLISHER, 1))],
        };
        let mut fabrique = Self {
            now,
            root_keys,
            targets_keys,
            snapshot_key,
            timestamp_key,
            publisher_key,
            root,
            targets,
            publisher,
            snapshot: None,
            timestamp: None,
            files: BTreeMap::new(),
        };
        let first = fabrique.root.clone();
        let signers: Vec<TestKey> = fabrique.root_keys.iter().take(2).cloned().collect();
        fabrique.publish_root(first, &signers.iter().collect::<Vec<_>>());
        fabrique.publish();
        fabrique
    }

    /// Octets de la racine de version `version`.
    #[must_use]
    pub fn root_file(&self, version: u64) -> Vec<u8> {
        self.files
            .get(&alloc::format!("metadata/root/{version}.root.bin"))
            .cloned()
            .unwrap_or_default()
    }

    /// Racine suivante (version + 1, émise maintenant, un an), mêmes clés.
    #[must_use]
    pub fn next_root(&self) -> Root {
        let mut root = self.root.clone();
        root.header = Header {
            version: root.header.version.saturating_add(1),
            issued: self.now,
            expires: self.now.saturating_add(365 * DAY),
        };
        root
    }

    /// Publie `root`, signée par `signers`.
    pub fn publish_root(&mut self, root: Root, signers: &[&TestKey]) {
        let bytes = signed(body(root.encode()), meta::domain(RoleKind::Root), signers);
        self.files.insert(
            alloc::format!("metadata/root/{}.root.bin", root.header.version),
            bytes,
        );
        self.root = root;
    }

    /// En-tête suivant d'un rôle de version `version` et de durée `days`.
    fn header(&self, version: u64, days: u64) -> Header {
        Header {
            version: version.saturating_add(1),
            issued: self.now,
            expires: self.now.saturating_add(days.saturating_mul(DAY)),
        }
    }

    /// Publie l'éditeur, `targets`, `snapshot` et `timestamp`, chacun à sa
    /// version suivante (le dépôt écrit `timestamp` en dernier, D29).
    pub fn publish(&mut self) {
        self.publisher.header = self.header(self.publisher.header.version, 90);
        let publisher = signed(
            body(self.publisher.encode()),
            &meta::publisher_domain(PUBLISHER),
            &[&self.publisher_key],
        );
        self.targets.header = self.header(self.targets.header.version, 90);
        let targets = signed(
            body(self.targets.encode()),
            meta::domain(RoleKind::Targets),
            &[&self.targets_keys[0]],
        );
        let version = self.snapshot.as_ref().map_or(0, |s| s.header.version);
        let snapshot = Snapshot {
            header: self.header(version, 7),
            targets: MetaRef::of(self.targets.header.version, &targets),
            publishers: vec![(
                PUBLISHER.to_string(),
                MetaRef::of(self.publisher.header.version, &publisher),
            )],
        };
        let snapshot_file = signed(
            body(snapshot.encode()),
            meta::domain(RoleKind::Snapshot),
            &[&self.snapshot_key],
        );
        let version = self.timestamp.as_ref().map_or(0, |t| t.header.version);
        let timestamp = Timestamp {
            header: self.header(version, 1),
            snapshot: MetaRef::of(snapshot.header.version, &snapshot_file),
        };
        let timestamp_file = signed(
            body(timestamp.encode()),
            meta::domain(RoleKind::Timestamp),
            &[&self.timestamp_key],
        );
        self.files.insert(
            alloc::format!(
                "metadata/publisher/{PUBLISHER}/{}.targets.bin",
                self.publisher.header.version
            ),
            publisher,
        );
        self.files.insert(
            alloc::format!("metadata/{}.targets.bin", self.targets.header.version),
            targets,
        );
        self.files.insert(
            alloc::format!("metadata/{}.snapshot.bin", snapshot.header.version),
            snapshot_file,
        );
        self.files
            .insert(String::from("metadata/timestamp.bin"), timestamp_file);
        self.snapshot = Some(snapshot);
        self.timestamp = Some(timestamp);
    }

    /// Transport qui sert les fichiers du dépôt.
    #[must_use]
    pub fn transport(&self) -> MemoryTransport {
        MemoryTransport::new(self.files.clone())
    }
}

/// Transport en mémoire, qui verse par morceaux et note chaque demande.
#[derive(Clone, Debug)]
pub struct MemoryTransport {
    /// Fichiers servis.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Taille des morceaux versés.
    pub chunk: usize,
    /// Demandes reçues : chemin et borne.
    pub requests: Vec<(String, u64)>,
}

impl MemoryTransport {
    /// Transport de `files`.
    #[must_use]
    pub const fn new(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            files,
            chunk: 4_096,
            requests: Vec::new(),
        }
    }
}

impl Transport for MemoryTransport {
    fn fetch(&mut self, path: &str, sink: &mut Sink) -> Result<(), Fetch> {
        self.requests.push((path.to_string(), sink.max()));
        let file = self.files.get(path).ok_or(Fetch::NotFound)?;
        for chunk in file.chunks(self.chunk.max(1)) {
            sink.push(chunk).map_err(|_| Fetch::Failed)?;
        }
        Ok(())
    }
}

/// Transport qui verse sans fin des octets nuls (données sans fin, A1) et
/// compte ce qu'il a versé.
#[derive(Clone, Debug, Default)]
pub struct EndlessTransport {
    /// Octets acceptés par le récipient.
    pub served: u64,
}

impl Transport for EndlessTransport {
    fn fetch(&mut self, _: &str, sink: &mut Sink) -> Result<(), Fetch> {
        let chunk = [0u8; 4_096];
        // Un récipient honnête refuse au plus tard après sa borne. Si le
        // récipient a cessé de refuser (défaut, ou mutant), le transport
        // s'arrête de lui-même une fois la borne franchie, et le test voit
        // `served > max` : la boucle n'est jamais infinie, même quand la
        // condition qu'elle éprouve est fausse.
        while self.served <= sink.max() {
            if sink.push(&chunk).is_err() {
                return Err(Fetch::Failed);
            }
            self.served = self.served.saturating_add(4_096);
        }
        Ok(())
    }
}

/// SHA-256 d'un fichier, pour les tests.
#[must_use]
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    sha256(bytes)
}
