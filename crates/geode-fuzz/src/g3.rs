//! Cibles de fuzzing du jalon G.3 : métadonnées des rôles et déroulé du
//! client face à un transport hostile.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use geode_trust::client::{Fetch, Options, Sink, Transport, TrustState};
use geode_trust::fabrique::{APP, DAY, EPOCH, Fabrique, MemoryTransport, TestKey, role};
use geode_trust::meta::{Publisher, Root, Signed, Snapshot, Targets, Timestamp};
use geode_trust::sig::Unavailable;
use geode_trust::{Error, RoleKind};

use crate::mutate::mutate;
use crate::rng::Rng;
use crate::targets::Verdict;

/// Nom de la variante d'un refus de confiance.
#[must_use]
pub fn trust_kind(error: &Error) -> &'static str {
    match error {
        Error::Canon(_) => "Canon",
        Error::UnsupportedScheme { .. } => "UnsupportedScheme",
        Error::InvalidKey => "InvalidKey",
        Error::SignatureLength { .. } => "SignatureLength",
        Error::TooMany { .. } => "TooMany",
        Error::Empty { .. } => "Empty",
        Error::NotSorted { .. } => "NotSorted",
        Error::BadThreshold => "BadThreshold",
        Error::KeyReused => "KeyReused",
        Error::InvalidName => "InvalidName",
        Error::PrefixOverlap => "PrefixOverlap",
        Error::WrongRole { .. } => "WrongRole",
        Error::InvalidField => "InvalidField",
        Error::Threshold { .. } => "Threshold",
        Error::RootVersion { .. } => "RootVersion",
        Error::Rollback { .. } => "Rollback",
        Error::Expired { .. } => "Expired",
        Error::VersionMismatch { .. } => "VersionMismatch",
        Error::LengthMismatch { .. } => "LengthMismatch",
        Error::HashMismatch { .. } => "HashMismatch",
        Error::TooLarge { .. } => "TooLarge",
        Error::Missing { .. } => "Missing",
        Error::Transport { .. } => "Transport",
        Error::NotInSnapshot => "NotInSnapshot",
        Error::NameMismatch => "NameMismatch",
        Error::NotDelegated => "NotDelegated",
        Error::OutsideDelegation => "OutsideDelegation",
        Error::UnknownApp => "UnknownApp",
        Error::PinnedRepository => "PinnedRepository",
        Error::PinnedPublisher => "PinnedPublisher",
        Error::EpochRollback { .. } => "EpochRollback",
        Error::ReleaseRollback { .. } => "ReleaseRollback",
        Error::Card(_) => "Card",
        Error::CardMismatch => "CardMismatch",
        Error::IssuedInFuture { .. } => "IssuedInFuture",
        Error::NoClock => "NoClock",
    }
}

/// Histoire d'un dépôt honnête : deux publications, une rotation de la
/// clé `timestamp` par la racine 2, une troisième publication. Garde
/// chaque fichier et chaque corps publiés.
struct History {
    /// Tous les fichiers servis un jour par le dépôt (le dernier
    /// `timestamp` sous son nom fixe ; les anciens sous `old/<n>`).
    files: BTreeMap<String, Vec<u8>>,
    /// Racine 1, importée par le client.
    root: Vec<u8>,
    /// `timestamp`, `snapshot`, `targets` et éditeurs honnêtes.
    timestamps: Vec<Timestamp>,
    snapshots: Vec<Snapshot>,
    targets: Vec<Targets>,
    publishers: Vec<Publisher>,
    /// Corps de chaque rôle, pour `metadata_decode`.
    bodies: Vec<(RoleKind, Vec<u8>)>,
}

fn collect(f: &Fabrique, history: &mut History) {
    let ts = f.timestamp.unwrap_or_else(|| unreachable!("publié"));
    let snapshot = f.snapshot.clone().unwrap_or_else(|| unreachable!("publié"));
    history.files.insert(
        format!("old/{}", ts.header.version),
        f.files
            .get("metadata/timestamp.bin")
            .cloned()
            .unwrap_or_default(),
    );
    history
        .files
        .extend(f.files.iter().map(|(k, v)| (k.clone(), v.clone())));
    history.timestamps.push(ts);
    history.snapshots.push(snapshot);
    history.targets.push(f.targets.clone());
    history.publishers.push(f.publisher.clone());
}

fn history() -> &'static History {
    static HISTORY: OnceLock<History> = OnceLock::new();
    HISTORY.get_or_init(|| {
        let mut f = Fabrique::honest();
        let mut h = History {
            files: BTreeMap::new(),
            root: f.root_file(1),
            timestamps: vec![],
            snapshots: vec![],
            targets: vec![],
            publishers: vec![],
            bodies: vec![],
        };
        collect(&f, &mut h);
        f.now = EPOCH.saturating_add(DAY / 4);
        f.publish();
        collect(&f, &mut h);
        let key = TestKey::new("timestamp-2");
        let mut root = f.next_root();
        root.timestamp = role(1, &[&key]);
        let signers = f
            .root_keys
            .get(..2)
            .map(<[TestKey]>::to_vec)
            .unwrap_or_default();
        f.publish_root(root, &signers.iter().collect::<Vec<_>>());
        f.timestamp_key = key;
        f.now = EPOCH.saturating_add(DAY / 2);
        f.publish();
        collect(&f, &mut h);
        let body = |encoded: Result<Vec<u8>, Error>| encoded.unwrap_or_default();
        h.bodies = vec![
            (RoleKind::Root, body(f.root.encode())),
            (RoleKind::Targets, body(f.targets.encode())),
            (RoleKind::Publisher, body(f.publisher.encode())),
            (
                RoleKind::Snapshot,
                body(h.snapshots.last().map_or(Ok(vec![]), Snapshot::encode)),
            ),
            (
                RoleKind::Timestamp,
                body(h.timestamps.last().map_or(Ok(vec![]), Timestamp::encode)),
            ),
        ];
        h
    })
}

/// Décode `body` comme un corps du rôle `role` et le réencode.
fn reencode(role: RoleKind, body: &[u8]) -> Result<Vec<u8>, Error> {
    match role {
        RoleKind::Root => Root::decode(body)?.encode(),
        RoleKind::Targets => Targets::decode(body)?.encode(),
        RoleKind::Publisher => Publisher::decode(body)?.encode(),
        RoleKind::Snapshot => Snapshot::decode(body)?.encode(),
        RoleKind::Timestamp => Timestamp::decode(body)?.encode(),
    }
}

/// `metadata_decode` : corps d'un rôle honnête (ou enveloppe signée)
/// muté, lu par le décodeur de son rôle ou d'un autre ; jamais de
/// panique ; toute valeur acceptée se réencode à l'identique.
///
/// # Errors
/// Description de la propriété violée.
pub fn metadata_decode(rng: &mut Rng) -> Result<Verdict, String> {
    let h = history();
    if rng.one_in(4) {
        let names: Vec<&String> = h.files.keys().collect();
        let name = names.get(rng.index(names.len())).copied();
        let mut bytes = name
            .and_then(|n| h.files.get(n))
            .cloned()
            .unwrap_or_default();
        mutate(rng, &mut bytes);
        return match Signed::decode(&bytes, RoleKind::Root, u64::MAX) {
            Err(error) => Ok(Verdict::Refused(trust_kind(&error))),
            Ok(signed) => match signed.encode() {
                Ok(again) if again == bytes => Ok(Verdict::Accepted),
                other => Err(format!("enveloppe acceptée, autre encodage : {other:?}")),
            },
        };
    }
    let (role, body) = h
        .bodies
        .get(rng.index(h.bodies.len()))
        .cloned()
        .ok_or("aucun corps")?;
    let mut bytes = body;
    mutate(rng, &mut bytes);
    let reader = if rng.one_in(8) {
        let roles = [
            RoleKind::Root,
            RoleKind::Targets,
            RoleKind::Publisher,
            RoleKind::Snapshot,
            RoleKind::Timestamp,
        ];
        rng.pick(&roles, role)
    } else {
        role
    };
    match reencode(reader, &bytes) {
        Err(error) => Ok(Verdict::Refused(trust_kind(&error))),
        Ok(again) if again == bytes => Ok(Verdict::Accepted),
        Ok(_) => Err(format!(
            "corps {reader:?} accepté, autre encodage : {bytes:02x?}"
        )),
    }
}

/// Transport hostile : pour chaque demande, sert le bon fichier, un
/// fichier muté, un autre fichier du dépôt, un flot sans fin, une absence
/// ou une panne.
struct Hostile<'r> {
    rng: &'r mut Rng,
    files: &'r BTreeMap<String, Vec<u8>>,
}

impl Transport for Hostile<'_> {
    fn fetch(&mut self, path: &str, sink: &mut Sink) -> Result<(), Fetch> {
        let honest = self.files.get(path);
        let bytes = match self.rng.below(16) {
            0 => return Err(Fetch::NotFound),
            1 => return Err(Fetch::Failed),
            2 => {
                // Un autre fichier ; une fois sur deux un ancien
                // `timestamp` (rejeu, retour arrière).
                let old = self.rng.one_in(2);
                let names: Vec<&String> = self
                    .files
                    .keys()
                    .filter(|name| !old || name.starts_with("old/"))
                    .collect();
                let name = names.get(self.rng.index(names.len())).copied();
                name.and_then(|n| self.files.get(n))
                    .cloned()
                    .unwrap_or_default()
            }
            3 => {
                // Flot sans fin : le récipient doit le couper à sa borne.
                let chunk = [0u8; 4096];
                for _ in 0..=sink.max() / 4096 {
                    sink.push(&chunk).map_err(|_| Fetch::Failed)?;
                }
                return Err(Fetch::Failed);
            }
            4..=6 => {
                let mut bytes = honest.cloned().ok_or(Fetch::NotFound)?;
                mutate(self.rng, &mut bytes);
                bytes
            }
            _ => honest.cloned().ok_or(Fetch::NotFound)?,
        };
        for chunk in bytes.chunks(self.rng.index(8192).saturating_add(1)) {
            sink.push(chunk).map_err(|_| Fetch::Failed)?;
        }
        Ok(())
    }
}

/// `client_session` : client neuf (racine 1) mis à jour puis résolvant
/// [`APP`] face à un transport hostile. Jamais de panique ; tout ce qui
/// est accepté est honnête et cohérent : `timestamp`, `snapshot`,
/// `targets` et éditeur viennent tous de l'histoire du dépôt, `snapshot`
/// est celui que désigne `timestamp`, `targets` celui que désigne
/// `snapshot`.
///
/// # Errors
/// Description de la propriété violée.
pub fn client_session(rng: &mut Rng) -> Result<Verdict, String> {
    let h = history();
    let mut state = TrustState::import(&h.root, &Unavailable)
        .map_err(|e| format!("racine honnête refusée : {e:?}"))?;
    let options = Options {
        now: EPOCH.saturating_add(DAY / 2),
        offline: rng.one_in(8),
    };
    // Un client sur deux a déjà vu le dépôt honnête à jour : le transport
    // hostile ne peut alors que le faire reculer, ce qui doit être refusé.
    if rng.one_in(2) {
        let mut honest = MemoryTransport::new(h.files.clone());
        state
            .update(&mut honest, &Unavailable, options)
            .map_err(|e| format!("dépôt honnête refusé : {e:?}"))?;
    }
    let mut hostile = Hostile {
        rng,
        files: &h.files,
    };
    let session = match state.update(&mut hostile, &Unavailable, options) {
        Err(error) => return Ok(Verdict::Refused(trust_kind(&error))),
        Ok(session) => session,
    };
    let ts = state.timestamp().ok_or("timestamp non retenu")?;
    let snapshot = state.snapshot().ok_or("snapshot non retenu")?;
    if !h.timestamps.contains(ts) || !h.snapshots.contains(snapshot) {
        return Err(format!("métadonnée non honnête acceptée : {ts:?}"));
    }
    if ts.snapshot.version != snapshot.header.version
        || snapshot.targets.version != session.targets().header.version
        || !h.targets.contains(session.targets())
    {
        return Err(format!("instantané mélangé accepté : {ts:?}"));
    }
    match session.resolve(&mut hostile, &Unavailable, APP, session.updated_at()) {
        Err(error) => Ok(Verdict::Refused(trust_kind(&error))),
        Ok(resolved) => {
            let honest = h
                .publishers
                .iter()
                .any(|p| p.cards.contains(&resolved.card));
            if honest {
                Ok(Verdict::Accepted)
            } else {
                Err(format!("fiche non honnête acceptée : {resolved:?}"))
            }
        }
    }
}
