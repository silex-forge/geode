//! Déroulé du client (D17 à D23, D27), dans l'ordre de TUF \[S1\] 5.3 à
//! 5.6 : chaîne des racines, `timestamp`, `snapshot`, `targets`, puis à la
//! demande la métadonnée de l'éditeur d'un identifiant.
//!
//! - Aucune entrée-sortie : chaque fichier est demandé au
//!   [`Transport`] avec sa borne, portée par un [`Sink`] qui coupe tout
//!   ce qui la dépasse (données sans fin, D23).
//! - L'état retenu ([`TrustState`]) n'est remplacé qu'au succès complet
//!   d'une mise à jour : un échec n'y laisse rien.
//! - Heure de référence : `max(heure de l'appelant, plus haute date
//!   d'émission déjà vue)` ; reculer l'horloge ne rouvre pas une
//!   métadonnée expirée (D21). En mode hors ligne explicite (D22),
//!   l'expiration n'est pas exigée, le retour arrière toujours refusé.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use geode_format::card::Card;
use geode_format::merkle::CrystalId;
use geode_format::sha256::{Digest, sha256};

use crate::Result;
use crate::error::{Error, RoleKind};
use crate::meta::{
    self, CardTarget, MAX_META_LEN, MAX_ROOT_LEN, MAX_TIMESTAMP_LEN, MetaRef, Publisher, Root,
    Signed, Snapshot, Targets, Timestamp,
};
use crate::sig::PostQuantum;

/// Nombre maximal de racines suivies en une mise à jour (TUF \[S1\] 5.3.3 :
/// une chaîne plus longue reprend à la mise à jour suivante).
pub const MAX_ROOT_STEPS: u64 = 32;

/// Avance tolérée d'une date d'émission en ligne sur l'heure de base
/// (secondes) : `timestamp`, `snapshot`, `targets` et éditeurs ne peuvent
/// pas être émis plus tard que `max(horloge, plus haute émission de root)
/// + MAX_CLOCK_SKEW` (relecture de G.3, I-2).
pub const MAX_CLOCK_SKEW: u64 = 3_600;

/// Récipient borné d'un téléchargement : refuse tout octet au-delà de sa
/// borne, et s'en souvient.
#[derive(Debug)]
pub struct Sink {
    /// Octets reçus.
    bytes: Vec<u8>,
    /// Borne de la demande.
    max: u64,
    /// Vrai si le transport a tenté de dépasser la borne.
    overflow: bool,
}

/// Dépassement de la borne d'un [`Sink`] : le transport doit s'arrêter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overflow;

impl Sink {
    /// Récipient vide de borne `max`.
    #[must_use]
    pub const fn new(max: u64) -> Self {
        Self {
            bytes: Vec::new(),
            max,
            overflow: false,
        }
    }

    /// Borne de la demande.
    #[must_use]
    pub const fn max(&self) -> u64 {
        self.max
    }

    /// Ajoute `chunk`, ou le refuse en entier s'il dépasse la borne.
    ///
    /// # Errors
    /// [`Overflow`] au-delà de la borne (rien n'est ajouté).
    pub fn push(&mut self, chunk: &[u8]) -> core::result::Result<(), Overflow> {
        let total = (self.bytes.len() as u64).checked_add(chunk.len() as u64);
        if self.overflow || total.is_none_or(|total| total > self.max) {
            self.overflow = true;
            return Err(Overflow);
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }
}

/// Échec d'un transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// Fichier absent du dépôt.
    NotFound,
    /// Toute autre panne.
    Failed,
}

/// Source des fichiers d'un dépôt (D29) : réseau, disque, mémoire.
pub trait Transport {
    /// Verse le fichier `path` dans `sink`, et s'arrête au premier refus
    /// de `sink`.
    ///
    /// # Errors
    /// [`Fetch::NotFound`] si le fichier n'existe pas, [`Fetch::Failed`]
    /// sinon.
    fn fetch(&mut self, path: &str, sink: &mut Sink) -> core::result::Result<(), Fetch>;
}

/// Télécharge `path` sous la borne `max`.
fn download(
    transport: &mut dyn Transport,
    path: &str,
    role: RoleKind,
    max: u64,
) -> Result<Vec<u8>> {
    let mut sink = Sink::new(max);
    let fetched = transport.fetch(path, &mut sink);
    if sink.overflow {
        return Err(Error::TooLarge { role, max });
    }
    match fetched {
        Ok(()) => Ok(sink.bytes),
        Err(Fetch::NotFound) => Err(Error::Missing { role }),
        Err(Fetch::Failed) => Err(Error::Transport { role }),
    }
}

/// Télécharge le fichier que désigne `meta`, et refuse une autre longueur
/// ou une autre empreinte avant toute lecture (D20).
fn download_designated(
    transport: &mut dyn Transport,
    path: &str,
    role: RoleKind,
    meta: &MetaRef,
) -> Result<Vec<u8>> {
    let bytes = download(transport, path, role, meta.length.min(MAX_META_LEN))?;
    if bytes.len() as u64 != meta.length {
        return Err(Error::LengthMismatch { role });
    }
    if sha256(&bytes) != meta.digest {
        return Err(Error::HashMismatch { role });
    }
    Ok(bytes)
}

/// Options d'une mise à jour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Heure de l'appelant (secondes UNIX, UTC).
    pub now: u64,
    /// Mode hors ligne explicite (D22) : expirations non exigées.
    pub offline: bool,
}

/// Ce que le client retient d'un dépôt entre deux mises à jour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustState {
    /// Identité du dépôt : SHA-256 de la racine importée (D26).
    repository: Digest,
    /// Dernière racine retenue.
    root: Root,
    /// Dernier `timestamp` retenu.
    timestamp: Option<Timestamp>,
    /// Dernier `snapshot` retenu.
    snapshot: Option<Snapshot>,
    /// Plus haute date d'émission vue (toutes métadonnées), au plus
    /// `max(horloge, highest_root_issued) + MAX_CLOCK_SKEW`.
    highest_issued: u64,
    /// Plus haute date d'émission d'une racine (clés hors ligne) : seule
    /// à pouvoir faire avancer l'heure de base sans borne.
    highest_root_issued: u64,
}

/// Lit `bytes` comme une racine (enveloppe et corps, signatures non
/// vérifiées).
fn read_root(bytes: &[u8]) -> Result<(Signed, Root)> {
    let signed = Signed::decode(bytes, RoleKind::Root, MAX_ROOT_LEN)?;
    let root = Root::decode(&signed.body)?;
    Ok((signed, root))
}

impl TrustState {
    /// Importe la racine initiale d'un dépôt (D26) : elle doit être signée
    /// par un seuil de ses propres clés `root`. Son empreinte, que
    /// l'utilisateur confirme, devient l'identité du dépôt. L'expiration
    /// est vérifiée à la première mise à jour, après la chaîne.
    ///
    /// # Errors
    /// Refus de la lecture ou du seuil.
    pub fn import(bytes: &[u8], post_quantum: &dyn PostQuantum) -> Result<Self> {
        let (signed, root) = read_root(bytes)?;
        signed.verify(
            RoleKind::Root,
            meta::domain(RoleKind::Root),
            &root.root,
            post_quantum,
        )?;
        Ok(Self {
            repository: sha256(bytes),
            highest_issued: root.header.issued,
            highest_root_issued: root.header.issued,
            root,
            timestamp: None,
            snapshot: None,
        })
    }

    /// Identité du dépôt.
    #[must_use]
    pub const fn repository(&self) -> &Digest {
        &self.repository
    }

    /// Racine retenue.
    #[must_use]
    pub const fn root(&self) -> &Root {
        &self.root
    }

    /// `timestamp` retenu.
    #[must_use]
    pub const fn timestamp(&self) -> Option<&Timestamp> {
        self.timestamp.as_ref()
    }

    /// `snapshot` retenu.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    /// Plus haute date d'émission vue.
    #[must_use]
    pub const fn highest_issued(&self) -> u64 {
        self.highest_issued
    }

    /// Plus haute date d'émission d'une racine.
    #[must_use]
    pub const fn highest_root_issued(&self) -> u64 {
        self.highest_root_issued
    }

    /// Met à jour l'état depuis `transport` et rend la session vérifiée.
    /// L'état n'est remplacé qu'au succès.
    ///
    /// # Errors
    /// Le premier refus du déroulé.
    pub fn update(
        &mut self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        options: Options,
    ) -> Result<Session> {
        if options.now == 0 && !options.offline {
            return Err(Error::NoClock);
        }
        let mut next = self.clone();
        let session = next.run(transport, post_quantum, options)?;
        *self = next;
        Ok(session)
    }

    /// Refuse une métadonnée expirée à l'heure de référence (sauf hors
    /// ligne).
    fn fresh(&self, options: Options, role: RoleKind, expires: u64) -> Result<()> {
        fresh(options, self.highest_issued, role, expires)
    }

    /// Retient la date d'émission `issued` d'une métadonnée en ligne
    /// (`role`), refusée si elle dépasse l'heure de base de plus de
    /// [`MAX_CLOCK_SKEW`] : des clés en ligne volées ne font plus avancer
    /// l'heure de référence que d'une heure (relecture de G.3, I-2). Hors
    /// ligne, rien n'est retenu ni borné (aucune expiration n'y est jugée).
    fn saw(&mut self, options: Options, role: RoleKind, issued: u64) -> Result<()> {
        saw(options, self.highest_root_issued, role, issued)?;
        if !options.offline {
            self.highest_issued = self.highest_issued.max(issued);
        }
        Ok(())
    }

    fn run(
        &mut self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        options: Options,
    ) -> Result<Session> {
        self.update_root(transport, post_quantum, options)?;
        let timestamp = self.update_timestamp(transport, post_quantum, options)?;
        let snapshot = self.update_snapshot(transport, post_quantum, options, &timestamp)?;
        let targets = self.update_targets(transport, post_quantum, options, &snapshot)?;
        self.timestamp = Some(timestamp);
        self.snapshot = Some(snapshot.clone());
        Ok(Session {
            repository: self.repository,
            updated_at: options.now,
            timestamp_expires: self.timestamp.as_ref().map_or(0, |t| t.header.expires),
            snapshot,
            targets,
            offline: options.offline,
            highest_issued: self.highest_issued,
            highest_root_issued: self.highest_root_issued,
        })
    }

    /// Chaîne des racines (TUF \[S1\] 5.3, D18) : N + 1 signée par un seuil
    /// de N et de N + 1, sans saut ; après rotation des clés de
    /// `timestamp` ou de `snapshot`, leur état est oublié (avance rapide).
    fn update_root(
        &mut self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        options: Options,
    ) -> Result<()> {
        let first = self.root.clone();
        for _ in 0..MAX_ROOT_STEPS {
            let expected = self.root.header.version.saturating_add(1);
            let path = format!("metadata/root/{expected}.root.bin");
            let bytes = match download(transport, &path, RoleKind::Root, MAX_ROOT_LEN) {
                Err(Error::Missing { .. }) => break,
                other => other?,
            };
            let (signed, root) = read_root(&bytes)?;
            let domain = meta::domain(RoleKind::Root);
            signed.verify(RoleKind::Root, domain, &self.root.root, post_quantum)?;
            signed.verify(RoleKind::Root, domain, &root.root, post_quantum)?;
            if root.header.version != expected {
                return Err(Error::RootVersion {
                    expected,
                    found: root.header.version,
                });
            }
            self.highest_root_issued = self.highest_root_issued.max(root.header.issued);
            self.highest_issued = self.highest_issued.max(root.header.issued);
            self.root = root;
        }
        // L'oubli précède le contrôle de fraîcheur (relecture de G.3,
        // I-2) : une racine de secours valablement chaînée qui fait tourner
        // des clés compromises remet l'heure de référence à sa propre
        // émission avant d'être jugée. Les rôles sont comparés en entier,
        // seuil compris (M-9).
        if first.timestamp != self.root.timestamp || first.snapshot != self.root.snapshot {
            self.timestamp = None;
            self.snapshot = None;
            self.highest_issued = self.highest_root_issued;
        }
        self.fresh(options, RoleKind::Root, self.root.header.expires)?;
        Ok(())
    }

    /// `timestamp` (TUF \[S1\] 5.4).
    fn update_timestamp(
        &mut self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        options: Options,
    ) -> Result<Timestamp> {
        let role = RoleKind::Timestamp;
        let bytes = download(transport, "metadata/timestamp.bin", role, MAX_TIMESTAMP_LEN)?;
        let signed = Signed::decode(&bytes, role, MAX_TIMESTAMP_LEN)?;
        signed.verify(role, meta::domain(role), &self.root.timestamp, post_quantum)?;
        let timestamp = Timestamp::decode(&signed.body)?;
        if let Some(trusted) = &self.timestamp {
            rollback(role, trusted.header.version, timestamp.header.version)?;
            rollback(
                RoleKind::Snapshot,
                trusted.snapshot.version,
                timestamp.snapshot.version,
            )?;
        }
        self.saw(options, role, timestamp.header.issued)?;
        self.fresh(options, role, timestamp.header.expires)?;
        Ok(timestamp)
    }

    /// `snapshot` (TUF \[S1\] 5.5) : longueur et empreinte contrôlées avant
    /// la signature ; aucune métadonnée ne recule ni ne disparaît.
    fn update_snapshot(
        &mut self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        options: Options,
        timestamp: &Timestamp,
    ) -> Result<Snapshot> {
        let role = RoleKind::Snapshot;
        let designated = &timestamp.snapshot;
        let path = format!("metadata/{}.snapshot.bin", designated.version);
        let bytes = download_designated(transport, &path, role, designated)?;
        let signed = Signed::decode(&bytes, role, MAX_META_LEN)?;
        signed.verify(role, meta::domain(role), &self.root.snapshot, post_quantum)?;
        let snapshot = Snapshot::decode(&signed.body)?;
        same_version(role, designated.version, snapshot.header.version)?;
        if let Some(trusted) = &self.snapshot {
            rollback(
                RoleKind::Targets,
                trusted.targets.version,
                snapshot.targets.version,
            )?;
            // Relecture G.3, M-3 : un éditeur peut quitter `snapshot`, mais
            // seulement si `targets` ne le délègue plus — `update_targets`
            // exige chaque délégation dans `snapshot` —, si bien que la clé
            // de `snapshot` seule ne fait disparaître personne. Pour un
            // éditeur présent des deux côtés, la version ne recule pas.
            for (name, old) in &trusted.publishers {
                if let Some(new) = snapshot.publisher(name) {
                    rollback(RoleKind::Publisher, old.version, new.version)?;
                }
            }
        }
        self.saw(options, role, snapshot.header.issued)?;
        self.fresh(options, role, snapshot.header.expires)?;
        Ok(snapshot)
    }

    /// `targets` (TUF \[S1\] 5.6) : chaque délégation doit être désignée par
    /// `snapshot`.
    fn update_targets(
        &mut self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        options: Options,
        snapshot: &Snapshot,
    ) -> Result<Targets> {
        let role = RoleKind::Targets;
        let designated = &snapshot.targets;
        let path = format!("metadata/{}.targets.bin", designated.version);
        let bytes = download_designated(transport, &path, role, designated)?;
        let signed = Signed::decode(&bytes, role, MAX_META_LEN)?;
        signed.verify(role, meta::domain(role), &self.root.targets, post_quantum)?;
        let targets = Targets::decode(&signed.body)?;
        same_version(role, designated.version, targets.header.version)?;
        // D17 (relecture de G.3, M-2) : aucune clé d'éditeur n'est une clé
        // d'un rôle de premier niveau.
        crate::sig::check_distinct(self.root.all_keys().chain(targets.all_keys()))?;
        if targets
            .delegations
            .iter()
            .any(|d| snapshot.publisher(&d.name).is_none())
        {
            return Err(Error::NotInSnapshot);
        }
        self.saw(options, role, targets.header.issued)?;
        self.fresh(options, role, targets.header.expires)?;
        Ok(targets)
    }
}

/// Refuse une émission en ligne au-delà de `max(horloge, base) +
/// MAX_CLOCK_SKEW`, sauf hors ligne.
fn saw(options: Options, base: u64, role: RoleKind, issued: u64) -> Result<()> {
    let limit = options.now.max(base).saturating_add(MAX_CLOCK_SKEW);
    if !options.offline && issued > limit {
        return Err(Error::IssuedInFuture { role });
    }
    Ok(())
}

/// Refuse une métadonnée expirée à l'heure de référence
/// `max(heure de l'appelant, plus haute émission vue)`, sauf hors ligne.
fn fresh(options: Options, highest_issued: u64, role: RoleKind, expires: u64) -> Result<()> {
    let reference = options.now.max(highest_issued);
    if !options.offline && reference >= expires {
        return Err(Error::Expired { role });
    }
    Ok(())
}

/// Refuse une version offerte inférieure à la version retenue.
fn rollback(role: RoleKind, trusted: u64, offered: u64) -> Result<()> {
    if offered < trusted {
        return Err(Error::Rollback {
            role,
            trusted,
            offered,
        });
    }
    Ok(())
}

/// Refuse une version autre que celle que désigne la parente.
fn same_version(role: RoleKind, expected: u64, found: u64) -> Result<()> {
    if expected != found {
        return Err(Error::VersionMismatch {
            role,
            expected,
            found,
        });
    }
    Ok(())
}

/// Instantané vérifié d'un dépôt, issu d'une mise à jour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Identité du dépôt.
    repository: Digest,
    /// `snapshot` vérifié.
    snapshot: Snapshot,
    /// `targets` vérifié.
    targets: Targets,
    /// Heure de l'appelant à la mise à jour.
    updated_at: u64,
    /// Expiration du `timestamp` vérifié.
    timestamp_expires: u64,
    /// Mise à jour faite hors ligne.
    offline: bool,
    /// Plus haute date d'émission vue à la fin de la mise à jour.
    highest_issued: u64,
    /// Plus haute émission d'une racine.
    highest_root_issued: u64,
}

/// Fiche résolue : ce que l'installation doit vérifier et afficher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// Identité du dépôt.
    pub repository: Digest,
    /// Nom de l'éditeur (délégation).
    pub publisher: String,
    /// Nom affiché de l'éditeur, signé par `targets` (D19).
    pub display: String,
    /// Époque de la délégation, signée par `targets` (D21).
    pub epoch: u64,
    /// Fiche signée par l'éditeur.
    pub card: CardTarget,
    /// Vrai si `targets` a retiré cette publication (D18) : à signaler,
    /// jamais à désinstaller sans l'utilisateur.
    pub withdrawn: bool,
}

/// Ce que le client sait d'une application installée (D21, D27).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    /// Dépôt épinglé.
    pub repository: Digest,
    /// Éditeur épinglé.
    pub publisher: String,
    /// Époque de la délégation à l'installation.
    pub epoch: u64,
    /// Plus haut numéro de publication installé dans cette époque.
    pub release: u64,
}

impl Session {
    /// `targets` vérifié.
    #[must_use]
    pub const fn targets(&self) -> &Targets {
        &self.targets
    }

    /// `snapshot` vérifié.
    #[must_use]
    pub const fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Heure de l'appelant à la mise à jour qui a produit la session.
    #[must_use]
    pub const fn updated_at(&self) -> u64 {
        self.updated_at
    }

    /// Résout l'identifiant `id` : délégation terminale qui le couvre,
    /// métadonnée de l'éditeur désignée par `snapshot`, signée par un
    /// seuil de ses clés, dont toutes les fiches sont dans ses préfixes.
    ///
    /// # Errors
    /// [`Error::NotDelegated`], [`Error::NotInSnapshot`],
    /// [`Error::NameMismatch`], [`Error::OutsideDelegation`],
    /// [`Error::UnknownApp`], refus du téléchargement, du seuil, de la
    /// version et de l'expiration.
    pub fn resolve(
        &self,
        transport: &mut dyn Transport,
        post_quantum: &dyn PostQuantum,
        id: &str,
        now: u64,
    ) -> Result<Resolved> {
        let role = RoleKind::Publisher;
        // Fraîcheur jugée à l'heure de la résolution, pas à celle de la
        // mise à jour (relecture de G.3, M-8).
        let options = Options {
            now,
            offline: self.offline,
        };
        if now == 0 && !self.offline {
            return Err(Error::NoClock);
        }
        let highest = self.highest_issued;
        fresh(
            options,
            highest,
            RoleKind::Timestamp,
            self.timestamp_expires,
        )?;
        fresh(
            options,
            highest,
            RoleKind::Snapshot,
            self.snapshot.header.expires,
        )?;
        fresh(
            options,
            highest,
            RoleKind::Targets,
            self.targets.header.expires,
        )?;
        let delegation = self.targets.delegation_for(id).ok_or(Error::NotDelegated)?;
        let designated = self
            .snapshot
            .publisher(&delegation.name)
            .ok_or(Error::NotInSnapshot)?;
        let path = format!(
            "metadata/publisher/{}/{}.targets.bin",
            delegation.name, designated.version
        );
        let bytes = download_designated(transport, &path, role, designated)?;
        let signed = Signed::decode(&bytes, role, MAX_META_LEN)?;
        let domain = meta::publisher_domain(&delegation.name);
        signed.verify(role, &domain, &delegation.keys, post_quantum)?;
        let publisher = Publisher::decode(&signed.body)?;
        same_version(role, designated.version, publisher.header.version)?;
        if publisher.name != delegation.name {
            return Err(Error::NameMismatch);
        }
        if !publisher.cards.iter().all(|c| delegation.covers(&c.id)) {
            return Err(Error::OutsideDelegation);
        }
        saw(
            options,
            self.highest_root_issued,
            role,
            publisher.header.issued,
        )?;
        fresh(
            options,
            highest.max(publisher.header.issued),
            role,
            publisher.header.expires,
        )?;
        let card = publisher.card(id).ok_or(Error::UnknownApp)?.clone();
        Ok(Resolved {
            repository: self.repository,
            publisher: delegation.name.clone(),
            display: delegation.display.clone(),
            epoch: delegation.epoch,
            withdrawn: self.targets.is_withdrawn(id, card.release),
            card,
        })
    }
}

impl Resolved {
    /// Refuse l'installation par-dessus `installed` d'une fiche d'un autre
    /// dépôt, d'un autre éditeur (D27), d'une époque plus basse ou, dans la
    /// même époque, d'un numéro de publication inférieur ou égal (D21).
    /// Une époque plus haute accepte tout numéro : c'est ainsi que
    /// `targets` lève le plancher laissé par une clé d'éditeur volée.
    ///
    /// # Errors
    /// [`Error::PinnedRepository`], [`Error::PinnedPublisher`],
    /// [`Error::EpochRollback`], [`Error::ReleaseRollback`].
    pub fn check_install(&self, installed: Option<&Installed>) -> Result<()> {
        let Some(installed) = installed else {
            return Ok(());
        };
        if installed.repository != self.repository {
            return Err(Error::PinnedRepository);
        }
        if installed.publisher != self.publisher {
            return Err(Error::PinnedPublisher);
        }
        match self.epoch.cmp(&installed.epoch) {
            Ordering::Greater => Ok(()),
            Ordering::Less => Err(Error::EpochRollback {
                installed: installed.epoch,
                offered: self.epoch,
            }),
            Ordering::Equal if self.card.release <= installed.release => {
                Err(Error::ReleaseRollback {
                    installed: installed.release,
                    offered: self.card.release,
                })
            }
            Ordering::Equal => Ok(()),
        }
    }

    /// Vérifie la fiche reçue `bytes` contre ce que signe l'éditeur :
    /// longueur, identifiant de cristal, puis contenu.
    ///
    /// # Errors
    /// [`Error::LengthMismatch`], [`Error::HashMismatch`], [`Error::Card`],
    /// [`Error::CardMismatch`].
    pub fn verify_card(&self, bytes: &[u8]) -> Result<Card> {
        let role = RoleKind::Publisher;
        if bytes.len() as u64 != self.card.length {
            return Err(Error::LengthMismatch { role });
        }
        if CrystalId::of(bytes) != self.card.crystal {
            return Err(Error::HashMismatch { role });
        }
        let card = Card::decode(bytes).map_err(Error::Card)?;
        if card.id != self.card.id
            || card.release != self.card.release
            || card.publisher != self.publisher
        {
            return Err(Error::CardMismatch);
        }
        Ok(card)
    }
}

#[cfg(test)]
mod tests;
