//! Métadonnées des rôles (D17 à D20), en encodage canonique (D3).
//!
//! Un fichier de métadonnée est une **enveloppe** : version `u16` ‖ corps
//! (octets préfixés) ‖ compte `u8` ‖ signatures triées strictement par
//! identifiant de clé. Le corps commence par un en-tête commun : version
//! du schéma `u16` ‖ rôle `u8` ‖ version `u64` (≥ 1) ‖ émission `u64` ‖
//! expiration `u64` (secondes depuis l'époque UNIX, UTC, émission ≤
//! expiration), puis les champs du rôle. Toute liste porte son compte,
//! borné **avant** d'être parcouru, et ses éléments strictement
//! croissants : une seule forme acceptée par valeur.
//!
//! Le corps est gardé tel que lu : c'est lui que les signatures couvrent.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use geode_format::canon::{self, CanonError, Reader, Writer};
use geode_format::card::MAX_CARD_LEN;
use geode_format::card::names::{is_app_id, is_publisher};
use geode_format::merkle::CrystalId;
use geode_format::sha256::{Digest, sha256};

use crate::error::{Error, List, RoleKind};
#[cfg(test)]
use crate::sig::MAX_SIGNATURES;
use crate::sig::{MAX_ROOT_SIGNATURES, PostQuantum, RoleKeys, Signature, max_signatures};
use geode_format::text::is_invisible;

/// Version de l'enveloppe.
pub const ENVELOPE_VERSION: u16 = 1;
/// Version du schéma des corps.
pub const SCHEMA_VERSION: u16 = 1;
/// Taille maximale d'une `root` (D23). La plus grosse que le format
/// admet — seize clés hybrides par rôle, trente-deux signatures hybrides
/// de 7 956 octets chacune (rotation vers des clés disjointes, M-4) —
/// fait 258 794 octets : la seconde signature (SLH-DSA-SHA2-128s) entre
/// sans changer ni le format ni cette borne.
pub const MAX_ROOT_LEN: u64 = 272 << 10;
/// Taille maximale de `timestamp` (D23). Le plus gros admis, seize
/// signatures hybrides, fait 127 378 octets ; Ed25519 seul : 1 682.
pub const MAX_TIMESTAMP_LEN: u64 = 128 << 10;
/// Taille maximale de toute autre métadonnée désignée par sa parente.
pub const MAX_META_LEN: u64 = 32 << 20;
/// Nombre maximal de délégations de `targets` (et de métadonnées
/// d'éditeurs dans `snapshot`).
pub const MAX_DELEGATIONS: usize = 4_096;
/// Nombre maximal de préfixes d'une délégation.
pub const MAX_PREFIXES: usize = 16;
/// Nombre maximal de fiches d'un éditeur.
pub const MAX_CARDS: usize = 4_096;
/// Nombre maximal de fiches retirées.
pub const MAX_WITHDRAWN: usize = 4_096;
/// Longueur maximale du nom affiché d'un éditeur, en octets.
pub const MAX_DISPLAY_LEN: usize = 64;

impl RoleKind {
    /// Valeur encodée.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Root => 1,
            Self::Targets => 2,
            Self::Snapshot => 3,
            Self::Timestamp => 4,
            Self::Publisher => 5,
        }
    }

    /// Rôle de valeur encodée `code`.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Root),
            2 => Some(Self::Targets),
            3 => Some(Self::Snapshot),
            4 => Some(Self::Timestamp),
            5 => Some(Self::Publisher),
            _ => None,
        }
    }
}

/// Domaine de signature d'un rôle de premier niveau (`root`, `targets`,
/// `snapshot`, `timestamp`).
#[must_use]
pub const fn domain(role: RoleKind) -> &'static str {
    match role {
        RoleKind::Root => "root",
        RoleKind::Targets => "targets",
        RoleKind::Snapshot => "snapshot",
        RoleKind::Timestamp => "timestamp",
        RoleKind::Publisher => "publisher",
    }
}

/// Domaine de signature de l'éditeur `name` : `publisher/<nom>`.
#[must_use]
pub fn publisher_domain(name: &str) -> String {
    let mut out = String::from("publisher/");
    out.push_str(name);
    out
}

/// Longueur en `u64` (sans perte sur les cibles de Silex).
fn len_u64(len: usize) -> u64 {
    len as u64
}

/// Enveloppe lue : corps tel que signé, signatures triées.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// Corps (octets canoniques couverts par les signatures).
    pub body: Vec<u8>,
    /// Signatures, triées strictement par identifiant de clé.
    pub signatures: Vec<Signature>,
}

impl Signed {
    /// Encode l'enveloppe (signatures triées ici), avec au plus
    /// [`MAX_ROOT_SIGNATURES`] signatures ; la lecture applique ensuite la
    /// borne du rôle ([`max_signatures`]).
    ///
    /// # Errors
    /// [`Error::TooMany`], [`Error::NotSorted`] (deux signatures d'une
    /// même clé), refus de l'écrivain.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut signatures = self.signatures.clone();
        signatures.sort_by_key(|s| s.key);
        check_signatures(&signatures, MAX_ROOT_SIGNATURES)?;
        Ok(canon::encode(|w| {
            w.u16(ENVELOPE_VERSION)?;
            w.bytes(&self.body)?;
            w.u8(u8::try_from(signatures.len()).unwrap_or(u8::MAX))?;
            signatures.iter().try_for_each(|s| s.write(w))
        })?)
    }

    /// Lit une enveloppe d'au plus `max` octets.
    ///
    /// # Errors
    /// [`Error::TooLarge`] au-delà de `max`, [`Error::TooMany`],
    /// [`Error::NotSorted`], refus de l'encodage canonique.
    pub fn decode(bytes: &[u8], role: RoleKind, max: u64) -> Result<Self, Error> {
        if len_u64(bytes.len()) > max {
            return Err(Error::TooLarge { role, max });
        }
        let mut reader = Reader::new(bytes);
        reader.version(ENVELOPE_VERSION)?;
        let body = reader.bytes()?;
        let count = reader.u8()?;
        let max_count = max_signatures(role);
        if usize::from(count) > max_count {
            return Err(Error::TooMany {
                list: List::Signatures,
                found: u64::from(count),
            });
        }
        let signatures = (0..count)
            .map(|_| Signature::read(&mut reader))
            .collect::<Result<Vec<_>, _>>()?;
        reader.finish()?;
        check_signatures(&signatures, max_count)?;
        Ok(Self {
            body: body.to_vec(),
            signatures,
        })
    }

    /// Vérifie que `keys` atteint son seuil sur le corps, au domaine
    /// `domain`.
    ///
    /// # Errors
    /// [`Error::Threshold`], refus de l'écrivain (domaine trop long).
    pub fn verify(
        &self,
        role: RoleKind,
        domain: &str,
        keys: &RoleKeys,
        post_quantum: &dyn PostQuantum,
    ) -> Result<(), Error> {
        let message = crate::sig::message(domain, &self.body)?;
        let valid = keys.count_valid(&message, &self.signatures, post_quantum);
        if valid < keys.threshold() {
            return Err(Error::Threshold {
                role,
                valid,
                needed: keys.threshold(),
            });
        }
        Ok(())
    }
}

/// Signatures : au plus `max`, strictement croissantes par clé.
fn check_signatures(signatures: &[Signature], max: usize) -> Result<(), Error> {
    if signatures.len() > max {
        return Err(Error::TooMany {
            list: List::Signatures,
            found: len_u64(signatures.len()),
        });
    }
    sorted(signatures, List::Signatures, |s| s.key)
}

/// Refuse une liste qui n'est pas strictement croissante selon `key`.
fn sorted<'a, T, K: Ord>(
    items: &'a [T],
    list: List,
    key: impl Fn(&'a T) -> K,
) -> Result<(), Error> {
    if items
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if key(a) < key(b)))
    {
        Ok(())
    } else {
        Err(Error::NotSorted { list })
    }
}

/// Lit un compte `u32` borné par `max`, avant toute lecture d'élément.
fn count(r: &mut Reader<'_>, list: List, max: usize) -> Result<usize, Error> {
    let found = r.u32()?;
    match usize::try_from(found) {
        Ok(n) if n <= max => Ok(n),
        _ => Err(Error::TooMany {
            list,
            found: u64::from(found),
        }),
    }
}

/// Écrit un compte `u32`.
fn write_count(w: &mut Writer, len: usize) -> canon::Result<()> {
    w.u32(u32::try_from(len).map_err(|_| CanonError::TooLong { len: len_u64(len) })?)
}

/// En-tête commun des corps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Version de la métadonnée, ≥ 1.
    pub version: u64,
    /// Date d'émission (secondes UNIX, UTC).
    pub issued: u64,
    /// Date d'expiration (secondes UNIX, UTC), ≥ émission.
    pub expires: u64,
}

impl Header {
    /// Écrit l'en-tête du rôle `role`.
    fn write(&self, w: &mut Writer, role: RoleKind) -> canon::Result<()> {
        w.u16(SCHEMA_VERSION)?;
        w.u8(role.code())?;
        w.u64(self.version)?;
        w.u64(self.issued)?;
        w.u64(self.expires)
    }

    /// Lit l'en-tête et refuse un autre rôle que `expected`.
    fn read(r: &mut Reader<'_>, expected: RoleKind) -> Result<Self, Error> {
        r.version(SCHEMA_VERSION)?;
        let code = r.u8()?;
        match RoleKind::from_code(code) {
            Some(found) if found == expected => {}
            Some(found) => return Err(Error::WrongRole { expected, found }),
            None => return Err(Error::InvalidField),
        }
        let header = Self {
            version: r.u64()?,
            issued: r.u64()?,
            expires: r.u64()?,
        };
        header.check()?;
        Ok(header)
    }

    /// Refuse une version nulle ou une émission après l'expiration.
    fn check(&self) -> Result<(), Error> {
        if self.version == 0 || self.issued > self.expires {
            return Err(Error::InvalidField);
        }
        Ok(())
    }
}

/// Lit un corps entier par `read`, qui doit tout lire.
fn decode_body<T>(
    body: &[u8],
    read: impl FnOnce(&mut Reader<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut reader = Reader::new(body);
    let value = read(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

/// Encode un corps par `write`.
fn encode_body(write: impl FnOnce(&mut Writer) -> canon::Result<()>) -> Result<Vec<u8>, Error> {
    Ok(canon::encode(write)?)
}

/// `root` : clés et seuils des quatre rôles de premier niveau.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    /// En-tête.
    pub header: Header,
    /// Rôle `root`.
    pub root: RoleKeys,
    /// Rôle `targets`.
    pub targets: RoleKeys,
    /// Rôle `snapshot`.
    pub snapshot: RoleKeys,
    /// Rôle `timestamp`.
    pub timestamp: RoleKeys,
}

impl Root {
    /// Rôles dans l'ordre de l'encodage.
    fn roles(&self) -> [&RoleKeys; 4] {
        [&self.root, &self.targets, &self.snapshot, &self.timestamp]
    }

    /// Refuse une clé qui sert à deux rôles (D17), même sous un autre
    /// identifiant (moitié partagée, relecture de G.3).
    fn check(&self) -> Result<(), Error> {
        crate::sig::check_distinct(self.roles().iter().flat_map(|role| role.keys().iter()))
    }

    /// Clés des quatre rôles, pour les comparer à celles des délégations.
    pub fn all_keys(&self) -> impl Iterator<Item = &crate::sig::PublicKey> {
        self.roles().into_iter().flat_map(|role| role.keys().iter())
    }

    /// Encode le corps.
    ///
    /// # Errors
    /// [`Error::KeyReused`], refus de l'écrivain.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.header.check()?;
        self.check()?;
        encode_body(|w| {
            self.header.write(w, RoleKind::Root)?;
            self.roles().iter().try_for_each(|role| role.write(w))
        })
    }

    /// Lit et valide un corps.
    ///
    /// # Errors
    /// [`Error::WrongRole`], [`Error::KeyReused`], ceux des rôles et de
    /// l'encodage canonique.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let root = decode_body(body, |r| {
            Ok(Self {
                header: Header::read(r, RoleKind::Root)?,
                root: RoleKeys::read(r)?,
                targets: RoleKeys::read(r)?,
                snapshot: RoleKeys::read(r)?,
                timestamp: RoleKeys::read(r)?,
            })
        })?;
        root.check()?;
        Ok(root)
    }
}

/// Délégation terminale d'espaces d'identifiants à un éditeur (D19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    /// Nom de l'éditeur (une étiquette, domaine `publisher/<nom>`).
    pub name: String,
    /// Nom affiché, signé par `targets` (jamais pris dans la fiche).
    pub display: String,
    /// Époque de la délégation (D18, D21) : `targets` la lève quand il
    /// remplace une clé d'éditeur compromise ; une époque plus haute lève
    /// le plancher des numéros de publication installés.
    pub epoch: u64,
    /// Préfixes d'identifiants (`org.exemple.`), triés.
    pub prefixes: Vec<String>,
    /// Clés et seuil de l'éditeur.
    pub keys: RoleKeys,
}

/// Vrai si `prefix` est un préfixe d'identifiants : un identifiant valide
/// suivi d'un point.
#[must_use]
pub fn is_prefix(prefix: &str) -> bool {
    prefix.strip_suffix('.').is_some_and(is_app_id)
}

/// Vrai si `text` est un nom affiché : 1 à [`MAX_DISPLAY_LEN`] octets,
/// sans caractère de contrôle ni caractère invisible ou trompeur
/// ([`is_invisible`] : contrôles bidirectionnels, largeur nulle, espaces
/// autres que l'espace ASCII…), sans espace aux bords ni deux de suite
/// (relecture G.3, M-7).
#[must_use]
pub fn is_display(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_DISPLAY_LEN
        && !text.starts_with(' ')
        && !text.ends_with(' ')
        && !text.contains("  ")
        && !text.chars().any(|c| c.is_control() || is_invisible(c))
}

impl Delegation {
    /// Vérifie noms, préfixes et leur ordre.
    fn check(&self) -> Result<(), Error> {
        if !is_publisher(&self.name)
            || !is_display(&self.display)
            || !self.prefixes.iter().all(|p| is_prefix(p))
        {
            return Err(Error::InvalidName);
        }
        if self.prefixes.is_empty() {
            return Err(Error::Empty {
                list: List::Prefixes,
            });
        }
        if self.prefixes.len() > MAX_PREFIXES {
            return Err(Error::TooMany {
                list: List::Prefixes,
                found: len_u64(self.prefixes.len()),
            });
        }
        sorted(&self.prefixes, List::Prefixes, String::as_str)
    }

    /// Vrai si l'identifiant `id` est dans un préfixe de la délégation.
    #[must_use]
    pub fn covers(&self, id: &str) -> bool {
        self.prefixes
            .iter()
            .any(|prefix| id.starts_with(prefix.as_str()))
    }

    fn write(&self, w: &mut Writer) -> canon::Result<()> {
        w.str(&self.name)?;
        w.str(&self.display)?;
        w.u64(self.epoch)?;
        w.u8(u8::try_from(self.prefixes.len()).unwrap_or(u8::MAX))?;
        self.prefixes.iter().try_for_each(|p| w.str(p))?;
        self.keys.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let name = r.str()?.to_string();
        let display = r.str()?.to_string();
        let epoch = r.u64()?;
        let n = r.u8()?;
        if usize::from(n) > MAX_PREFIXES {
            return Err(Error::TooMany {
                list: List::Prefixes,
                found: u64::from(n),
            });
        }
        let prefixes = (0..n)
            .map(|_| Ok(r.str()?.to_string()))
            .collect::<Result<Vec<_>, Error>>()?;
        let delegation = Self {
            name,
            display,
            epoch,
            prefixes,
            keys: RoleKeys::read(r)?,
        };
        delegation.check()?;
        Ok(delegation)
    }
}

/// Fiche retirée par `targets` (D18).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Withdrawn {
    /// Identifiant de l'application.
    pub id: String,
    /// Numéro de publication retiré.
    pub release: u64,
}

/// `targets` : délégations aux éditeurs et fiches retirées.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    /// En-tête.
    pub header: Header,
    /// Délégations, triées par nom.
    pub delegations: Vec<Delegation>,
    /// Fiches retirées, triées par identifiant puis numéro.
    pub withdrawn: Vec<Withdrawn>,
}

impl Targets {
    /// Vérifie bornes, ordres et l'absence de préfixes qui se couvrent.
    fn check(&self) -> Result<(), Error> {
        for (list, len, max) in [
            (List::Delegations, self.delegations.len(), MAX_DELEGATIONS),
            (List::Withdrawn, self.withdrawn.len(), MAX_WITHDRAWN),
        ] {
            if len > max {
                return Err(Error::TooMany {
                    list,
                    found: len_u64(len),
                });
            }
        }
        self.delegations.iter().try_for_each(Delegation::check)?;
        sorted(&self.delegations, List::Delegations, |d| d.name.as_str())?;
        if !self.withdrawn.iter().all(|w| is_app_id(&w.id)) {
            return Err(Error::InvalidName);
        }
        if self.withdrawn.iter().any(|w| w.release == 0) {
            return Err(Error::InvalidField);
        }
        sorted(&self.withdrawn, List::Withdrawn, Clone::clone)?;
        // Dans l'ordre lexicographique, un préfixe qui en couvre un autre
        // le précède, et tout ce qui est entre eux le partage : comparer
        // les voisins suffit.
        let mut prefixes: Vec<&str> = self
            .delegations
            .iter()
            .flat_map(|d| d.prefixes.iter().map(String::as_str))
            .collect();
        prefixes.sort_unstable();
        if prefixes
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if b.starts_with(a)))
        {
            return Err(Error::PrefixOverlap);
        }
        // D17 pour les éditeurs (relecture de G.3, M-2) : une clé ne sert
        // qu'à une délégation ; la comparaison aux clés de la racine est
        // faite par le client, qui a la racine.
        crate::sig::check_distinct(self.all_keys())
    }

    /// Clés de toutes les délégations.
    pub fn all_keys(&self) -> impl Iterator<Item = &crate::sig::PublicKey> {
        self.delegations.iter().flat_map(|d| d.keys.keys().iter())
    }

    /// Délégation qui couvre l'identifiant `id`.
    #[must_use]
    pub fn delegation_for(&self, id: &str) -> Option<&Delegation> {
        self.delegations.iter().find(|d| d.covers(id))
    }

    /// Vrai si la publication `release` de `id` est retirée.
    #[must_use]
    pub fn is_withdrawn(&self, id: &str, release: u64) -> bool {
        self.withdrawn
            .iter()
            .any(|w| w.id == id && w.release == release)
    }

    /// Encode le corps.
    ///
    /// # Errors
    /// Ceux de la validation et de l'écrivain.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.header.check()?;
        self.check()?;
        encode_body(|w| {
            self.header.write(w, RoleKind::Targets)?;
            write_count(w, self.delegations.len())?;
            self.delegations.iter().try_for_each(|d| d.write(w))?;
            write_count(w, self.withdrawn.len())?;
            self.withdrawn.iter().try_for_each(|item| {
                w.str(&item.id)?;
                w.u64(item.release)
            })
        })
    }

    /// Lit et valide un corps.
    ///
    /// # Errors
    /// [`Error::WrongRole`], [`Error::TooMany`], [`Error::NotSorted`],
    /// [`Error::InvalidName`], [`Error::PrefixOverlap`], ceux des rôles et
    /// de l'encodage canonique.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let targets = decode_body(body, |r| {
            let header = Header::read(r, RoleKind::Targets)?;
            let n = count(r, List::Delegations, MAX_DELEGATIONS)?;
            let delegations = (0..n)
                .map(|_| Delegation::read(r))
                .collect::<Result<Vec<_>, _>>()?;
            let n = count(r, List::Withdrawn, MAX_WITHDRAWN)?;
            let withdrawn = (0..n)
                .map(|_| {
                    Ok(Withdrawn {
                        id: r.str()?.to_string(),
                        release: r.u64()?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            Ok(Self {
                header,
                delegations,
                withdrawn,
            })
        })?;
        targets.check()?;
        Ok(targets)
    }
}

/// Fiche signée par un éditeur : identifiant, numéro, longueur et
/// identifiant de cristal de la fiche encodée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardTarget {
    /// Identifiant de l'application.
    pub id: String,
    /// Numéro de publication, ≥ 1.
    pub release: u64,
    /// Longueur de la fiche encodée, 1 à [`MAX_CARD_LEN`].
    pub length: u64,
    /// Identifiant de cristal de la fiche.
    pub crystal: CrystalId,
}

/// `publisher/<nom>` : les fiches d'un éditeur.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publisher {
    /// En-tête.
    pub header: Header,
    /// Nom de l'éditeur (celui de la délégation).
    pub name: String,
    /// Fiches, triées par identifiant (une par application).
    pub cards: Vec<CardTarget>,
}

impl Publisher {
    fn check(&self) -> Result<(), Error> {
        if self.cards.len() > MAX_CARDS {
            return Err(Error::TooMany {
                list: List::Cards,
                found: len_u64(self.cards.len()),
            });
        }
        if !is_publisher(&self.name) || !self.cards.iter().all(|c| is_app_id(&c.id)) {
            return Err(Error::InvalidName);
        }
        if !self
            .cards
            .iter()
            .all(|c| c.release != 0 && c.length != 0 && c.length <= len_u64(MAX_CARD_LEN))
        {
            return Err(Error::InvalidField);
        }
        sorted(&self.cards, List::Cards, |c| c.id.as_str())
    }

    /// Fiche de l'identifiant `id`.
    #[must_use]
    pub fn card(&self, id: &str) -> Option<&CardTarget> {
        self.cards.iter().find(|c| c.id == id)
    }

    /// Encode le corps.
    ///
    /// # Errors
    /// Ceux de la validation et de l'écrivain.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.header.check()?;
        self.check()?;
        encode_body(|w| {
            self.header.write(w, RoleKind::Publisher)?;
            w.str(&self.name)?;
            write_count(w, self.cards.len())?;
            self.cards.iter().try_for_each(|c| {
                w.str(&c.id)?;
                w.u64(c.release)?;
                w.u64(c.length)?;
                w.fixed(&c.crystal.0)
            })
        })
    }

    /// Lit et valide un corps.
    ///
    /// # Errors
    /// Ceux de la validation et de l'encodage canonique.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let publisher = decode_body(body, |r| {
            let header = Header::read(r, RoleKind::Publisher)?;
            let name = r.str()?.to_string();
            let n = count(r, List::Cards, MAX_CARDS)?;
            let cards = (0..n)
                .map(|_| {
                    Ok(CardTarget {
                        id: r.str()?.to_string(),
                        release: r.u64()?,
                        length: r.u64()?,
                        crystal: CrystalId(r.fixed()?),
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            Ok(Self {
                header,
                name,
                cards,
            })
        })?;
        publisher.check()?;
        Ok(publisher)
    }
}

/// Désignation d'une métadonnée par sa parente : version, longueur et
/// SHA-256 du fichier (D20, instantané cohérent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaRef {
    /// Version, ≥ 1.
    pub version: u64,
    /// Longueur du fichier, 1 à [`MAX_META_LEN`].
    pub length: u64,
    /// SHA-256 du fichier.
    pub digest: Digest,
}

impl MetaRef {
    /// Désignation du fichier `file`, de version `version`.
    #[must_use]
    pub fn of(version: u64, file: &[u8]) -> Self {
        Self {
            version,
            length: len_u64(file.len()),
            digest: sha256(file),
        }
    }

    fn valid(&self) -> bool {
        self.version != 0 && self.length != 0 && self.length <= MAX_META_LEN
    }

    fn write(&self, w: &mut Writer) -> canon::Result<()> {
        w.u64(self.version)?;
        w.u64(self.length)?;
        w.fixed(&self.digest)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let meta = Self {
            version: r.u64()?,
            length: r.u64()?,
            digest: r.fixed()?,
        };
        if meta.valid() {
            Ok(meta)
        } else {
            Err(Error::InvalidField)
        }
    }
}

/// `snapshot` : la désignation de `targets` et de chaque éditeur.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// En-tête.
    pub header: Header,
    /// Désignation de `targets`.
    pub targets: MetaRef,
    /// Désignation de chaque `publisher/<nom>`, triée par nom.
    pub publishers: Vec<(String, MetaRef)>,
}

impl Snapshot {
    fn check(&self) -> Result<(), Error> {
        if self.publishers.len() > MAX_DELEGATIONS {
            return Err(Error::TooMany {
                list: List::Publishers,
                found: len_u64(self.publishers.len()),
            });
        }
        if !self.publishers.iter().all(|(name, _)| is_publisher(name)) {
            return Err(Error::InvalidName);
        }
        if !self.targets.valid() || !self.publishers.iter().all(|(_, m)| m.valid()) {
            return Err(Error::InvalidField);
        }
        sorted(&self.publishers, List::Publishers, |(name, _)| {
            name.as_str()
        })
    }

    /// Désignation de l'éditeur `name`.
    #[must_use]
    pub fn publisher(&self, name: &str) -> Option<&MetaRef> {
        self.publishers
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, meta)| meta)
    }

    /// Encode le corps.
    ///
    /// # Errors
    /// Ceux de la validation et de l'écrivain.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.header.check()?;
        self.check()?;
        encode_body(|w| {
            self.header.write(w, RoleKind::Snapshot)?;
            self.targets.write(w)?;
            write_count(w, self.publishers.len())?;
            self.publishers.iter().try_for_each(|(name, meta)| {
                w.str(name)?;
                meta.write(w)
            })
        })
    }

    /// Lit et valide un corps.
    ///
    /// # Errors
    /// Ceux de la validation et de l'encodage canonique.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let snapshot = decode_body(body, |r| {
            let header = Header::read(r, RoleKind::Snapshot)?;
            let targets = MetaRef::read(r)?;
            let n = count(r, List::Publishers, MAX_DELEGATIONS)?;
            let publishers = (0..n)
                .map(|_| Ok((r.str()?.to_string(), MetaRef::read(r)?)))
                .collect::<Result<Vec<_>, Error>>()?;
            Ok(Self {
                header,
                targets,
                publishers,
            })
        })?;
        snapshot.check()?;
        Ok(snapshot)
    }
}

/// `timestamp` : la désignation de `snapshot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    /// En-tête.
    pub header: Header,
    /// Désignation de `snapshot`.
    pub snapshot: MetaRef,
}

impl Timestamp {
    /// Encode le corps.
    ///
    /// # Errors
    /// Refus de l'écrivain ; [`Error::InvalidField`] si la désignation est
    /// invalide.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.header.check()?;
        if !self.snapshot.valid() {
            return Err(Error::InvalidField);
        }
        encode_body(|w| {
            self.header.write(w, RoleKind::Timestamp)?;
            self.snapshot.write(w)
        })
    }

    /// Lit et valide un corps.
    ///
    /// # Errors
    /// Ceux de la validation et de l'encodage canonique.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        decode_body(body, |r| {
            Ok(Self {
                header: Header::read(r, RoleKind::Timestamp)?,
                snapshot: MetaRef::read(r)?,
            })
        })
    }
}

#[cfg(test)]
mod tests;
