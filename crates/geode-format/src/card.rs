//! Fiche (D4) : le manifeste compilé, en encodage canonique (D3), que
//! l'éditeur signe et que le client vérifie.
//!
//! [`Card::decode`] n'accepte que des fiches **valides** : chaque nom suit
//! sa grammaire ([`names`]), chaque liste est strictement croissante (une
//! seule forme par valeur), chaque borne de D4 et chaque plafond de D11 est
//! tenu, et les sections se recoupent (binaires, icône et catalogues sont
//! des entrées du bon genre ; réseau et `ipc` déclarés si et seulement si
//! demandés). [`Card::encode`] valide avant d'écrire : toute fiche encodée
//! se relit, et toute fiche relue se réencode à l'identique.
//!
//! Le décodage alloue au plus une fois la taille de la fiche, bornée par
//! [`MAX_CARD_LEN`] ; les listes ne sont jamais préallouées d'après un
//! compte annoncé.

pub mod names;
mod validate;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::canon::{self, CanonError, Reader, Sections, SectionsWriter, Writer};
use crate::merkle::CrystalId;
use crate::sha256::Digest;

/// Version du schéma de la fiche, lue en tête (D3, *Évolution*).
pub const CARD_VERSION: u16 = 1;
/// Algorithme d'empreinte : arbre de Merkle SHA-256 de D1.
pub const HASH_MERKLE_SHA256: u8 = 1;
/// Taille maximale d'une fiche encodée (65 536 entrées de chemins de 255
/// octets en font environ 20 Mio).
pub const MAX_CARD_LEN: usize = 32 << 20;
/// Nombre maximal d'entrées (D4).
pub const MAX_ENTRIES: usize = 65_536;
/// Nombre maximal de binaires, principal compris (D4).
pub const MAX_BINARIES: usize = 16;
/// Nombre maximal de ressources demandées (D4).
pub const MAX_RESOURCES: usize = 64;
/// Nombre maximal d'entrées réseau, `connect` et `listen` ensemble (D4).
pub const MAX_NET_RULES: usize = 32;
/// Nombre maximal de plages de ports d'une entrée réseau (\[E3\] 13.7).
pub const MAX_PORT_RANGES: usize = 8;
/// Nombre maximal de noms d'hôtes d'une portée (\[E3\] 13.7).
pub const MAX_HOSTS: usize = 8;
/// Nombre maximal de blocs CIDR d'une portée (\[E3\] 13.7).
pub const MAX_CIDRS: usize = 8;
/// Nombre maximal d'interfaces servies, et d'interfaces jointes (D10).
pub const MAX_INTERFACES: usize = 32;
/// Nombre maximal de types de fichiers ouverts (`handles`).
pub const MAX_HANDLES: usize = 32;
/// Nombre maximal de langues fournies.
pub const MAX_LANGUAGES: usize = 32;
/// Taille maximale de l'icône (D4).
pub const MAX_ICON_LEN: u64 = 64 << 10;
/// Taille maximale d'un catalogue de textes.
pub const MAX_CATALOG_LEN: u64 = 256 << 10;
/// Dossier des catalogues : `l10n/<langue>.ftl`.
pub const CATALOG_DIR: &str = "l10n/";
/// Extension d'un catalogue.
pub const CATALOG_EXT: &str = ".ftl";

/// Plafond de `memory` (D11) : 4 Gio.
pub const MAX_MEMORY: u64 = 4 << 30;
/// Plafond de `cpus` (D11).
pub const MAX_CPUS: u16 = 64;
/// Part maximale d'un processeur, en pour cent (D11) ; `cpu` ≤ 100 × `cpus`.
pub const MAX_CPU_PERCENT_PER_CPU: u16 = 100;
/// Plafond de `config` (D11, \[E3\] 9.6) : 16 Mio.
pub const MAX_CONFIG: u64 = 16 << 20;
/// Plafond de `cache` (D11) : 4 Gio.
pub const MAX_CACHE: u64 = 4 << 30;
/// Plafond de `data` (D11) : 64 Gio.
pub const MAX_DATA: u64 = 64 << 30;
/// Plafond de `rate` (D11) : 1 Gio/s.
pub const MAX_RATE: u64 = 1 << 30;

/// Étiquettes des sections, dans l'ordre (D4).
mod tag {
    pub const FORMAT: u16 = 1;
    pub const IDENTITY: u16 = 2;
    pub const VERSION: u16 = 3;
    pub const REQUIRES: u16 = 4;
    pub const ENTRIES: u16 = 5;
    pub const BINARIES: u16 = 6;
    pub const DECLARATIONS: u16 = 7;
    pub const QUOTA: u16 = 8;
    pub const L10N: u16 = 9;
    pub const ICON: u16 = 10;
    pub const PROVENANCE: u16 = 11;
}

/// Champ de la fiche nommé par un refus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)] // Chaque variante nomme le champ du même nom.
pub enum Field {
    AppId,
    Publisher,
    Version,
    Release,
    Arch,
    Entries,
    EntryPath,
    EntryKind,
    Binaries,
    Resources,
    Resource,
    SingleInstance,
    NetRules,
    Protocol,
    Ports,
    Scope,
    Hosts,
    Cidrs,
    Provides,
    Talks,
    Handles,
    Memory,
    Cpu,
    Cpus,
    Config,
    Cache,
    Data,
    Rate,
    Languages,
    Fallback,
    Icon,
    Source,
    Toolchain,
}

/// Règle de cohérence entre sections, violée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Un binaire déclaré n'est pas une entrée de genre `binary`, ou une
    /// entrée de ce genre n'est pas déclarée.
    BinaryEntries,
    /// L'icône n'est pas l'unique entrée de genre `icon`.
    IconEntry,
    /// L'icône dépasse [`MAX_ICON_LEN`].
    IconTooLarge,
    /// Les entrées de genre `l10n` ne sont pas exactement les catalogues
    /// des langues fournies, ou un chemin de [`CATALOG_DIR`] n'est pas un
    /// catalogue.
    CatalogEntries,
    /// Un catalogue dépasse [`MAX_CATALOG_LEN`].
    CatalogTooLarge,
    /// La langue de repli n'est pas fournie.
    FallbackLanguage,
    /// Des entrées réseau sans la ressource `network`, ou l'inverse.
    NetworkDeclaration,
    /// Un débit sans ressource `network`, ou la ressource sans débit.
    NetworkRate,
    /// Des interfaces jointes sans la ressource `ipc`, ou l'inverse.
    IpcDeclaration,
    /// Des ports sur `icmp`, ou aucun port sur `tcp` ou `udp`.
    IcmpPorts,
    /// Plages de ports qui se chevauchent ou se touchent (non fusionnées).
    PortsNotMerged,
    /// Bloc CIDR dont les bits d'hôte ne sont pas nuls.
    CidrHostBits,
    /// Bloc CIDR contenu dans un autre.
    CidrOverlap,
    /// `cpu` dépasse 100 % par processeur demandé.
    CpuAboveCpus,
    /// La somme des tailles des entrées dépasse `u64`.
    SizeOverflow,
    /// Ressource réservée au système (`input-devices`).
    ReservedResource,
}

/// Refus d'une fiche.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardError {
    /// Refus de l'encodage canonique.
    Canon(CanonError),
    /// Fiche plus longue que [`MAX_CARD_LEN`].
    TooLong {
        /// Taille de la fiche.
        len: u64,
    },
    /// Algorithme d'empreinte inconnu.
    HashAlgorithm {
        /// Code lu.
        found: u8,
    },
    /// Code d'énumération inconnu.
    Code {
        /// Champ codé.
        field: Field,
        /// Code lu.
        found: u8,
    },
    /// Valeur hors de sa grammaire.
    Invalid {
        /// Champ refusé.
        field: Field,
    },
    /// Liste plus longue que sa borne.
    TooMany {
        /// Liste refusée.
        field: Field,
        /// Nombre d'éléments.
        count: u64,
    },
    /// Liste vide alors qu'elle est exigée.
    Empty {
        /// Liste refusée.
        field: Field,
    },
    /// Liste non strictement croissante (désordre ou doublon).
    Order {
        /// Liste refusée.
        field: Field,
    },
    /// Un chemin d'entrée est le dossier d'un autre (`bin` et `bin/x`).
    PathPrefix {
        /// Rang du chemin préfixe dans les entrées.
        index: u32,
    },
    /// Quantité hors de ses bornes (nulle ou au-delà du plafond).
    Limit {
        /// Champ refusé.
        field: Field,
        /// Valeur lue.
        value: u64,
    },
    /// Règle de cohérence violée.
    Rule(Rule),
}

impl From<CanonError> for CardError {
    fn from(error: CanonError) -> Self {
        Self::Canon(error)
    }
}

/// Résultat d'une opération sur une fiche.
pub type Result<T> = core::result::Result<T, CardError>;

/// Architecture visée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// `x86_64`, seule architecture de Silex.
    X86_64,
}

/// Genre d'une entrée (D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// Binaire exécutable, vérifié en entier au chargement (D41).
    Binary,
    /// Ressource lue bloc par bloc (D5).
    Resource,
    /// Catalogue de textes d'une langue.
    L10n,
    /// Icône SVG (D12).
    Icon,
}

/// Entrée de la fiche : un fichier de l'application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Chemin relatif ([`names::is_entry_path`]).
    pub path: String,
    /// Genre.
    pub kind: EntryKind,
    /// Taille du contenu.
    pub size: u64,
    /// Identifiant du cristal du contenu.
    pub id: CrystalId,
}

/// Ressource que l'application peut demander à `permd` (\[E3\] 13.3, D10).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    /// `files` : sélecteur de fichiers.
    Files,
    /// `network` : portées déclarées dans `[network]`.
    Network,
    /// `microphone`.
    Microphone,
    /// `camera`.
    Camera,
    /// `clipboard-read`.
    ClipboardRead,
    /// `notifications`.
    Notifications,
    /// `screen-capture`.
    ScreenCapture,
    /// `input-devices` : accès brut, réservé au système (refusé).
    InputDevices,
    /// `ipc` : joindre les interfaces de `[ipc] talks` (D10).
    Ipc,
    /// `launch:<id>` : lancer une autre application.
    Launch(String),
    /// `appdata:<id>` : dossiers d'une autre application.
    Appdata(String),
}

/// Noms des ressources sans argument, dans l'ordre des codes.
const SIMPLE_RESOURCES: [(&str, Resource); 9] = [
    ("files", Resource::Files),
    ("network", Resource::Network),
    ("microphone", Resource::Microphone),
    ("camera", Resource::Camera),
    ("clipboard-read", Resource::ClipboardRead),
    ("notifications", Resource::Notifications),
    ("screen-capture", Resource::ScreenCapture),
    ("input-devices", Resource::InputDevices),
    ("ipc", Resource::Ipc),
];

impl Resource {
    /// Ressource nommée `text` (`files`, `launch:org.x.y`…), sans
    /// valider l'identifiant d'un `launch:` ou `appdata:` ; `None` si le
    /// nom est inconnu.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Some(id) = text.strip_prefix("launch:") {
            return Some(Self::Launch(id.to_string()));
        }
        if let Some(id) = text.strip_prefix("appdata:") {
            return Some(Self::Appdata(id.to_string()));
        }
        SIMPLE_RESOURCES
            .iter()
            .find(|(name, _)| *name == text)
            .map(|(_, resource)| resource.clone())
    }

    /// Code de la ressource dans la fiche.
    fn code(&self) -> u8 {
        match self {
            Self::Files => 1,
            Self::Network => 2,
            Self::Microphone => 3,
            Self::Camera => 4,
            Self::ClipboardRead => 5,
            Self::Notifications => 6,
            Self::ScreenCapture => 7,
            Self::InputDevices => 8,
            Self::Ipc => 9,
            Self::Launch(_) => 10,
            Self::Appdata(_) => 11,
        }
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Launch(id) => write!(f, "launch:{id}"),
            Self::Appdata(id) => write!(f, "appdata:{id}"),
            simple => {
                let name = SIMPLE_RESOURCES
                    .iter()
                    .find(|(_, resource)| resource == simple)
                    .map_or("", |(name, _)| name);
                f.write_str(name)
            }
        }
    }
}

/// Protocole d'une entrée réseau.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP (sans ports).
    Icmp,
}

/// Plage de ports `[start, end]`, bornes comprises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    /// Premier port (≥ 1).
    pub start: u16,
    /// Dernier port (≥ `start`).
    pub end: u16,
}

/// Bloc d'adresses `adresse/préfixe`, bits d'hôte nuls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    /// Adresse du réseau.
    pub addr: IpAddr,
    /// Longueur du préfixe (≤ 32 en IPv4, ≤ 128 en IPv6).
    pub prefix: u8,
}

/// Portée d'une entrée réseau (\[E3\] 13.7).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Boucle locale.
    Loopback,
    /// Réseau local.
    Local,
    /// Résolveur de noms du système (`dnsd`, étape 7).
    Dns,
    /// Internet.
    Internet,
    /// Hôtes nommés (≤ [`MAX_HOSTS`], triés).
    Hosts(Vec<String>),
    /// Blocs d'adresses (≤ [`MAX_CIDRS`], triés, disjoints).
    Cidrs(Vec<Cidr>),
}

/// Entrée réseau normalisée : « protocole ports portée ».
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetRule {
    /// Protocole.
    pub protocol: Protocol,
    /// Plages triées et fusionnées (vide pour `icmp`).
    pub ports: Vec<PortRange>,
    /// Portée.
    pub scope: Scope,
}

/// Déclarations de l'application (D4, D10, \[E3\] 13.1).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Declarations {
    /// Ressources que l'application peut demander (triées).
    pub requests: Vec<Resource>,
    /// Une seule instance à la fois.
    pub single_instance: bool,
    /// Entrées réseau sortantes (triées par protocole puis portée).
    pub connect: Vec<NetRule>,
    /// Entrées réseau entrantes (même ordre).
    pub listen: Vec<NetRule>,
    /// Débit par défaut, octets par seconde (nul sans réseau).
    pub rate: u64,
    /// Interfaces servies (triées).
    pub provides: Vec<String>,
    /// Interfaces d'autres applications à joindre (triées).
    pub talks: Vec<String>,
    /// Types de fichiers ouverts (triés).
    pub handles: Vec<String>,
}

/// Quotas demandés (D11, \[E3\] 13.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    /// Mémoire, en octets.
    pub memory: u64,
    /// Part de processeur, en pour cent d'un processeur.
    pub cpu: u16,
    /// Nombre de processeurs.
    pub cpus: u16,
    /// Dossier `config`, en octets.
    pub config: u64,
    /// Dossier `cache`, en octets.
    pub cache: u64,
    /// Dossier `data`, en octets.
    pub data: u64,
}

/// Provenance de la construction (D25).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// Empreinte du commit source (20 octets en SHA-1, 32 en SHA-256).
    pub source: Vec<u8>,
    /// SHA-256 de `Cargo.lock`.
    pub lockfile: Digest,
    /// Chaîne de compilation ([`names::is_toolchain`]).
    pub toolchain: String,
    /// SHA-256 de la recette de construction.
    pub recipe: Digest,
}

/// Fiche d'une application (D4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// Identifiant de l'application.
    pub id: String,
    /// Éditeur (`publisher/<nom>`, D19).
    pub publisher: String,
    /// Version SemVer.
    pub version: String,
    /// Numéro de publication, ≥ 1 (D21).
    pub release: u64,
    /// Version minimale de l'ABI de Silex : majeure, mineure.
    pub abi: (u16, u16),
    /// Architecture.
    pub arch: Arch,
    /// Entrées, triées par chemin.
    pub entries: Vec<Entry>,
    /// Binaire principal (chemin d'une entrée).
    pub main_binary: String,
    /// Binaires auxiliaires (triés).
    pub helpers: Vec<String>,
    /// Déclarations.
    pub declarations: Declarations,
    /// Quotas.
    pub quota: Quota,
    /// Langues fournies (triées).
    pub languages: Vec<String>,
    /// Langue de repli.
    pub fallback: String,
    /// Icône (chemin d'une entrée).
    pub icon: String,
    /// Provenance, si l'éditeur la donne.
    pub provenance: Option<Provenance>,
}

/// Chemin du catalogue de la langue `language`.
#[must_use]
pub fn catalog_path(language: &str) -> String {
    let mut path = String::from(CATALOG_DIR);
    path.push_str(language);
    path.push_str(CATALOG_EXT);
    path
}

impl Card {
    /// Vérifie toutes les règles de la fiche (grammaires, ordres, bornes,
    /// plafonds, cohérence), dans l'ordre des sections.
    ///
    /// # Errors
    /// La première règle violée.
    pub fn validate(&self) -> Result<()> {
        validate::card(self)
    }

    /// Encodage canonique de la fiche, après validation.
    ///
    /// # Errors
    /// Ceux de [`Card::validate`] ; [`CardError::TooLong`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = self.encode_unchecked()?;
        check_len(bytes.len())?;
        Ok(bytes)
    }

    /// Encodage **sans validation**, pour fabriquer des fiches hostiles
    /// dans les tests d'attaque ; [`Card::decode`] les refuse.
    ///
    /// # Errors
    /// Refus de l'écrivain canonique (valeur trop longue).
    #[doc(hidden)]
    pub fn encode_unchecked(&self) -> Result<Vec<u8>> {
        Ok(canon::encode(|w| {
            w.u16(CARD_VERSION)?;
            w.sections(|s| write_sections(s, self))
        })?)
    }

    /// Décode et valide une fiche.
    ///
    /// # Errors
    /// [`CardError::TooLong`] avant toute lecture, refus de l'encodage
    /// canonique, codes inconnus, puis ceux de [`Card::validate`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_len(bytes.len())?;
        let mut codes = Codes::default();
        let card = canon::decode(bytes, |r| {
            r.version(CARD_VERSION)?;
            r.sections(|s| read_sections(s, &mut codes))
        });
        // Un code inconnu arrête la lecture par un refus de remplacement :
        // c'est lui qu'on rend.
        if let Some(error) = codes.error {
            return Err(error);
        }
        let card = card?;
        card.validate()?;
        Ok(card)
    }

    /// Identifiant de cristal de la fiche encodée : c'est l'identifiant de
    /// la fiche (D4).
    ///
    /// # Errors
    /// Ceux de [`Card::encode`].
    pub fn id(&self) -> Result<CrystalId> {
        Ok(CrystalId::of(&self.encode()?))
    }
}

/// Longueur en `u64` (sans perte sur les cibles de Silex).
fn len_u64(len: usize) -> u64 {
    len as u64
}

/// Écrit une liste : compte `u32` puis chaque élément.
fn write_list<T>(
    w: &mut Writer,
    items: &[T],
    mut item: impl FnMut(&mut Writer, &T) -> canon::Result<()>,
) -> canon::Result<()> {
    let count = u32::try_from(items.len()).map_err(|_| CanonError::TooLong {
        len: len_u64(items.len()),
    })?;
    w.u32(count)?;
    items.iter().try_for_each(|value| item(w, value))
}

/// Lit une liste : compte `u32` puis chaque élément, sans préallouer (un
/// compte annoncé ne fait rien allouer ; chaque élément lit au moins un
/// octet, donc le travail est borné par l'entrée).
fn read_list<'a, T>(
    r: &mut Reader<'a>,
    mut item: impl FnMut(&mut Reader<'a>) -> canon::Result<T>,
) -> canon::Result<Vec<T>> {
    let count = r.u32()?;
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(item(r)?);
    }
    Ok(out)
}

fn read_string(r: &mut Reader<'_>) -> canon::Result<String> {
    r.str().map(ToString::to_string)
}

#[allow(clippy::ptr_arg)] // Signature imposée par `write_list` sur `[String]`.
fn write_string(w: &mut Writer, value: &String) -> canon::Result<()> {
    w.str(value)
}

/// Premier code inconnu rencontré pendant la lecture. La lecture s'arrête
/// alors par un refus de remplacement de l'encodage, jamais rendu.
#[derive(Default)]
struct Codes {
    error: Option<CardError>,
}

impl Codes {
    /// Traduit `code` par `from`, ou retient [`CardError::Code`].
    fn get<T>(&mut self, field: Field, code: u8, from: fn(u8) -> Option<T>) -> canon::Result<T> {
        from(code).ok_or_else(|| {
            self.error = Some(CardError::Code { field, found: code });
            CanonError::FieldAfterSections
        })
    }
}

fn arch_from(code: u8) -> Option<Arch> {
    (code == 1).then_some(Arch::X86_64)
}

fn kind_from(code: u8) -> Option<EntryKind> {
    match code {
        1 => Some(EntryKind::Binary),
        2 => Some(EntryKind::Resource),
        3 => Some(EntryKind::L10n),
        4 => Some(EntryKind::Icon),
        _ => None,
    }
}

fn kind_code(kind: EntryKind) -> u8 {
    match kind {
        EntryKind::Binary => 1,
        EntryKind::Resource => 2,
        EntryKind::L10n => 3,
        EntryKind::Icon => 4,
    }
}

fn protocol_from(code: u8) -> Option<Protocol> {
    match code {
        1 => Some(Protocol::Tcp),
        2 => Some(Protocol::Udp),
        3 => Some(Protocol::Icmp),
        _ => None,
    }
}

fn protocol_code(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp => 1,
        Protocol::Udp => 2,
        Protocol::Icmp => 3,
    }
}

/// Refuse une fiche encodée de plus de [`MAX_CARD_LEN`] octets.
pub(crate) fn check_len(len: usize) -> Result<()> {
    if len > MAX_CARD_LEN {
        return Err(CardError::TooLong { len: len_u64(len) });
    }
    Ok(())
}

/// Code d'une portée sans argument (1 à 4) ; 5 = hôtes, 6 = blocs.
fn simple_scope_from(code: u8) -> Option<Scope> {
    match code {
        1 => Some(Scope::Loopback),
        2 => Some(Scope::Local),
        3 => Some(Scope::Dns),
        4 => Some(Scope::Internet),
        _ => None,
    }
}

fn write_sections(s: &mut SectionsWriter<'_>, card: &Card) -> canon::Result<()> {
    s.section(tag::FORMAT, |w| w.u8(HASH_MERKLE_SHA256))?;
    s.section(tag::IDENTITY, |w| {
        w.str(&card.id)?;
        w.str(&card.publisher)
    })?;
    s.section(tag::VERSION, |w| {
        w.str(&card.version)?;
        w.u64(card.release)
    })?;
    s.section(tag::REQUIRES, |w| {
        w.u16(card.abi.0)?;
        w.u16(card.abi.1)?;
        w.u8(match card.arch {
            Arch::X86_64 => 1,
        })
    })?;
    s.section(tag::ENTRIES, |w| {
        write_list(w, &card.entries, |w, entry| {
            w.str(&entry.path)?;
            w.u8(kind_code(entry.kind))?;
            w.u64(entry.size)?;
            w.fixed(&entry.id.0)
        })
    })?;
    s.section(tag::BINARIES, |w| {
        w.str(&card.main_binary)?;
        write_list(w, &card.helpers, write_string)
    })?;
    s.section(tag::DECLARATIONS, |w| {
        write_declarations(w, &card.declarations)
    })?;
    s.section(tag::QUOTA, |w| {
        let q = &card.quota;
        w.u64(q.memory)?;
        w.u16(q.cpu)?;
        w.u16(q.cpus)?;
        w.u64(q.config)?;
        w.u64(q.cache)?;
        w.u64(q.data)
    })?;
    s.section(tag::L10N, |w| {
        write_list(w, &card.languages, write_string)?;
        w.str(&card.fallback)
    })?;
    s.section(tag::ICON, |w| w.str(&card.icon))?;
    if let Some(p) = &card.provenance {
        s.section(tag::PROVENANCE, |w| {
            w.bytes(&p.source)?;
            w.fixed(&p.lockfile)?;
            w.str(&p.toolchain)?;
            w.fixed(&p.recipe)
        })?;
    }
    Ok(())
}

fn write_declarations(w: &mut Writer, d: &Declarations) -> canon::Result<()> {
    write_list(w, &d.requests, |w, resource| {
        w.u8(resource.code())?;
        match resource {
            Resource::Launch(id) | Resource::Appdata(id) => w.str(id),
            _ => Ok(()),
        }
    })?;
    w.u8(u8::from(d.single_instance))?;
    write_list(w, &d.connect, write_rule)?;
    write_list(w, &d.listen, write_rule)?;
    w.u64(d.rate)?;
    write_list(w, &d.provides, write_string)?;
    write_list(w, &d.talks, write_string)?;
    write_list(w, &d.handles, write_string)
}

fn write_rule(w: &mut Writer, rule: &NetRule) -> canon::Result<()> {
    w.u8(protocol_code(rule.protocol))?;
    write_list(w, &rule.ports, |w, range| {
        w.u16(range.start)?;
        w.u16(range.end)
    })?;
    match &rule.scope {
        Scope::Loopback => w.u8(1),
        Scope::Local => w.u8(2),
        Scope::Dns => w.u8(3),
        Scope::Internet => w.u8(4),
        Scope::Hosts(hosts) => {
            w.u8(5)?;
            write_list(w, hosts, write_string)
        }
        Scope::Cidrs(cidrs) => {
            w.u8(6)?;
            write_list(w, cidrs, |w, cidr| {
                match cidr.addr {
                    IpAddr::V4(addr) => {
                        w.u8(4)?;
                        w.fixed(&addr.octets())?;
                    }
                    IpAddr::V6(addr) => {
                        w.u8(6)?;
                        w.fixed(&addr.octets())?;
                    }
                }
                w.u8(cidr.prefix)
            })
        }
    }
}

fn read_sections(s: &mut Sections<'_>, codes: &mut Codes) -> canon::Result<Card> {
    let hash = s.required(tag::FORMAT, Reader::u8)?;
    if hash != HASH_MERKLE_SHA256 {
        codes.error = Some(CardError::HashAlgorithm { found: hash });
        return Err(CanonError::FieldAfterSections);
    }
    let (id, publisher) = s.required(tag::IDENTITY, |r| Ok((read_string(r)?, read_string(r)?)))?;
    let (version, release) = s.required(tag::VERSION, |r| Ok((read_string(r)?, r.u64()?)))?;
    let (abi, arch) = s.required(tag::REQUIRES, |r| {
        let abi = (r.u16()?, r.u16()?);
        let arch = codes.get(Field::Arch, r.u8()?, arch_from)?;
        Ok((abi, arch))
    })?;
    let entries = s.required(tag::ENTRIES, |r| {
        read_list(r, |r| {
            let path = read_string(r)?;
            let kind = codes.get(Field::EntryKind, r.u8()?, kind_from)?;
            let size = r.u64()?;
            let id = CrystalId(r.fixed()?);
            Ok(Entry {
                path,
                kind,
                size,
                id,
            })
        })
    })?;
    let (main_binary, helpers) = s.required(tag::BINARIES, |r| {
        Ok((read_string(r)?, read_list(r, read_string)?))
    })?;
    let declarations = s.required(tag::DECLARATIONS, |r| read_declarations(r, codes))?;
    let quota = s.required(tag::QUOTA, |r| {
        Ok(Quota {
            memory: r.u64()?,
            cpu: r.u16()?,
            cpus: r.u16()?,
            config: r.u64()?,
            cache: r.u64()?,
            data: r.u64()?,
        })
    })?;
    let (languages, fallback) = s.required(tag::L10N, |r| {
        Ok((read_list(r, read_string)?, read_string(r)?))
    })?;
    let icon = s.required(tag::ICON, read_string)?;
    let provenance = s.section(tag::PROVENANCE, |r| {
        Ok(Provenance {
            source: r.bytes()?.to_vec(),
            lockfile: r.fixed()?,
            toolchain: read_string(r)?,
            recipe: r.fixed()?,
        })
    })?;
    Ok(Card {
        id,
        publisher,
        version,
        release,
        abi,
        arch,
        entries,
        main_binary,
        helpers,
        declarations,
        quota,
        languages,
        fallback,
        icon,
        provenance,
    })
}

fn read_declarations(r: &mut Reader<'_>, codes: &mut Codes) -> canon::Result<Declarations> {
    let requests = read_list(r, |r| {
        let code = r.u8()?;
        match code {
            10 => Ok(Resource::Launch(read_string(r)?)),
            11 => Ok(Resource::Appdata(read_string(r)?)),
            _ => codes.get(Field::Resource, code, |code| {
                SIMPLE_RESOURCES
                    .iter()
                    .map(|(_, resource)| resource)
                    .find(|resource| resource.code() == code)
                    .cloned()
            }),
        }
    })?;
    let single_instance = codes.get(Field::SingleInstance, r.u8()?, |code| match code {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    })?;
    let connect = read_list(r, |r| read_rule(r, codes))?;
    let listen = read_list(r, |r| read_rule(r, codes))?;
    Ok(Declarations {
        requests,
        single_instance,
        connect,
        listen,
        rate: r.u64()?,
        provides: read_list(r, read_string)?,
        talks: read_list(r, read_string)?,
        handles: read_list(r, read_string)?,
    })
}

fn read_rule(r: &mut Reader<'_>, codes: &mut Codes) -> canon::Result<NetRule> {
    let protocol = codes.get(Field::Protocol, r.u8()?, protocol_from)?;
    let ports = read_list(r, |r| {
        Ok(PortRange {
            start: r.u16()?,
            end: r.u16()?,
        })
    })?;
    let code = r.u8()?;
    let scope = match code {
        5 => Scope::Hosts(read_list(r, read_string)?),
        6 => Scope::Cidrs(read_list(r, |r| {
            let family = r.u8()?;
            let addr = match family {
                4 => IpAddr::V4(Ipv4Addr::from(r.fixed::<4>()?)),
                6 => IpAddr::V6(Ipv6Addr::from(r.fixed::<16>()?)),
                _ => return codes.get(Field::Cidrs, family, |_| None),
            };
            Ok(Cidr {
                addr,
                prefix: r.u8()?,
            })
        })?),
        _ => codes.get(Field::Scope, code, simple_scope_from)?,
    };
    Ok(NetRule {
        protocol,
        ports,
        scope,
    })
}

#[cfg(test)]
pub(crate) mod tests;
