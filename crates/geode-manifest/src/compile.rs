//! Compilation d'un manifeste d'application (`app.manifest`) en fiche
//! (D3, D4).
//!
//! Schéma (format de \[E3\] 6.1 ; texte des invites et noms dans les
//! catalogues, jamais dans le manifeste, D4) :
//!
//! ```text
//! id              = org.silex.notes        # identifiant (D4)
//! publisher       = silex                  # éditeur (D19)
//! version         = 1.2.0                  # SemVer sans métadonnées
//! release         = 7                      # numéro de publication (D21)
//! binary          = bin/notes              # binaire principal
//! helpers         = [bin/notes-sync]       # facultatif
//! icon            = icon.svg               # SVG IconPark (D12)
//! single_instance = true                   # facultatif (false)
//! requests        = [files, network, ipc]  # facultatif (\[E3\] 13.3, D10)
//! handles         = [text/plain]           # facultatif
//! [requires]
//! abi  = 1.0                               # ABI minimale de Silex
//! arch = x86_64
//! [quota]                                  # tout exigé (D11)
//! memory = 64M
//! cpu    = 25%
//! cpus   = 1
//! config = 1M
//! cache  = 64M
//! data   = 16M
//! [network]                                # si et seulement si `network`
//! connect = ["tcp 80,443 internet", "udp 53 dns"]
//! listen  = ["tcp 8000-8010 ranges(192.168.0.0/16)"]
//! rate    = 1M
//! [ipc]                                    # facultatif (D10)
//! provides = [sync]
//! talks    = [org.silex.files/pick]        # exige `ipc` dans requests
//! [l10n]
//! languages = [en, fr]                     # catalogues l10n/<langue>.ftl
//! fallback  = en
//! [provenance]                             # facultatif (D25)
//! source    = <40 ou 64 chiffres hexadécimaux>
//! lockfile  = <64 chiffres hexadécimaux>
//! toolchain = "pyrite 0.1.0"
//! recipe    = <64 chiffres hexadécimaux>
//! ```
//!
//! Le compilateur normalise ce que l'auteur peut écrire librement (ordre
//! des listes, plages de ports qui se touchent) et refuse tout doublon ;
//! la fiche rendue est validée par [`Card::validate`].

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;

use geode_format::card::{
    Arch, CATALOG_DIR, Card, CardError, Cidr, Declarations, Entry, EntryKind, NetRule, PortRange,
    Protocol, Provenance, Quota, Resource, Scope,
};
use geode_format::merkle::CrystalId;
use geode_format::sha256::Digest;

use crate::text::{self, Document, Item, Section, TextError, Value};

/// Fichier de l'application, vu par l'outil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// Chemin relatif au dossier de l'application.
    pub path: String,
    /// Taille.
    pub size: u64,
    /// Identifiant du cristal du contenu.
    pub id: CrystalId,
}

/// Refus de la compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    /// Refus du lecteur de texte.
    Text(TextError),
    /// Section que le schéma ne connaît pas.
    UnknownSection {
        /// Ligne de l'en-tête.
        line: u32,
    },
    /// Clé que le schéma ne connaît pas.
    UnknownKey {
        /// Ligne.
        line: u32,
    },
    /// Section required_section absente.
    MissingSection {
        /// Nom de la section.
        section: &'static str,
    },
    /// Clé required_section absente.
    MissingKey {
        /// Section (vide pour la racine).
        section: &'static str,
        /// Clé.
        key: &'static str,
    },
    /// Valeur hors de sa forme (liste au lieu d'un mot, nombre mal formé
    /// ou qui déborde, entrée réseau illisible…).
    BadValue {
        /// Ligne.
        line: u32,
    },
    /// Élément répété dans une liste.
    Duplicate {
        /// Ligne.
        line: u32,
    },
    /// Deux fichiers au même chemin.
    DuplicateFile {
        /// Chemin.
        path: String,
    },
    /// Fiche refusée par ses règles.
    Card(CardError),
}

impl From<TextError> for CompileError {
    fn from(error: TextError) -> Self {
        Self::Text(error)
    }
}

impl From<CardError> for CompileError {
    fn from(error: CardError) -> Self {
        Self::Card(error)
    }
}

/// Résultat de la compilation.
pub type Result<T> = core::result::Result<T, CompileError>;

/// Clés connues de chaque section.
const SCHEMA: [(&str, &[&str]); 7] = [
    (
        "",
        &[
            "id",
            "publisher",
            "version",
            "release",
            "binary",
            "helpers",
            "icon",
            "single_instance",
            "requests",
            "handles",
        ],
    ),
    ("requires", &["abi", "arch"]),
    (
        "quota",
        &["memory", "cpu", "cpus", "config", "cache", "data"],
    ),
    ("network", &["connect", "listen", "rate"]),
    ("ipc", &["provides", "talks"]),
    ("l10n", &["languages", "fallback"]),
    ("provenance", &["source", "lockfile", "toolchain", "recipe"]),
];

/// Section lue, avec l'accès par clé.
struct Keys<'d, 'a> {
    name: &'static str,
    section: Option<&'d Section<'a>>,
}

impl<'a> Keys<'_, 'a> {
    fn item(&self, key: &str) -> Option<&Item<'a>> {
        self.section?.items.iter().find(|item| item.key == key)
    }

    fn required(&self, key: &'static str) -> Result<&Item<'a>> {
        self.item(key).ok_or(CompileError::MissingKey {
            section: self.name,
            key,
        })
    }

    /// Mot exigé.
    fn scalar(&self, key: &'static str) -> Result<(&'a str, u32)> {
        let item = self.required(key)?;
        match item.value {
            Value::Scalar(text) => Ok((text, item.line)),
            Value::List(_) => Err(CompileError::BadValue { line: item.line }),
        }
    }

    /// Mot facultatif.
    fn optional_scalar(&self, key: &'static str) -> Result<Option<(&'a str, u32)>> {
        match self.item(key) {
            Some(_) => self.scalar(key).map(Some),
            None => Ok(None),
        }
    }

    /// Liste facultative (vide si absente), sans doublon.
    fn list(&self, key: &str) -> Result<(Vec<&'a str>, u32)> {
        let Some(item) = self.item(key) else {
            return Ok((Vec::new(), 0));
        };
        match &item.value {
            Value::List(items) => {
                let mut sorted = items.clone();
                sorted.sort_unstable();
                if sorted.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
                    return Err(CompileError::Duplicate { line: item.line });
                }
                Ok((items.clone(), item.line))
            }
            Value::Scalar(_) => Err(CompileError::BadValue { line: item.line }),
        }
    }
}

/// Liste de textes triée par octets.
fn sorted_strings(items: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = items.iter().map(ToString::to_string).collect();
    out.sort_unstable();
    out
}

/// Nombre décimal canonique (sans zéro initial).
fn number(text: &str) -> Option<u64> {
    let canonical = text == "0" || !text.starts_with('0');
    (canonical && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Taille : nombre suivi d'une unité facultative `K`, `M`, `G` (puissances
/// de 1 024). `None` si mal formée ou si elle déborde `u64`.
#[must_use]
pub fn size(text: &str) -> Option<u64> {
    let (digits, shift) = match text.as_bytes().last()? {
        b'K' => (text.get(..text.len().checked_sub(1)?)?, 10),
        b'M' => (text.get(..text.len().checked_sub(1)?)?, 20),
        b'G' => (text.get(..text.len().checked_sub(1)?)?, 30),
        _ => (text, 0),
    };
    number(digits)?.checked_mul(1u64 << shift)
}

/// Part de processeur : nombre suivi de `%`.
#[must_use]
pub fn percent(text: &str) -> Option<u16> {
    u16::try_from(number(text.strip_suffix('%')?)?).ok()
}

/// Chiffres hexadécimaux minuscules.
fn hex(text: &str) -> Option<Vec<u8>> {
    // Minuscules seulement : `from_str_radix` accepterait aussi `A`–`F` et
    // un signe `+`.
    if !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn digest(text: &str) -> Option<Digest> {
    hex(text)?.try_into().ok()
}

/// Plages de ports `80,443,8000-8010`, triées et fusionnées.
fn ports(text: &str) -> Option<Vec<PortRange>> {
    let mut ranges = Vec::new();
    for part in text.split(',') {
        let (start, end) = match part.split_once('-') {
            Some((a, b)) => (number(a)?, number(b)?),
            None => (number(part)?, number(part)?),
        };
        let start = u16::try_from(start).ok().filter(|&p| p >= 1)?;
        let end = u16::try_from(end).ok().filter(|&p| p >= start)?;
        if ranges.len() >= 64 {
            return None;
        }
        ranges.push(PortRange { start, end });
    }
    ranges.sort_unstable();
    let mut merged: Vec<PortRange> = Vec::new();
    for range in ranges {
        match merged.last_mut() {
            Some(last) if u32::from(range.start) <= u32::from(last.end).saturating_add(1) => {
                last.end = last.end.max(range.end);
            }
            _ => merged.push(range),
        }
    }
    Some(merged)
}

/// Bloc `adresse/préfixe`.
fn cidr(text: &str) -> Option<Cidr> {
    let (addr, prefix) = text.split_once('/')?;
    Some(Cidr {
        addr: addr.parse::<IpAddr>().ok()?,
        prefix: u8::try_from(number(prefix)?).ok()?,
    })
}

/// Arguments `nom(a,b)` d'une portée, triés ; `None` si doublon.
fn arguments<'t>(text: &'t str, name: &str) -> Option<Option<Vec<&'t str>>> {
    let inner = text.strip_prefix(name)?.strip_prefix('(')?;
    let inner = inner.strip_suffix(')')?;
    let mut items: Vec<&str> = inner.split(',').collect();
    items.sort_unstable();
    let unique = !items.windows(2).any(|w| matches!(w, [a, b] if a == b));
    Some(unique.then_some(items))
}

/// Portée.
fn scope(text: &str) -> Option<Scope> {
    match text {
        "loopback" => return Some(Scope::Loopback),
        "local" => return Some(Scope::Local),
        "dns" => return Some(Scope::Dns),
        "internet" => return Some(Scope::Internet),
        _ => {}
    }
    if let Some(hosts) = arguments(text, "hosts") {
        return Some(Scope::Hosts(sorted_strings(&hosts?)));
    }
    let blocks = arguments(text, "ranges")??;
    let mut cidrs = blocks.into_iter().map(cidr).collect::<Option<Vec<_>>>()?;
    cidrs.sort_unstable();
    Some(Scope::Cidrs(cidrs))
}

/// Entrée réseau « protocole ports portée » (`icmp portée` sans ports).
#[must_use]
pub fn net_rule(text: &str) -> Option<NetRule> {
    let mut words = text.split_whitespace();
    let protocol = match words.next()? {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "icmp" => Protocol::Icmp,
        _ => return None,
    };
    let ports = match protocol {
        Protocol::Icmp => Vec::new(),
        Protocol::Tcp | Protocol::Udp => ports(words.next()?)?,
    };
    let scope = scope(words.next()?)?;
    words.next().is_none().then_some(NetRule {
        protocol,
        ports,
        scope,
    })
}

/// Entrées réseau d'une clé, triées par protocole puis portée.
fn net_rules(keys: &Keys<'_, '_>, key: &str) -> Result<Vec<NetRule>> {
    let (items, line) = keys.list(key)?;
    let mut rules = items
        .iter()
        .map(|text| net_rule(text))
        .collect::<Option<Vec<_>>>()
        .ok_or(CompileError::BadValue { line })?;
    rules.sort_by(|a, b| (a.protocol, &a.scope).cmp(&(b.protocol, &b.scope)));
    if rules
        .windows(2)
        .any(|w| matches!(w, [a, b] if (a.protocol, &a.scope) == (b.protocol, &b.scope)))
    {
        return Err(CompileError::Duplicate { line });
    }
    Ok(rules)
}

/// Valeur convertie par `parse`, ou [`CompileError::BadValue`].
fn parsed<T>((text, line): (&str, u32), parse: impl FnOnce(&str) -> Option<T>) -> Result<T> {
    parse(text).ok_or(CompileError::BadValue { line })
}

/// Refuse toute section et toute clé hors du schéma.
fn check_schema(doc: &Document<'_>) -> Result<()> {
    for section in &doc.sections {
        let known = SCHEMA
            .iter()
            .find(|(name, _)| *name == section.name)
            .ok_or(CompileError::UnknownSection { line: section.line })?
            .1;
        if let Some(item) = section.items.iter().find(|item| !known.contains(&item.key)) {
            return Err(CompileError::UnknownKey { line: item.line });
        }
    }
    Ok(())
}

/// Compile le manifeste `text` d'une application dont les fichiers sont
/// `files` (le manifeste lui-même exclu).
///
/// # Errors
/// Le premier refus : lecture, schéma, valeurs, doublons, puis les règles
/// de la fiche.
pub fn compile(text: &[u8], files: &[FileInfo]) -> Result<Card> {
    let doc = text::parse(text)?;
    check_schema(&doc)?;
    let section = |name: &'static str| Keys {
        name,
        section: doc.sections.iter().find(|s| s.name == name),
    };
    let required_section = |name: &'static str| {
        let keys = section(name);
        if keys.section.is_none() {
            return Err(CompileError::MissingSection { section: name });
        }
        Ok(keys)
    };
    let root = section("");
    let id = root.scalar("id")?.0.to_string();
    let publisher = root.scalar("publisher")?.0.to_string();
    let version = root.scalar("version")?.0.to_string();
    let release = parsed(root.scalar("release")?, number)?;
    let main_binary = root.scalar("binary")?.0.to_string();
    let helpers = sorted_strings(&root.list("helpers")?.0);
    let icon = root.scalar("icon")?.0.to_string();
    let single_instance = match root.optional_scalar("single_instance")? {
        None => false,
        Some(value) => parsed(value, |t| match t {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })?,
    };
    let (requests, line) = root.list("requests")?;
    let mut requests = requests
        .iter()
        .map(|name| Resource::parse(name))
        .collect::<Option<Vec<_>>>()
        .ok_or(CompileError::BadValue { line })?;
    requests.sort();
    let handles = sorted_strings(&root.list("handles")?.0);

    let requires = required_section("requires")?;
    let abi = parsed(requires.scalar("abi")?, |t| {
        let (major, minor) = t.split_once('.')?;
        Some((
            u16::try_from(number(major)?).ok()?,
            u16::try_from(number(minor)?).ok()?,
        ))
    })?;
    let arch = parsed(requires.scalar("arch")?, |t| {
        (t == "x86_64").then_some(Arch::X86_64)
    })?;

    let quota_keys = required_section("quota")?;
    let quota = Quota {
        memory: parsed(quota_keys.scalar("memory")?, size)?,
        cpu: parsed(quota_keys.scalar("cpu")?, percent)?,
        cpus: parsed(quota_keys.scalar("cpus")?, |t| {
            u16::try_from(number(t)?).ok()
        })?,
        config: parsed(quota_keys.scalar("config")?, size)?,
        cache: parsed(quota_keys.scalar("cache")?, size)?,
        data: parsed(quota_keys.scalar("data")?, size)?,
    };

    let network = section("network");
    let (connect, listen, rate) = if network.section.is_some() {
        (
            net_rules(&network, "connect")?,
            net_rules(&network, "listen")?,
            parsed(network.scalar("rate")?, size)?,
        )
    } else {
        (Vec::new(), Vec::new(), 0)
    };
    let ipc = section("ipc");
    let declarations = Declarations {
        requests,
        single_instance,
        connect,
        listen,
        rate,
        provides: sorted_strings(&ipc.list("provides")?.0),
        talks: sorted_strings(&ipc.list("talks")?.0),
        handles,
    };

    let l10n = required_section("l10n")?;
    let (languages, _) = l10n.list("languages")?;
    let languages = sorted_strings(&languages);
    let fallback = l10n.scalar("fallback")?.0.to_string();

    let provenance_keys = section("provenance");
    let provenance = if provenance_keys.section.is_some() {
        Some(Provenance {
            source: parsed(provenance_keys.scalar("source")?, hex)?,
            lockfile: parsed(provenance_keys.scalar("lockfile")?, digest)?,
            toolchain: provenance_keys.scalar("toolchain")?.0.to_string(),
            recipe: parsed(provenance_keys.scalar("recipe")?, digest)?,
        })
    } else {
        None
    };

    let entries = entries(files, &main_binary, &helpers, &icon)?;
    let card = Card {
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
    };
    card.validate()?;
    Ok(card)
}

/// Entrées de la fiche : les fichiers triés par chemin, chacun de son
/// genre (binaire déclaré, icône, dossier des catalogues, ressource).
fn entries(files: &[FileInfo], main: &str, helpers: &[String], icon: &str) -> Result<Vec<Entry>> {
    let mut entries: Vec<Entry> = files
        .iter()
        .map(|file| Entry {
            kind: if file.path == main || helpers.contains(&file.path) {
                EntryKind::Binary
            } else if file.path == icon {
                EntryKind::Icon
            } else if file.path.starts_with(CATALOG_DIR) {
                EntryKind::L10n
            } else {
                EntryKind::Resource
            },
            path: file.path.clone(),
            size: file.size,
            id: file.id,
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    if let Some(pair) = entries
        .windows(2)
        .find(|w| matches!(w, [a, b] if a.path == b.path))
    {
        let path = pair.first().map(|e| e.path.clone()).unwrap_or_default();
        return Err(CompileError::DuplicateFile { path });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests;
