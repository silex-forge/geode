//! Règles de la fiche (D4, D10, D11), vérifiées dans l'ordre des sections
//! pour que le refus d'une fiche soit toujours le même.

use alloc::string::String;
use core::net::IpAddr;

use super::names;
use super::{
    CATALOG_DIR, Card, CardError, Cidr, Declarations, EntryKind, Field, MAX_BINARIES, MAX_CACHE,
    MAX_CATALOG_LEN, MAX_CIDRS, MAX_CONFIG, MAX_CPU_PERCENT_PER_CPU, MAX_CPUS, MAX_DATA,
    MAX_ENTRIES, MAX_HANDLES, MAX_HOSTS, MAX_ICON_LEN, MAX_INTERFACES, MAX_LANGUAGES, MAX_MEMORY,
    MAX_NET_RULES, MAX_PORT_RANGES, MAX_RATE, MAX_RESOURCES, NetRule, Protocol, Quota, Resource,
    Result, Rule, Scope, catalog_path, len_u64,
};

/// Refuse `value` si `ok` est faux.
fn check(ok: bool, field: Field) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CardError::Invalid { field })
    }
}

/// Refuse une liste de plus de `max` éléments.
fn count<T>(items: &[T], max: usize, field: Field) -> Result<()> {
    if items.len() > max {
        return Err(CardError::TooMany {
            field,
            count: len_u64(items.len()),
        });
    }
    Ok(())
}

/// Refuse une liste qui n'est pas strictement croissante selon `less`.
fn increasing<T>(items: &[T], field: Field, less: impl Fn(&T, &T) -> bool) -> Result<()> {
    if items.windows(2).all(|pair| match pair {
        [a, b] => less(a, b),
        _ => true,
    }) {
        Ok(())
    } else {
        Err(CardError::Order { field })
    }
}

/// Liste de noms : bornée, triée, chaque nom dans sa grammaire.
fn names_list(items: &[String], max: usize, field: Field, valid: fn(&str) -> bool) -> Result<()> {
    count(items, max, field)?;
    items
        .iter()
        .try_for_each(|item| check(valid(item), field))?;
    increasing(items, field, |a, b| a.as_bytes() < b.as_bytes())
}

/// Refuse une quantité hors de `[min, max]`.
fn limit(value: u64, min: u64, max: u64, field: Field) -> Result<()> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(CardError::Limit { field, value })
    }
}

/// Refuse une règle de cohérence violée.
fn rule(ok: bool, rule: Rule) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CardError::Rule(rule))
    }
}

/// Toutes les règles, section par section.
pub(super) fn card(card: &Card) -> Result<()> {
    check(names::is_app_id(&card.id), Field::AppId)?;
    check(names::is_publisher(&card.publisher), Field::Publisher)?;
    check(names::is_version(&card.version), Field::Version)?;
    limit(card.release, 1, u64::MAX, Field::Release)?;
    entries(card)?;
    binaries(card)?;
    declarations(&card.declarations)?;
    quota(&card.quota)?;
    l10n(card)?;
    icon(card)?;
    if let Some(p) = &card.provenance {
        check(matches!(p.source.len(), 20 | 32), Field::Source)?;
        check(names::is_toolchain(&p.toolchain), Field::Toolchain)?;
    }
    Ok(())
}

fn entries(card: &Card) -> Result<()> {
    let entries = &card.entries;
    count(entries, MAX_ENTRIES, Field::Entries)?;
    if entries.is_empty() {
        return Err(CardError::Empty {
            field: Field::Entries,
        });
    }
    entries
        .iter()
        .try_for_each(|e| check(names::is_entry_path(&e.path), Field::EntryPath))?;
    increasing(entries, Field::Entries, |a, b| {
        a.path.as_bytes() < b.path.as_bytes()
    })?;
    // Un chemin est préfixe d'un autre si l'un de ses dossiers parents est
    // une entrée : au plus 15 recherches dichotomiques par entrée.
    for entry in entries {
        let mut parent = entry.path.as_str();
        while let Some((dir, _)) = parent.rsplit_once('/') {
            if let Ok(index) = entries.binary_search_by(|e| e.path.as_str().cmp(dir)) {
                return Err(CardError::PathPrefix {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                });
            }
            parent = dir;
        }
    }
    entries.iter().try_fold(0u64, |total, e| {
        total
            .checked_add(e.size)
            .ok_or(CardError::Rule(Rule::SizeOverflow))
    })?;
    Ok(())
}

/// Genre de l'entrée de chemin `path`, si elle existe.
fn kind_of(card: &Card, path: &str) -> Option<EntryKind> {
    card.entries
        .binary_search_by(|e| e.path.as_str().cmp(path))
        .ok()
        .and_then(|index| card.entries.get(index))
        .map(|e| e.kind)
}

fn binaries(card: &Card) -> Result<()> {
    check(names::is_entry_path(&card.main_binary), Field::Binaries)?;
    names_list(
        &card.helpers,
        MAX_BINARIES.saturating_sub(1),
        Field::Binaries,
        names::is_entry_path,
    )?;
    // Les binaires déclarés sont exactement les entrées de genre `binary`.
    let declared = core::iter::once(&card.main_binary).chain(&card.helpers);
    let mut declared_count = 0usize;
    for path in declared {
        rule(
            kind_of(card, path) == Some(EntryKind::Binary),
            Rule::BinaryEntries,
        )?;
        declared_count = declared_count.saturating_add(1);
    }
    rule(
        !card.helpers.contains(&card.main_binary),
        Rule::BinaryEntries,
    )?;
    let binary_entries = card
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::Binary)
        .count();
    rule(binary_entries == declared_count, Rule::BinaryEntries)
}

fn declarations(d: &Declarations) -> Result<()> {
    count(&d.requests, MAX_RESOURCES, Field::Resources)?;
    for resource in &d.requests {
        match resource {
            Resource::Launch(id) | Resource::Appdata(id) => {
                check(names::is_app_id(id), Field::Resource)?;
            }
            Resource::InputDevices => return Err(CardError::Rule(Rule::ReservedResource)),
            _ => {}
        }
    }
    increasing(&d.requests, Field::Resources, |a, b| a < b)?;
    let rules = d.connect.len().saturating_add(d.listen.len());
    if rules > MAX_NET_RULES {
        return Err(CardError::TooMany {
            field: Field::NetRules,
            count: len_u64(rules),
        });
    }
    for list in [&d.connect, &d.listen] {
        list.iter().try_for_each(net_rule)?;
        increasing(list, Field::NetRules, |a, b| {
            (a.protocol, &a.scope) < (b.protocol, &b.scope)
        })?;
    }
    let network = d.requests.contains(&Resource::Network);
    rule(
        network != (d.connect.is_empty() && d.listen.is_empty()),
        Rule::NetworkDeclaration,
    )?;
    if network {
        limit(d.rate, 1, MAX_RATE, Field::Rate)?;
    } else {
        rule(d.rate == 0, Rule::NetworkRate)?;
    }
    names_list(
        &d.provides,
        MAX_INTERFACES,
        Field::Provides,
        names::is_interface,
    )?;
    names_list(&d.talks, MAX_INTERFACES, Field::Talks, names::is_talk)?;
    rule(
        d.requests.contains(&Resource::Ipc) != d.talks.is_empty(),
        Rule::IpcDeclaration,
    )?;
    names_list(
        &d.handles,
        MAX_HANDLES,
        Field::Handles,
        names::is_media_type,
    )
}

fn net_rule(r: &NetRule) -> Result<()> {
    count(&r.ports, MAX_PORT_RANGES, Field::Ports)?;
    rule(
        (r.protocol == Protocol::Icmp) == r.ports.is_empty(),
        Rule::IcmpPorts,
    )?;
    for range in &r.ports {
        check(range.start >= 1 && range.start <= range.end, Field::Ports)?;
    }
    // Triées et fusionnées : chaque plage commence au-delà du port qui suit
    // la précédente.
    rule(
        r.ports.windows(2).all(|pair| match pair {
            [a, b] => u32::from(b.start) > u32::from(a.end).saturating_add(1),
            _ => true,
        }),
        Rule::PortsNotMerged,
    )?;
    match &r.scope {
        Scope::Hosts(hosts) => {
            names_list(hosts, MAX_HOSTS, Field::Hosts, names::is_host)?;
            if hosts.is_empty() {
                return Err(CardError::Empty {
                    field: Field::Hosts,
                });
            }
        }
        Scope::Cidrs(cidrs) => {
            count(cidrs, MAX_CIDRS, Field::Cidrs)?;
            if cidrs.is_empty() {
                return Err(CardError::Empty {
                    field: Field::Cidrs,
                });
            }
            cidrs.iter().try_for_each(cidr)?;
            increasing(cidrs, Field::Cidrs, |a, b| a < b)?;
            for (i, a) in cidrs.iter().enumerate() {
                for b in cidrs.iter().skip(i.saturating_add(1)) {
                    rule(!contains(a, b) && !contains(b, a), Rule::CidrOverlap)?;
                }
            }
        }
        Scope::Loopback | Scope::Local | Scope::Dns | Scope::Internet => {}
    }
    Ok(())
}

/// Adresse en 128 bits et nombre de bits d'adresse de sa famille.
fn bits(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

/// Masque des `prefix` bits de poids fort d'une adresse de `width` bits.
fn mask(prefix: u8, width: u8) -> u128 {
    // Les bits au-delà de `width` restent à 1 : les adresses comparées
    // n'en ont aucun, le résultat est le même qu'avec un masque tronqué.
    let host = u32::from(width.saturating_sub(prefix));
    !1u128
        .checked_shl(host)
        .map_or(u128::MAX, |v| v.wrapping_sub(1))
}

fn cidr(c: &Cidr) -> Result<()> {
    let (value, width) = bits(c.addr);
    check(c.prefix <= width, Field::Cidrs)?;
    rule(value & !mask(c.prefix, width) == 0, Rule::CidrHostBits)
}

/// Vrai si le bloc `outer` contient le bloc `inner` (même famille).
fn contains(outer: &Cidr, inner: &Cidr) -> bool {
    let (o, ow) = bits(outer.addr);
    let (i, iw) = bits(inner.addr);
    ow == iw && outer.prefix <= inner.prefix && (i & mask(outer.prefix, ow)) == o
}

fn quota(q: &Quota) -> Result<()> {
    limit(q.memory, 1, MAX_MEMORY, Field::Memory)?;
    limit(u64::from(q.cpus), 1, u64::from(MAX_CPUS), Field::Cpus)?;
    let max_cpu = u64::from(MAX_CPU_PERCENT_PER_CPU).saturating_mul(u64::from(MAX_CPUS));
    limit(u64::from(q.cpu), 1, max_cpu, Field::Cpu)?;
    rule(
        u64::from(q.cpu) <= u64::from(MAX_CPU_PERCENT_PER_CPU).saturating_mul(u64::from(q.cpus)),
        Rule::CpuAboveCpus,
    )?;
    limit(q.config, 0, MAX_CONFIG, Field::Config)?;
    limit(q.cache, 0, MAX_CACHE, Field::Cache)?;
    limit(q.data, 0, MAX_DATA, Field::Data)
}

fn l10n(card: &Card) -> Result<()> {
    if card.languages.is_empty() {
        return Err(CardError::Empty {
            field: Field::Languages,
        });
    }
    names_list(
        &card.languages,
        MAX_LANGUAGES,
        Field::Languages,
        names::is_language,
    )?;
    check(names::is_language(&card.fallback), Field::Fallback)?;
    rule(
        card.languages.contains(&card.fallback),
        Rule::FallbackLanguage,
    )?;
    // Les entrées de genre `l10n` sont exactement les catalogues des
    // langues fournies, et tout chemin du dossier des catalogues en est un.
    let mut catalogs = 0usize;
    for language in &card.languages {
        let path = catalog_path(language);
        let index = card
            .entries
            .binary_search_by(|e| e.path.as_str().cmp(&path))
            .map_err(|_| CardError::Rule(Rule::CatalogEntries))?;
        let entry = card
            .entries
            .get(index)
            .ok_or(CardError::Rule(Rule::CatalogEntries))?;
        rule(entry.kind == EntryKind::L10n, Rule::CatalogEntries)?;
        rule(entry.size <= MAX_CATALOG_LEN, Rule::CatalogTooLarge)?;
        catalogs = catalogs.saturating_add(1);
    }
    let l10n_entries = card
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::L10n || e.path.starts_with(CATALOG_DIR))
        .count();
    rule(l10n_entries == catalogs, Rule::CatalogEntries)
}

fn icon(card: &Card) -> Result<()> {
    check(names::is_entry_path(&card.icon), Field::Icon)?;
    let index = card
        .entries
        .binary_search_by(|e| e.path.as_str().cmp(&card.icon))
        .map_err(|_| CardError::Rule(Rule::IconEntry))?;
    let entry = card
        .entries
        .get(index)
        .ok_or(CardError::Rule(Rule::IconEntry))?;
    rule(entry.kind == EntryKind::Icon, Rule::IconEntry)?;
    rule(entry.size <= MAX_ICON_LEN, Rule::IconTooLarge)?;
    let icons = card
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::Icon)
        .count();
    rule(icons == 1, Rule::IconEntry)
}
