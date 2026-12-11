// Tests de la fiche : paniquer est leur façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use alloc::string::ToString;
use alloc::vec;

fn s(text: &str) -> String {
    text.to_string()
}

fn entry(path: &str, kind: EntryKind, size: u64) -> Entry {
    Entry {
        path: s(path),
        kind,
        size,
        id: CrystalId([u8::try_from(path.len()).unwrap(); 32]),
    }
}

/// Fiche valide complète : réseau, `ipc`, provenance.
pub(crate) fn sample() -> Card {
    Card {
        id: s("org.silex.notes"),
        publisher: s("silex"),
        version: s("1.2.0-beta.1"),
        release: 7,
        abi: (1, 0),
        arch: Arch::X86_64,
        entries: vec![
            entry("bin/notes", EntryKind::Binary, 70_000),
            entry("bin/notes-sync", EntryKind::Binary, 9_000),
            entry("icon.svg", EntryKind::Icon, 900),
            entry("l10n/en.ftl", EntryKind::L10n, 300),
            entry("l10n/fr.ftl", EntryKind::L10n, 320),
            entry("share/help.txt", EntryKind::Resource, 0),
        ],
        main_binary: s("bin/notes"),
        helpers: vec![s("bin/notes-sync")],
        declarations: Declarations {
            requests: vec![
                Resource::Files,
                Resource::Network,
                Resource::Ipc,
                Resource::Launch(s("org.silex.viewer")),
            ],
            single_instance: true,
            connect: vec![
                NetRule {
                    protocol: Protocol::Tcp,
                    ports: vec![
                        PortRange { start: 80, end: 80 },
                        PortRange {
                            start: 443,
                            end: 443,
                        },
                    ],
                    scope: Scope::Internet,
                },
                NetRule {
                    protocol: Protocol::Tcp,
                    ports: vec![PortRange { start: 22, end: 22 }],
                    scope: Scope::Hosts(vec![s("git.exemple.org")]),
                },
                NetRule {
                    protocol: Protocol::Udp,
                    ports: vec![PortRange { start: 53, end: 53 }],
                    scope: Scope::Dns,
                },
            ],
            listen: vec![NetRule {
                protocol: Protocol::Tcp,
                ports: vec![PortRange {
                    start: 8000,
                    end: 8010,
                }],
                scope: Scope::Cidrs(vec![
                    Cidr {
                        addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
                        prefix: 16,
                    },
                    Cidr {
                        addr: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)),
                        prefix: 8,
                    },
                ]),
            }],
            rate: 1 << 20,
            provides: vec![s("sync")],
            talks: vec![s("org.silex.files/pick")],
            handles: vec![s("text/markdown"), s("text/plain")],
        },
        quota: Quota {
            memory: 64 << 20,
            cpu: 25,
            cpus: 1,
            config: 1 << 20,
            cache: 64 << 20,
            data: 16 << 20,
        },
        languages: vec![s("en"), s("fr")],
        fallback: s("en"),
        icon: s("icon.svg"),
        provenance: Some(Provenance {
            source: vec![0xab; 20],
            lockfile: [1; 32],
            toolchain: s("pyrite 0.1.0"),
            recipe: [2; 32],
        }),
    }
}

/// Fiche minimale : un binaire, une icône, un catalogue, rien demandé.
pub(crate) fn minimal() -> Card {
    Card {
        id: s("org.silex.hello"),
        publisher: s("silex"),
        version: s("0.1.0"),
        release: 1,
        abi: (1, 0),
        arch: Arch::X86_64,
        entries: vec![
            entry("hello", EntryKind::Binary, 10),
            entry("icon.svg", EntryKind::Icon, 100),
            entry("l10n/fr.ftl", EntryKind::L10n, 50),
        ],
        main_binary: s("hello"),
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
        languages: vec![s("fr")],
        fallback: s("fr"),
        icon: s("icon.svg"),
        provenance: None,
    }
}

/// Décode `card` encodée sans validation : le refus du décodeur.
fn refused(card: &Card) -> CardError {
    let expected = card.validate().unwrap_err();
    let bytes = card.encode_unchecked().unwrap();
    assert_eq!(Card::decode(&bytes), Err(expected));
    assert_eq!(card.encode(), Err(expected));
    expected
}

#[test]
fn round_trips() {
    for card in [sample(), minimal()] {
        let bytes = card.encode().unwrap();
        assert_eq!(Card::decode(&bytes).unwrap(), card);
        assert_eq!(card.id().unwrap(), CrystalId::of(&bytes));
    }
}

#[test]
fn starts_with_its_schema_version_and_hash_algorithm() {
    let bytes = minimal().encode().unwrap();
    assert_eq!(bytes[..2], CARD_VERSION.to_le_bytes());
    // Première section : étiquette 1, longueur 1, algorithme 1.
    assert_eq!(bytes[2..9], [1, 0, 1, 0, 0, 0, HASH_MERKLE_SHA256]);
    let mut other = bytes.clone();
    other[8] = 2;
    assert_eq!(
        Card::decode(&other),
        Err(CardError::HashAlgorithm { found: 2 })
    );
    let mut newer = bytes;
    newer[0] = 2;
    assert_eq!(
        Card::decode(&newer),
        Err(CardError::Canon(CanonError::UnsupportedVersion {
            found: 2,
            supported: 1
        }))
    );
}

#[test]
fn unknown_codes_are_named() {
    let bytes = minimal().encode().unwrap();
    // Genre de la première entrée : après l'en-tête de la section 5, le
    // compte et le chemin « hello ».
    let at = bytes
        .windows(9)
        .position(|w| w == b"\x05\0\0\0hello")
        .unwrap()
        + 9;
    let mut bad = bytes.clone();
    bad[at] = 9;
    assert_eq!(
        Card::decode(&bad),
        Err(CardError::Code {
            field: Field::EntryKind,
            found: 9
        })
    );
}

#[test]
fn too_long_is_refused_before_reading() {
    let bytes = vec![0; MAX_CARD_LEN + 1];
    assert_eq!(
        Card::decode(&bytes),
        Err(CardError::TooLong {
            len: len_u64(MAX_CARD_LEN + 1)
        })
    );
}

#[test]
fn identity_and_version_rules() {
    let mut c = minimal();
    c.id = s("hello");
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::AppId
        }
    );
    let mut c = minimal();
    c.publisher = s("Silex");
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Publisher
        }
    );
    let mut c = minimal();
    c.version = s("1.0.0+abc");
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Version
        }
    );
    let mut c = minimal();
    c.release = 0;
    assert_eq!(
        refused(&c),
        CardError::Limit {
            field: Field::Release,
            value: 0
        }
    );
}

#[test]
fn entry_rules() {
    let mut c = minimal();
    c.entries.insert(0, entry("bin", EntryKind::Resource, 1));
    c.entries.insert(1, entry("bin/x", EntryKind::Resource, 1));
    assert_eq!(refused(&c), CardError::PathPrefix { index: 0 });

    // « bin » < « bin-x » < « bin/x » : le préfixe n'est pas voisin.
    let mut c = minimal();
    c.entries.insert(0, entry("bin", EntryKind::Resource, 1));
    c.entries.insert(1, entry("bin-x", EntryKind::Resource, 1));
    c.entries.insert(2, entry("bin/x", EntryKind::Resource, 1));
    assert_eq!(refused(&c), CardError::PathPrefix { index: 0 });

    let mut c = minimal();
    c.entries.swap(0, 1);
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Entries
        }
    );
    let mut c = minimal();
    c.entries.insert(0, entry("a", EntryKind::Resource, 1));
    c.entries.insert(0, entry("a", EntryKind::Resource, 2));
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Entries
        }
    );
    let mut c = minimal();
    c.entries.insert(0, entry("../x", EntryKind::Resource, 1));
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::EntryPath
        }
    );
    let mut c = minimal();
    c.entries
        .insert(0, entry("a", EntryKind::Resource, u64::MAX));
    assert_eq!(refused(&c), CardError::Rule(Rule::SizeOverflow));
    let mut c = minimal();
    c.entries.clear();
    assert_eq!(
        refused(&c),
        CardError::Empty {
            field: Field::Entries
        }
    );
}

#[test]
// 65 537 entrées : sous Miri, plus de 4 Gio de suivi des allocations (tué
// par le plafond du 2026-12-11) ; la borne est prouvée hors Miri.
#[cfg_attr(miri, ignore = "trop lourd sous Miri, couvert hors Miri")]
fn entry_count_bound() {
    let mut c = minimal();
    let mut extra: Vec<Entry> = (0..MAX_ENTRIES - 3)
        .map(|i| entry(&alloc::format!("r/{i:05}"), EntryKind::Resource, 0))
        .collect();
    c.entries.append(&mut extra);
    c.entries.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(c.entries.len(), MAX_ENTRIES);
    assert_eq!(Card::decode(&c.encode().unwrap()).unwrap(), c);
    c.entries.push(entry("s", EntryKind::Resource, 0));
    assert_eq!(
        refused(&c),
        CardError::TooMany {
            field: Field::Entries,
            count: 65_537
        }
    );
}

#[test]
fn binary_rules() {
    let mut c = minimal();
    c.entries[0].kind = EntryKind::Resource;
    assert_eq!(refused(&c), CardError::Rule(Rule::BinaryEntries));
    let mut c = minimal();
    c.entries.insert(0, entry("extra", EntryKind::Binary, 1));
    assert_eq!(refused(&c), CardError::Rule(Rule::BinaryEntries));
    let mut c = minimal();
    c.helpers = vec![s("hello")];
    assert_eq!(refused(&c), CardError::Rule(Rule::BinaryEntries));
    let mut c = minimal();
    c.main_binary = s("absent");
    assert_eq!(refused(&c), CardError::Rule(Rule::BinaryEntries));
    let mut c = sample();
    c.helpers = (0..16).map(|i| alloc::format!("h{i:02}")).collect();
    assert_eq!(
        refused(&c),
        CardError::TooMany {
            field: Field::Binaries,
            count: 16
        }
    );
}

#[test]
fn declaration_rules() {
    let mut c = sample();
    c.declarations.requests.push(Resource::InputDevices);
    c.declarations.requests.sort();
    assert_eq!(refused(&c), CardError::Rule(Rule::ReservedResource));
    let mut c = sample();
    c.declarations.requests.swap(0, 1);
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Resources
        }
    );
    let mut c = sample();
    c.declarations.requests[3] = Resource::Launch(s("viewer"));
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Resource
        }
    );
    let mut c = sample();
    c.declarations.requests.retain(|r| *r != Resource::Network);
    assert_eq!(refused(&c), CardError::Rule(Rule::NetworkDeclaration));
    let mut c = minimal();
    c.declarations.requests = vec![Resource::Network];
    assert_eq!(refused(&c), CardError::Rule(Rule::NetworkDeclaration));
    let mut c = minimal();
    c.declarations.rate = 1;
    assert_eq!(refused(&c), CardError::Rule(Rule::NetworkRate));
    let mut c = sample();
    c.declarations.rate = 0;
    assert_eq!(
        refused(&c),
        CardError::Limit {
            field: Field::Rate,
            value: 0
        }
    );
    let mut c = sample();
    c.declarations.rate = MAX_RATE;
    assert!(c.validate().is_ok());
    c.declarations.rate = MAX_RATE + 1;
    assert_eq!(
        refused(&c),
        CardError::Limit {
            field: Field::Rate,
            value: MAX_RATE + 1
        }
    );
    let mut c = sample();
    c.declarations.talks.clear();
    assert_eq!(refused(&c), CardError::Rule(Rule::IpcDeclaration));
    let mut c = minimal();
    c.declarations.talks = vec![s("org.x.y/z")];
    assert_eq!(refused(&c), CardError::Rule(Rule::IpcDeclaration));
    let mut c = sample();
    c.declarations.talks = vec![s("org.x.y")];
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Talks
        }
    );
    let mut c = sample();
    c.declarations.handles.reverse();
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Handles
        }
    );
    let mut c = sample();
    c.declarations.provides.push(s("sync"));
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Provides
        }
    );
}

#[test]
fn network_rules() {
    fn rule_of(c: &mut Card) -> &mut NetRule {
        &mut c.declarations.connect[0]
    }
    let mut c = sample();
    rule_of(&mut c).ports = vec![
        PortRange { start: 80, end: 80 },
        PortRange { start: 81, end: 90 },
    ];
    assert_eq!(refused(&c), CardError::Rule(Rule::PortsNotMerged));
    let mut c = sample();
    rule_of(&mut c).ports = vec![
        PortRange {
            start: 443,
            end: 443,
        },
        PortRange { start: 80, end: 80 },
    ];
    assert_eq!(refused(&c), CardError::Rule(Rule::PortsNotMerged));
    let mut c = sample();
    rule_of(&mut c).ports = vec![PortRange { start: 0, end: 1 }];
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Ports
        }
    );
    let mut c = sample();
    rule_of(&mut c).ports = vec![PortRange { start: 9, end: 8 }];
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Ports
        }
    );
    let mut c = sample();
    rule_of(&mut c).ports = (0..9)
        .map(|i| PortRange {
            start: 10 * i + 1,
            end: 10 * i + 1,
        })
        .collect();
    assert_eq!(
        refused(&c),
        CardError::TooMany {
            field: Field::Ports,
            count: 9
        }
    );
    let mut c = sample();
    rule_of(&mut c).ports.clear();
    assert_eq!(refused(&c), CardError::Rule(Rule::IcmpPorts));
    let mut c = sample();
    rule_of(&mut c).protocol = Protocol::Icmp;
    c.declarations
        .connect
        .sort_by(|a, b| (a.protocol, &a.scope).cmp(&(b.protocol, &b.scope)));
    assert_eq!(refused(&c), CardError::Rule(Rule::IcmpPorts));
    // Même protocole et même portée deux fois : un doublon.
    let mut c = sample();
    let first = c.declarations.connect[0].clone();
    c.declarations.connect.insert(0, first);
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::NetRules
        }
    );
    let mut c = sample();
    let rule = c.declarations.connect[0].clone();
    c.declarations.connect = (0..32).map(|_| rule.clone()).collect();
    assert_eq!(
        refused(&c),
        CardError::TooMany {
            field: Field::NetRules,
            count: 33
        }
    );
}

#[test]
fn scope_rules() {
    fn cidrs(c: &mut Card) -> &mut Vec<Cidr> {
        match &mut c.declarations.listen[0].scope {
            Scope::Cidrs(cidrs) => cidrs,
            _ => unreachable!(),
        }
    }
    let mut c = sample();
    cidrs(&mut c)[0].prefix = 8;
    assert_eq!(refused(&c), CardError::Rule(Rule::CidrHostBits));
    let mut c = sample();
    cidrs(&mut c)[0].prefix = 33;
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Cidrs
        }
    );
    let mut c = sample();
    cidrs(&mut c).insert(
        1,
        Cidr {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 4, 0)),
            prefix: 24,
        },
    );
    assert_eq!(refused(&c), CardError::Rule(Rule::CidrOverlap));
    let mut c = sample();
    cidrs(&mut c).swap(0, 1);
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Cidrs
        }
    );
    let mut c = sample();
    cidrs(&mut c).clear();
    assert_eq!(
        refused(&c),
        CardError::Empty {
            field: Field::Cidrs
        }
    );
    let mut c = sample();
    cidrs(&mut c)[0] = Cidr {
        addr: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        prefix: 0,
    };
    assert!(c.validate().is_ok());
    let mut c = sample();
    c.declarations.connect[1].scope = Scope::Hosts(vec![]);
    assert_eq!(
        refused(&c),
        CardError::Empty {
            field: Field::Hosts
        }
    );
    let mut c = sample();
    c.declarations.connect[1].scope = Scope::Hosts(vec![s("Exemple.org")]);
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Hosts
        }
    );
}

#[test]
fn cidr_masks() {
    let v6 = |prefix| Cidr {
        addr: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        prefix,
    };
    assert_eq!(validate_cidr(&v6(128)), Ok(()));
    assert_eq!(
        validate_cidr(&v6(127)),
        Err(CardError::Rule(Rule::CidrHostBits))
    );
    assert_eq!(
        validate_cidr(&v6(129)),
        Err(CardError::Invalid {
            field: Field::Cidrs
        })
    );
    let v4 = Cidr {
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        prefix: 32,
    };
    assert_eq!(validate_cidr(&v4), Ok(()));
}

fn validate_cidr(cidr: &Cidr) -> Result<()> {
    let mut c = sample();
    c.declarations.listen[0].scope = Scope::Cidrs(vec![*cidr]);
    c.validate()
}

#[test]
fn quota_caps_at_the_bound_and_one_above() {
    type Set = fn(&mut Quota, u64);
    let cases: [(Field, u64, u64, Set); 5] = [
        (Field::Memory, 1, MAX_MEMORY, |q, v| q.memory = v),
        (Field::Config, 0, MAX_CONFIG, |q, v| q.config = v),
        (Field::Cache, 0, MAX_CACHE, |q, v| q.cache = v),
        (Field::Data, 0, MAX_DATA, |q, v| q.data = v),
        (Field::Cpus, 1, 64, |q, v| {
            q.cpus = u16::try_from(v).unwrap()
        }),
    ];
    for (field, min, max, set) in cases {
        let mut c = minimal();
        c.quota.cpus = 64;
        set(&mut c.quota, max);
        assert!(c.validate().is_ok(), "{field:?}");
        set(&mut c.quota, max + 1);
        assert_eq!(
            refused(&c),
            CardError::Limit {
                field,
                value: max + 1
            }
        );
        if min > 0 {
            set(&mut c.quota, min - 1);
            assert_eq!(
                refused(&c),
                CardError::Limit {
                    field,
                    value: min - 1
                }
            );
        }
    }
    let mut c = minimal();
    c.quota.cpus = 2;
    c.quota.cpu = 200;
    assert!(c.validate().is_ok());
    c.quota.cpu = 201;
    assert_eq!(refused(&c), CardError::Rule(Rule::CpuAboveCpus));
    c.quota.cpus = 64;
    c.quota.cpu = 6_401;
    assert_eq!(
        refused(&c),
        CardError::Limit {
            field: Field::Cpu,
            value: 6_401
        }
    );
    c.quota.cpu = 0;
    assert_eq!(
        refused(&c),
        CardError::Limit {
            field: Field::Cpu,
            value: 0
        }
    );
}

#[test]
fn l10n_rules() {
    let mut c = minimal();
    c.languages.clear();
    assert_eq!(
        refused(&c),
        CardError::Empty {
            field: Field::Languages
        }
    );
    let mut c = sample();
    c.fallback = s("de");
    assert_eq!(refused(&c), CardError::Rule(Rule::FallbackLanguage));
    let mut c = sample();
    c.languages.push(s("it"));
    assert_eq!(refused(&c), CardError::Rule(Rule::CatalogEntries));
    let mut c = sample();
    c.entries[4].kind = EntryKind::Resource;
    assert_eq!(refused(&c), CardError::Rule(Rule::CatalogEntries));
    let mut c = sample();
    c.entries
        .insert(5, entry("l10n/notes.txt", EntryKind::Resource, 1));
    assert_eq!(refused(&c), CardError::Rule(Rule::CatalogEntries));
    let mut c = sample();
    c.entries[3].size = MAX_CATALOG_LEN + 1;
    assert_eq!(refused(&c), CardError::Rule(Rule::CatalogTooLarge));
    let mut c = sample();
    c.languages.reverse();
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Languages
        }
    );
}

#[test]
fn icon_rules() {
    let mut c = minimal();
    c.entries[1].size = MAX_ICON_LEN;
    assert!(c.validate().is_ok());
    c.entries[1].size = MAX_ICON_LEN + 1;
    assert_eq!(refused(&c), CardError::Rule(Rule::IconTooLarge));
    let mut c = minimal();
    c.entries[1].kind = EntryKind::Resource;
    assert_eq!(refused(&c), CardError::Rule(Rule::IconEntry));
    let mut c = minimal();
    c.entries.insert(1, entry("icon2.svg", EntryKind::Icon, 1));
    c.entries.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(refused(&c), CardError::Rule(Rule::IconEntry));
    let mut c = minimal();
    c.icon = s("absent.svg");
    assert_eq!(refused(&c), CardError::Rule(Rule::IconEntry));
}

#[test]
fn provenance_rules() {
    let mut c = sample();
    c.provenance.as_mut().unwrap().source = vec![1; 21];
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Source
        }
    );
    let mut c = sample();
    c.provenance.as_mut().unwrap().source = vec![1; 32];
    assert!(c.validate().is_ok());
    c.provenance.as_mut().unwrap().toolchain = s("");
    assert_eq!(
        refused(&c),
        CardError::Invalid {
            field: Field::Toolchain
        }
    );
}

#[test]
fn resources_parse_and_print() {
    for name in [
        "files",
        "network",
        "microphone",
        "camera",
        "clipboard-read",
        "notifications",
        "screen-capture",
        "input-devices",
        "ipc",
        "launch:org.x.y",
        "appdata:org.x.y",
    ] {
        let resource = Resource::parse(name).unwrap();
        assert_eq!(resource.to_string(), name);
    }
    assert_eq!(Resource::parse("gps"), None);
    // L'ordre des codes est celui de la fiche.
    let all: Vec<u8> = SIMPLE_RESOURCES.iter().map(|(_, r)| r.code()).collect();
    assert_eq!(all, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
}

#[test]
fn every_coded_field_refuses_an_unknown_code() {
    // Chaque octet de la fiche remplacé par 0xee : chaque champ codé doit
    // finir par nommer son code inconnu, sans panique.
    let bytes = sample().encode().unwrap();
    let mut seen = Vec::new();
    let step = if cfg!(miri) { 7 } else { 1 };
    for at in (0..bytes.len()).step_by(step) {
        let mut bad = bytes.clone();
        bad[at] = 0xee;
        if let Err(CardError::Code { field, found: 0xee }) = Card::decode(&bad)
            && !seen.contains(&field)
        {
            seen.push(field);
        }
    }
    if !cfg!(miri) {
        for field in [
            Field::Arch,
            Field::EntryKind,
            Field::Resource,
            Field::SingleInstance,
            Field::Protocol,
            Field::Scope,
            Field::Cidrs,
        ] {
            assert!(seen.contains(&field), "{field:?} jamais vu : {seen:?}");
        }
    }
}

#[test]
fn length_bound_is_inclusive() {
    assert_eq!(check_len(MAX_CARD_LEN), Ok(()));
    assert_eq!(
        check_len(MAX_CARD_LEN + 1),
        Err(CardError::TooLong {
            len: (MAX_CARD_LEN + 1) as u64
        })
    );
}

#[test]
fn every_scope_and_resource_round_trips() {
    let mut c = sample();
    c.declarations
        .requests
        .push(Resource::Appdata(s("org.silex.viewer")));
    let tcp = |scope| NetRule {
        protocol: Protocol::Tcp,
        ports: vec![PortRange { start: 80, end: 80 }],
        scope,
    };
    c.declarations.connect = vec![tcp(Scope::Loopback), tcp(Scope::Local)];
    c.declarations.listen = vec![tcp(Scope::Dns), tcp(Scope::Internet)];
    let bytes = c.encode().unwrap();
    assert_eq!(Card::decode(&bytes).unwrap(), c);
}

#[test]
fn duplicates_are_out_of_order() {
    let mut c = sample();
    c.declarations.requests.insert(0, Resource::Files);
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Resources
        }
    );
    let mut c = sample();
    let Scope::Cidrs(cidrs) = &mut c.declarations.listen[0].scope else {
        unreachable!()
    };
    cidrs[1] = cidrs[0];
    assert_eq!(
        refused(&c),
        CardError::Order {
            field: Field::Cidrs
        }
    );
}

#[test]
fn network_rules_bounds_and_directions() {
    // Exactement 32 règles : acceptées.
    let mut c = sample();
    c.declarations.connect = (0..31)
        .map(|i| NetRule {
            protocol: Protocol::Tcp,
            ports: vec![PortRange { start: 22, end: 22 }],
            scope: Scope::Hosts(vec![alloc::format!("h{i:02}.exemple.org")]),
        })
        .collect();
    assert_eq!(
        c.declarations.connect.len() + c.declarations.listen.len(),
        32
    );
    assert_eq!(c.validate(), Ok(()));
    // Réseau en sortie seule, ou en écoute seule : accepté.
    let mut c = sample();
    c.declarations.listen.clear();
    assert_eq!(c.validate(), Ok(()));
    let mut c = sample();
    c.declarations.connect.clear();
    assert_eq!(c.validate(), Ok(()));
}

#[test]
fn families_never_overlap() {
    // 0.0.0.0/8 et ::/128 : mêmes bits nuls, familles différentes.
    let mut c = sample();
    c.declarations.listen[0].scope = Scope::Cidrs(vec![
        Cidr {
            addr: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            prefix: 8,
        },
        Cidr {
            addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix: 128,
        },
    ]);
    assert_eq!(c.validate(), Ok(()));
}
