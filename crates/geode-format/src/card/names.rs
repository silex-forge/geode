//! Grammaires des noms de la fiche (D4) : identifiant d'application,
//! éditeur, chemin d'entrée, version, langue, nom d'hôte, interface,
//! type de fichier. Chaque fonction dit si un texte appartient à sa
//! grammaire ; aucune n'alloue, toutes sont linéaires en la longueur.

/// Longueur minimale d'un identifiant d'application.
pub const MIN_APP_ID_LEN: usize = 3;
/// Longueur maximale d'un identifiant d'application.
pub const MAX_APP_ID_LEN: usize = 64;
/// Longueur maximale d'un chemin d'entrée.
pub const MAX_PATH_LEN: usize = 255;
/// Nombre maximal de composants d'un chemin d'entrée.
pub const MAX_PATH_COMPONENTS: usize = 16;
/// Longueur maximale d'un nom d'éditeur, d'interface ou d'étiquette d'hôte.
pub const MAX_LABEL_LEN: usize = 63;
/// Longueur maximale d'un nom d'hôte.
pub const MAX_HOST_LEN: usize = 253;
/// Longueur maximale d'une version.
pub const MAX_VERSION_LEN: usize = 64;
/// Longueur maximale d'une étiquette de langue.
pub const MAX_LANGUAGE_LEN: usize = 16;
/// Longueur maximale d'un type de fichier (`type/sous-type`).
pub const MAX_MEDIA_TYPE_LEN: usize = 127;
/// Longueur maximale de la description de la chaîne de compilation.
pub const MAX_TOOLCHAIN_LEN: usize = 64;

/// Octet d'une étiquette : minuscule ASCII ou chiffre.
const fn is_alnum(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// Étiquette : `[a-z0-9]`, `-` à l'intérieur seulement, 1 à `max` octets.
fn is_label(text: &str, max: usize) -> bool {
    let bytes = text.as_bytes();
    match (bytes.first(), bytes.last()) {
        (Some(&first), Some(&last)) => {
            bytes.len() <= max
                && is_alnum(first)
                && is_alnum(last)
                && bytes.iter().all(|&b| is_alnum(b) || b == b'-')
        }
        _ => false,
    }
}

/// Identifiant d'application (D4) : nom inversé `[a-z0-9.-]`, 3 à 64
/// octets, au moins deux composants séparés par `.`, chaque composant non
/// vide, sans `-` au début ni à la fin (donc ni début ni fin par `.` ou
/// `-`, ni `..`).
#[must_use]
pub fn is_app_id(text: &str) -> bool {
    (MIN_APP_ID_LEN..=MAX_APP_ID_LEN).contains(&text.len())
        && text.contains('.')
        && text.split('.').all(|part| is_label(part, MAX_APP_ID_LEN))
}

/// Nom d'éditeur (`publisher/<nom>`, D19) : une étiquette.
#[must_use]
pub fn is_publisher(text: &str) -> bool {
    is_label(text, MAX_LABEL_LEN)
}

/// Nom d'interface servie (`[ipc] provides`, D10) : une étiquette.
#[must_use]
pub fn is_interface(text: &str) -> bool {
    is_label(text, MAX_LABEL_LEN)
}

/// Interface d'une autre application (`[ipc] talks`, D10) :
/// `<identifiant>/<interface>`.
#[must_use]
pub fn is_talk(text: &str) -> bool {
    text.split_once('/')
        .is_some_and(|(app, interface)| is_app_id(app) && is_interface(interface))
}

/// Nom d'hôte en minuscules : étiquettes séparées par `.`, 253 octets au
/// plus.
#[must_use]
pub fn is_host(text: &str) -> bool {
    text.len() <= MAX_HOST_LEN && text.split('.').all(|part| is_label(part, MAX_LABEL_LEN))
}

/// Chemin d'entrée (D4) : ASCII `[a-z0-9._-/]`, 255 octets au plus, 16
/// composants au plus, ni composant vide (donc ni `/` initial ni final),
/// ni `.`, ni `..`.
#[must_use]
pub fn is_entry_path(text: &str) -> bool {
    let allowed = |b: u8| is_alnum(b) || matches!(b, b'.' | b'_' | b'-' | b'/');
    !text.is_empty()
        && text.len() <= MAX_PATH_LEN
        && text.bytes().all(allowed)
        && text.split('/').count() <= MAX_PATH_COMPONENTS
        && text
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Nombre décimal sans zéro initial (sauf `0`) qui tient dans un `u64`.
fn is_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let canonical = match bytes {
        [] => false,
        [b'0'] => true,
        [first, ..] => *first != b'0',
    };
    canonical && bytes.iter().all(u8::is_ascii_digit) && text.parse::<u64>().is_ok()
}

/// Version SemVer 2.0.0 stricte, sans métadonnées de construction (D4) :
/// `MAJEUR.MINEUR.CORRECTIF[-préversion]`, nombres sans zéro initial,
/// identifiants de préversion `[0-9A-Za-z-]` non vides (les numériques
/// sans zéro initial) ; 64 octets au plus.
#[must_use]
pub fn is_version(text: &str) -> bool {
    if text.len() > MAX_VERSION_LEN {
        return false;
    }
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (text, None),
    };
    let mut parts = core.split('.');
    let core_ok = (0..3).all(|_| parts.next().is_some_and(is_number)) && parts.next().is_none();
    let pre_ok = pre.is_none_or(|pre| {
        pre.split('.').all(|ident| {
            let alnum = !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            let numeric = ident.bytes().all(|b| b.is_ascii_digit());
            alnum && (!numeric || is_number(ident))
        })
    });
    core_ok && pre_ok
}

/// Étiquette de langue en minuscules : `[a-z]{2,3}` puis des sous-étiquettes
/// `-[a-z0-9]{1,8}` ; 16 octets au plus (`fr`, `en`, `pt-br`, `qps-ploc`).
#[must_use]
pub fn is_language(text: &str) -> bool {
    let mut parts = text.split('-');
    let primary = parts
        .next()
        .is_some_and(|p| (2..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase()));
    text.len() <= MAX_LANGUAGE_LEN
        && primary
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(is_alnum))
}

/// Type de fichier `type/sous-type` (« Ouvrir avec », \[E6\]) : deux noms
/// `[a-z0-9][a-z0-9.+-]*`, 127 octets au plus.
#[must_use]
pub fn is_media_type(text: &str) -> bool {
    let name = |part: &str| {
        part.as_bytes().first().copied().is_some_and(is_alnum)
            && part
                .bytes()
                .all(|b| is_alnum(b) || matches!(b, b'.' | b'+' | b'-'))
    };
    text.len() <= MAX_MEDIA_TYPE_LEN
        && text
            .split_once('/')
            .is_some_and(|(kind, sub)| name(kind) && name(sub))
}

/// Description de la chaîne de compilation (`pyrite 1.2.0`) : ASCII
/// imprimable, espaces intérieures seulement, 1 à 64 octets.
#[must_use]
pub fn is_toolchain(text: &str) -> bool {
    let bytes = text.as_bytes();
    match (bytes.first(), bytes.last()) {
        (Some(&first), Some(&last)) => {
            bytes.len() <= MAX_TOOLCHAIN_LEN
                && first != b' '
                && last != b' '
                && bytes.iter().all(|&b| (b' '..=b'~').contains(&b))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn app_ids_from_the_plan() {
        for good in ["org.silex.hello", "io.a-b.c9", "a.b", "x.y.z"] {
            assert!(is_app_id(good), "{good}");
        }
        let long = "a.".repeat(32) + "b";
        assert_eq!(long.len(), 65);
        let max = String::from("a.") + &"b".repeat(62);
        assert_eq!(max.len(), 64);
        assert!(is_app_id(&max));
        for bad in [
            "hello",
            "Org.silex.hello",
            "org.silex_hello",
            "org..hello",
            ".org.hello",
            "org.hello.",
            "-org.hello",
            "org.hello-",
            "org.-x.y",
            "org.x-.y",
            long.as_str(),
            "org.silex.héllo",
            "",
            "ab",
        ] {
            assert!(!is_app_id(bad), "{bad}");
        }
    }

    #[test]
    fn entry_paths_from_the_plan() {
        let max = "a".repeat(255);
        let sixteen = ["a"; 16].join("/");
        for good in [
            "bin/hello",
            "l10n/fr.ftl",
            "a",
            ".config",
            "a_b-c.d",
            max.as_str(),
        ] {
            assert!(is_entry_path(good), "{good}");
        }
        assert!(is_entry_path(&sixteen));
        let long = "a".repeat(256);
        let seventeen = ["a"; 17].join("/");
        for bad in [
            "..",
            ".",
            "a/../b",
            "a/./b",
            "a//b",
            "/a",
            "a/",
            "",
            "A",
            "a b",
            "é",
            "a\\b",
            long.as_str(),
            seventeen.as_str(),
        ] {
            assert!(!is_entry_path(bad), "{bad}");
        }
    }

    #[test]
    fn versions_are_strict_semver_without_build() {
        for good in [
            "0.0.0",
            "1.2.3",
            "10.20.30",
            "1.0.0-alpha.1",
            "1.0.0-0a",
            "1.0.0-x-y",
        ] {
            assert!(is_version(good), "{good}");
        }
        for bad in [
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3+build",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3-a_b",
            "1.2.3-é",
            "1.2.3-01",
            "v1.2.3",
            "1.2.x",
            "18446744073709551616.0.0",
        ] {
            assert!(!is_version(bad), "{bad}");
        }
        assert!(is_version("18446744073709551615.0.0"));
        assert!(!is_version(&(String::from("1.0.0-") + &"a".repeat(59))));
        assert!(is_version(&(String::from("1.0.0-") + &"a".repeat(58))));
    }

    #[test]
    fn labels_hosts_and_interfaces() {
        assert!(is_publisher("exemple"));
        assert!(is_publisher(&"a".repeat(63)));
        assert!(!is_publisher(&"a".repeat(64)));
        assert!(!is_publisher("-a"));
        assert!(!is_publisher(""));
        assert!(is_host("git.exemple.org"));
        assert!(is_host("localhost"));
        assert!(!is_host("git..org"));
        assert!(!is_host("Git.org"));
        let labels = [&*"a".repeat(63); 4].join(".");
        assert_eq!(labels.len(), 255);
        assert!(!is_host(&labels));
        assert!(is_host(&labels[2..]));
        assert!(is_talk("org.silex.notes/sync"));
        assert!(!is_talk("org.silex.notes"));
        assert!(!is_talk("notes/sync"));
        assert!(!is_talk("org.silex.notes/sync/x"));
    }

    #[test]
    fn languages_media_types_toolchains() {
        for good in ["fr", "en", "pt-br", "qps-ploc", "zh-hans-cn"] {
            assert!(is_language(good), "{good}");
        }
        for bad in [
            "f",
            "fren",
            "FR",
            "fr-",
            "fr_ca",
            "fr-abcdefghi",
            "",
            "en-us-xxxxxxxx-yz",
        ] {
            assert!(!is_language(bad), "{bad}");
        }
        assert!(is_media_type("text/plain"));
        assert!(is_media_type("image/svg+xml"));
        assert!(!is_media_type("text"));
        assert!(!is_media_type("text/"));
        assert!(!is_media_type("Text/plain"));
        assert!(!is_media_type("text/+plain"));
        assert!(is_toolchain("pyrite 1.2.0"));
        assert!(!is_toolchain(" pyrite"));
        assert!(!is_toolchain("pyrite "));
        assert!(!is_toolchain(""));
        assert!(!is_toolchain("pyrite\t1"));
        assert!(!is_toolchain(&"a".repeat(65)));
    }
}
