//! L'outil `geode` sur les trois applications d'exemple (`tests/exemples/`)
//! : `check`, `pack` déterministe, `inspect`.

// Miri isole le système de fichiers : ces tests ne tournent qu'hors Miri.
#![cfg(not(miri))]
// Fichier de test : paniquer est sa façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use geode_cli::{AppFile, ToolError, check, inspect, pack, pack_files, read_manifest, scan};
use geode_format::merkle::CrystalId;

const EXAMPLES: [&str; 3] = ["hello", "notes", "visionneuse"];

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/exemples")
        .join(name)
}

/// Dossier de travail propre sous `target/tmp` (jamais `/tmp`).
fn work(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Copie récursive, en datant chaque fichier de `when`.
fn copy(from: &Path, to: &Path, when: SystemTime) {
    fs::create_dir_all(to).unwrap();
    for item in fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let target = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy(&item.path(), &target, when);
        } else {
            fs::copy(item.path(), &target).unwrap();
            fs::File::options()
                .write(true)
                .open(&target)
                .unwrap()
                .set_modified(when)
                .unwrap();
        }
    }
}

#[test]
fn every_example_checks_packs_and_inspects() {
    let out = work("exemples");
    for name in EXAMPLES {
        let card = check(&example(name)).unwrap_or_else(|e| panic!("{name} : {e}"));
        let file = out.join(format!("{name}.geode"));
        assert_eq!(pack(&example(name), &file).unwrap(), card);
        let package = inspect(&file).unwrap();
        assert_eq!(package.card, card);
        // L'identifiant de la fiche est son identifiant de cristal.
        assert_eq!(card.id().unwrap(), CrystalId::of(&package.card_bytes));
        assert!(!out.join(format!("{name}.geode.partiel")).exists());
    }
}

#[test]
fn pack_is_deterministic() {
    let root = work("determinisme");
    for name in EXAMPLES {
        let a = root.join("a").join(name);
        let b = root.join("ailleurs/b").join(name);
        copy(
            &example(name),
            &a,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        );
        copy(&example(name), &b, SystemTime::now());
        let manifest = read_manifest(&a).unwrap();
        let mut files_a = scan(&a).unwrap();
        let mut files_b = scan(&b).unwrap();
        // Ordres de parcours différents : à l'endroit, à l'envers, décalé.
        files_a.sort_by(|x, y| x.relative.cmp(&y.relative));
        files_b.sort_by(|x, y| y.relative.cmp(&x.relative));
        files_b.rotate_left(1);
        let mut bytes_a = Vec::new();
        let mut bytes_b = Vec::new();
        pack_files(&manifest, &files_a, &mut bytes_a).unwrap();
        pack_files(&manifest, &files_b, &mut bytes_b).unwrap();
        assert_eq!(bytes_a, bytes_b, "{name}");
        // Et par la commande complète.
        pack(&a, &root.join(format!("{name}-a.geode"))).unwrap();
        pack(&b, &root.join(format!("{name}-b.geode"))).unwrap();
        assert_eq!(
            fs::read(root.join(format!("{name}-a.geode"))).unwrap(),
            bytes_a
        );
        assert_eq!(
            fs::read(root.join(format!("{name}-b.geode"))).unwrap(),
            bytes_a
        );
    }
}

#[test]
fn identical_files_share_one_crystal() {
    let card = check(&example("notes")).unwrap();
    let copies: Vec<_> = card
        .entries
        .iter()
        .filter(|e| e.path.starts_with("share/aide"))
        .collect();
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0].id, copies[1].id);
    assert_eq!(
        geode_format::package::crystals(&card).len(),
        card.entries.len() - 1
    );
}

#[cfg(unix)]
#[test]
fn links_and_bad_content_are_refused() {
    let dir = work("refus");
    let app = dir.join("hello");
    copy(&example("hello"), &app, SystemTime::now());
    std::os::unix::fs::symlink("/etc/hostname", app.join("lien")).unwrap();
    assert!(matches!(check(&app), Err(ToolError::NotRegular(_))));
    fs::remove_file(app.join("lien")).unwrap();
    assert!(check(&app).is_ok());
    fs::write(app.join("icon.svg"), "<svg><script/></svg>").unwrap();
    assert!(matches!(check(&app), Err(ToolError::Icon(_))));
    copy(&example("hello"), &app, SystemTime::now());
    fs::write(
        app.join("l10n/fr.ftl"),
        "app.org.silex.hello.name = Bonjour\n",
    )
    .unwrap();
    assert!(matches!(check(&app), Err(ToolError::Catalog(_, _))));
    copy(&example("hello"), &app, SystemTime::now());
    fs::write(app.join("app.manifest"), "id = org.silex.hello\n").unwrap();
    assert!(matches!(check(&app), Err(ToolError::Manifest(_))));
    // Un paquet refusé ne laisse aucun fichier.
    let out = dir.join("hello.geode");
    assert!(pack(&app, &out).is_err());
    assert!(!out.exists());
    assert!(!dir.join("hello.geode.partiel").exists());
}

#[test]
fn files_outside_the_scan_are_not_read() {
    // `pack_files` n'empaquette que les fichiers donnés ; un fichier de la
    // fiche absent de la liste est une faute, pas une lecture ailleurs.
    let manifest = read_manifest(&example("hello")).unwrap();
    let files: Vec<AppFile> = scan(&example("hello"))
        .unwrap()
        .into_iter()
        .filter(|f| f.relative != "icon.svg")
        .collect();
    assert!(pack_files(&manifest, &files, &mut Vec::new()).is_err());
}
