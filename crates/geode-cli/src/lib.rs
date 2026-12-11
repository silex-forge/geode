//! Outil `geode` de l'éditeur, sur l'hôte (D39) : `check`, `pack`,
//! `inspect`. Les sous-commandes de signature et de dépôt viendront avec
//! G.3 et G.5.
//!
//! Le dossier d'une application contient `app.manifest` et ses fichiers ;
//! tout fichier ordinaire du dossier (sauf le manifeste) devient une entrée.
//! Les liens symboliques et fichiers spéciaux sont refusés : ce qui est
//! empaqueté est exactement ce qui a été vérifié.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Read, Write as _};
use std::path::{Path, PathBuf};

use geode_format::card::{Card, EntryKind, catalog_path};
use geode_format::merkle::{CrystalId, IdBuilder};
use geode_format::package::{self, IoError, PackageError, Sink, Source};
use geode_manifest::catalog::{self, CatalogError};
use geode_manifest::icon::{self, IconError};
use geode_manifest::{CompileError, FileInfo};

/// Nom du manifeste dans le dossier d'une application.
pub const MANIFEST: &str = "app.manifest";
/// Morceaux de lecture des fichiers.
const CHUNK: usize = 64 << 10;

/// Refus de l'outil.
#[derive(Debug)]
pub enum ToolError {
    /// Entrée-sortie sur un chemin.
    Io(PathBuf, io::Error),
    /// Fichier qui n'est ni ordinaire ni un dossier (lien, spécial).
    NotRegular(PathBuf),
    /// Chemin qui n'est pas en UTF-8.
    NotUtf8(PathBuf),
    /// Manifeste refusé.
    Manifest(CompileError),
    /// Icône refusée.
    Icon(IconError),
    /// Catalogue refusé.
    Catalog(String, CatalogError),
    /// Paquet refusé.
    Package(PackageError),
    /// Fichier modifié pendant l'empaquetage.
    Changed(String),
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(path, error) => write!(f, "{} : {error}", path.display()),
            Self::NotRegular(path) => {
                write!(f, "{} : ni fichier ordinaire ni dossier", path.display())
            }
            Self::NotUtf8(path) => write!(f, "{} : chemin non UTF-8", path.display()),
            Self::Manifest(error) => write!(f, "{MANIFEST} : {error:?}"),
            Self::Icon(error) => write!(f, "icône : {error:?}"),
            Self::Catalog(path, error) => write!(f, "{path} : {error:?}"),
            Self::Package(error) => write!(f, "paquet : {error:?}"),
            Self::Changed(path) => write!(f, "{path} : modifié pendant l'empaquetage"),
        }
    }
}

/// Résultat de l'outil.
pub type Result<T> = std::result::Result<T, ToolError>;

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> ToolError + '_ {
    move |error| ToolError::Io(path.to_path_buf(), error)
}

/// Fichier d'une application : chemin relatif (`/` comme séparateur) et
/// chemin sur l'hôte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppFile {
    /// Chemin relatif.
    pub relative: String,
    /// Chemin sur l'hôte.
    pub path: PathBuf,
}

/// Fichiers du dossier `dir` (sauf le manifeste), dans l'ordre du système
/// de fichiers ; [`check_files`] et [`pack_files`] trient eux-mêmes.
///
/// # Errors
/// Entrée-sortie, lien ou fichier spécial, chemin non UTF-8.
pub fn scan(dir: &Path) -> Result<Vec<AppFile>> {
    let mut out = Vec::new();
    let mut pending = vec![(dir.to_path_buf(), String::new())];
    while let Some((current, prefix)) = pending.pop() {
        for item in fs::read_dir(&current).map_err(io_err(&current))? {
            let item = item.map_err(io_err(&current))?;
            let path = item.path();
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| ToolError::NotUtf8(path.clone()))?;
            let relative = format!("{prefix}{name}");
            let kind = fs::symlink_metadata(&path)
                .map_err(io_err(&path))?
                .file_type();
            if kind.is_dir() {
                pending.push((path, format!("{relative}/")));
            } else if kind.is_file() {
                if relative != MANIFEST {
                    out.push(AppFile { relative, path });
                }
            } else {
                return Err(ToolError::NotRegular(path));
            }
        }
    }
    Ok(out)
}

/// Lit `path` par morceaux.
fn stream(path: &Path, mut each: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut file = fs::File::open(path).map_err(io_err(path))?;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = file.read(&mut buf).map_err(io_err(path))?;
        let Some(chunk) = buf.get(..n) else {
            return Ok(());
        };
        if n == 0 {
            return Ok(());
        }
        each(chunk)?;
    }
}

/// Identifiant et taille d'un fichier, hachés en flux.
fn file_info(file: &AppFile) -> Result<FileInfo> {
    let mut builder = IdBuilder::new();
    stream(&file.path, |chunk| {
        builder
            .update(chunk)
            .map_err(|_| ToolError::Changed(file.relative.clone()))
    })?;
    Ok(FileInfo {
        path: file.relative.clone(),
        size: builder.len(),
        id: builder.finish(),
    })
}

/// Lit un fichier borné à `max` octets (icône, catalogue).
fn read_small(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(io_err(path))?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err(path))?;
    Ok(bytes)
}

/// Compile et vérifie une application : manifeste, fiche, icône et
/// catalogues (D39 `check`).
///
/// # Errors
/// La première faute.
pub fn check_files(manifest: &[u8], files: &[AppFile]) -> Result<Card> {
    let infos = files.iter().map(file_info).collect::<Result<Vec<_>>>()?;
    let card = geode_manifest::compile(manifest, &infos).map_err(ToolError::Manifest)?;
    let host = |relative: &str| {
        files
            .iter()
            .find(|f| f.relative == relative)
            .map(|f| f.path.clone())
            .ok_or_else(|| ToolError::Changed(relative.to_owned()))
    };
    let icon_bytes = read_small(&host(&card.icon)?, geode_format::card::MAX_ICON_LEN)?;
    icon::validate(&icon_bytes).map_err(ToolError::Icon)?;
    let required = catalog::required_keys(&card);
    for language in &card.languages {
        let relative = catalog_path(language);
        let bytes = read_small(&host(&relative)?, geode_format::card::MAX_CATALOG_LEN)?;
        catalog::check(&bytes, &required).map_err(|e| ToolError::Catalog(relative, e))?;
    }
    Ok(card)
}

/// Destination qui écrit dans un [`io::Write`].
struct WriteSink<W: io::Write>(W);

impl<W: io::Write> Sink for WriteSink<W> {
    fn write(&mut self, bytes: &[u8]) -> std::result::Result<(), IoError> {
        self.0.write_all(bytes).map_err(|_| IoError)
    }
}

/// Source qui lit un [`io::Read`].
struct ReadSource<R: io::Read>(R);

impl<R: io::Read> Source for ReadSource<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::result::Result<usize, IoError> {
        loop {
            match self.0.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(IoError),
            }
        }
    }
}

/// Vérifie l'application puis écrit son `.geode` dans `out` : fiche
/// compilée, cristaux par identifiant croissant, aucun horodatage ni
/// rien qui dépende de la machine, du dossier ou de l'ordre de parcours
/// (D39 `pack`).
///
/// # Errors
/// Ceux de [`check_files`] ; refus de l'écriture ; fichier modifié depuis
/// la vérification.
pub fn pack_files(manifest: &[u8], files: &[AppFile], out: &mut dyn io::Write) -> Result<Card> {
    let card = check_files(manifest, files)?;
    let by_id: BTreeMap<CrystalId, &AppFile> = card
        .entries
        .iter()
        .filter_map(|e| {
            files
                .iter()
                .find(|f| f.relative == e.path)
                .map(|f| (e.id, f))
        })
        .collect();
    let envelope =
        package::empty_envelope().map_err(|e| ToolError::Package(PackageError::Envelope(e)))?;
    let mut sink = WriteSink(BufWriter::new(out));
    let mut failure: Option<ToolError> = None;
    let written = package::write(&mut sink, &envelope, &card, &mut |id, emit| {
        let file = by_id
            .get(id)
            .ok_or(PackageError::MissingCrystal { id: *id })?;
        let result = stream(&file.path, |chunk| {
            emit(chunk).map_err(|_| ToolError::Changed(file.relative.clone()))
        });
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                failure = Some(error);
                Err(PackageError::Io)
            }
        }
    });
    if let Some(error) = failure {
        return Err(error);
    }
    written.map_err(|e| match e {
        PackageError::Corrupt { id } | PackageError::LengthMismatch { id, .. } => {
            let path = by_id
                .get(&id)
                .map(|f| f.relative.clone())
                .unwrap_or_default();
            ToolError::Changed(path)
        }
        other => ToolError::Package(other),
    })?;
    sink.0
        .flush()
        .map_err(|e| ToolError::Io(PathBuf::from("<sortie>"), e))?;
    Ok(card)
}

/// Lit le manifeste d'un dossier.
///
/// # Errors
/// Entrée-sortie.
pub fn read_manifest(dir: &Path) -> Result<Vec<u8>> {
    let path = dir.join(MANIFEST);
    read_small(&path, geode_manifest::text::MAX_MANIFEST_LEN as u64)
}

/// `geode check <dossier>`.
///
/// # Errors
/// La première faute.
pub fn check(dir: &Path) -> Result<Card> {
    check_files(&read_manifest(dir)?, &scan(dir)?)
}

/// `geode pack <dossier> <sortie>` : écrit dans un fichier provisoire à
/// côté de la sortie, puis le renomme (jamais de paquet à moitié écrit).
///
/// # Errors
/// La première faute.
pub fn pack(dir: &Path, output: &Path) -> Result<Card> {
    let manifest = read_manifest(dir)?;
    let files = scan(dir)?;
    let mut partial = output.as_os_str().to_owned();
    partial.push(".partiel");
    let partial = PathBuf::from(partial);
    let file = fs::File::create(&partial).map_err(io_err(&partial))?;
    let mut writer = BufWriter::new(file);
    let card = match pack_files(&manifest, &files, &mut writer) {
        Ok(card) => card,
        Err(error) => {
            drop(writer);
            let _ = fs::remove_file(&partial);
            return Err(error);
        }
    };
    let file = writer
        .into_inner()
        .map_err(|e| ToolError::Io(partial.clone(), e.into_error()))?;
    file.sync_all().map_err(io_err(&partial))?;
    fs::rename(&partial, output).map_err(io_err(output))?;
    Ok(card)
}

/// `geode inspect <fichier.geode>` : lit et vérifie tout le paquet.
///
/// # Errors
/// Entrée-sortie, ou refus du paquet.
pub fn inspect(path: &Path) -> Result<package::Package> {
    let file = fs::File::open(path).map_err(io_err(path))?;
    let mut source = ReadSource(io::BufReader::new(file));
    package::read(&mut source, &mut |_, _| {}).map_err(ToolError::Package)
}

/// Résumé d'une fiche, une information par ligne.
#[must_use]
pub fn describe(card: &Card, card_bytes: &[u8]) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut out = String::new();
    out.push_str(&format!(
        "application : {} {} (publication {})\n",
        card.id, card.version, card.release
    ));
    out.push_str(&format!("éditeur     : publisher/{}\n", card.publisher));
    out.push_str(&format!(
        "fiche       : {}\n",
        hex(&CrystalId::of(card_bytes).0)
    ));
    out.push_str(&format!(
        "langues     : {} (repli {})\n",
        card.languages.join(", "),
        card.fallback
    ));
    let requests: Vec<String> = card
        .declarations
        .requests
        .iter()
        .map(ToString::to_string)
        .collect();
    out.push_str(&format!("demandes    : [{}]\n", requests.join(", ")));
    for entry in &card.entries {
        let kind = match entry.kind {
            EntryKind::Binary => "binaire",
            EntryKind::Resource => "ressource",
            EntryKind::L10n => "catalogue",
            EntryKind::Icon => "icône",
        };
        out.push_str(&format!(
            "{} {:>10} {:<9} {}\n",
            hex(&entry.id.0),
            entry.size,
            kind,
            entry.path
        ));
    }
    out
}
