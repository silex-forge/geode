//! Fichier `.geode` (D34) : transport isolé d'une application.
//!
//! ```text
//! « GEODE\0 » ‖ version u16
//! longueur u32 ‖ enveloppe          (≤ MAX_ENVELOPE_LEN, non vide)
//! longueur u32 ‖ fiche              (≤ MAX_CARD_LEN)
//! zéros jusqu'au multiple de 4 096 suivant
//! pour chaque cristal distinct de la fiche, par identifiant croissant :
//!     identifiant [32] ‖ longueur u64 ‖ zéros jusqu'à 4 096
//!     contenu ‖ zéros jusqu'au multiple de 4 096 suivant
//! fin du fichier
//! ```
//!
//! La lecture ne fait jamais confiance au fichier : la fiche est décodée et
//! validée ([`Card::decode`]), chaque cristal est **recalculé** en flux et
//! comparé à la fiche ; l'ordre, les longueurs, les remplissages et la fin
//! du fichier sont exigés exactement (un seul fichier par application, à
//! l'octet près : [`write()`] le produit, [`read`] n'accepte que lui).
//! Mémoire : la fiche (bornée par [`MAX_CARD_LEN`]), l'enveloppe (bornée
//! par [`MAX_ENVELOPE_LEN`]), la liste des cristaux attendus et un bloc de
//! 4 096 octets sur la pile ; aucune allocation par cristal.
//!
//! L'enveloppe porte, à partir de G.3, la fiche signée et sa chaîne de
//! confiance ; ici elle est un enregistrement canonique de version
//! [`ENVELOPE_VERSION`] sans section, lue et bornée.

use alloc::vec;
use alloc::vec::Vec;

use crate::canon::{self, CanonError};
use crate::card::{Card, CardError, MAX_CARD_LEN};
use crate::merkle::{BLOCK_SIZE, CrystalId, IdBuilder};

/// Signature de début de fichier.
pub const MAGIC: [u8; 6] = *b"GEODE\0";
/// Version du format du fichier.
pub const PACKAGE_VERSION: u16 = 1;
/// Version de l'enveloppe (G.2 : sans section).
pub const ENVELOPE_VERSION: u16 = 1;
/// Taille maximale de l'enveloppe.
pub const MAX_ENVELOPE_LEN: usize = 1 << 20;
/// Taille de l'en-tête d'un cristal : identifiant et longueur.
const HEADER_LEN: usize = 40;

/// Fonction qui reçoit les morceaux d'un contenu.
pub type Emit<'e> = dyn FnMut(&[u8]) -> Result<()> + 'e;

/// Fournisseur des contenus : passe ceux du cristal demandé à `Emit`.
pub type Contents<'c> = dyn FnMut(&CrystalId, &mut Emit<'_>) -> Result<()> + 'c;

/// Refus d'entrée-sortie, rendu par une [`Source`] ou un [`Sink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoError;

/// Octets lus en séquence.
pub trait Source {
    /// Remplit le début de `buf` ; rend le nombre d'octets lus, 0 à la fin.
    ///
    /// # Errors
    /// [`IoError`].
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, IoError>;
}

impl Source for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, IoError> {
        let n = buf.len().min(self.len());
        let (head, rest) = self.split_at(n);
        buf.get_mut(..n).ok_or(IoError)?.copy_from_slice(head);
        *self = rest;
        Ok(n)
    }
}

/// Octets écrits en séquence.
pub trait Sink {
    /// Écrit tout `bytes`.
    ///
    /// # Errors
    /// [`IoError`].
    fn write(&mut self, bytes: &[u8]) -> core::result::Result<(), IoError>;
}

impl Sink for Vec<u8> {
    fn write(&mut self, bytes: &[u8]) -> core::result::Result<(), IoError> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Refus d'un fichier `.geode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageError {
    /// Refus de la source ou de la destination.
    Io,
    /// Le fichier ne commence pas par [`MAGIC`].
    Magic,
    /// Version du fichier inconnue.
    UnsupportedVersion {
        /// Version lue.
        found: u16,
    },
    /// Le fichier finit au milieu d'une valeur.
    Truncated,
    /// Enveloppe de longueur nulle.
    MissingEnvelope,
    /// Enveloppe plus longue que [`MAX_ENVELOPE_LEN`].
    EnvelopeTooLong {
        /// Longueur annoncée.
        len: u64,
    },
    /// Enveloppe refusée par l'encodage canonique.
    Envelope(CanonError),
    /// Fiche plus longue que [`MAX_CARD_LEN`].
    CardTooLong {
        /// Longueur annoncée.
        len: u64,
    },
    /// Fiche refusée.
    Card(CardError),
    /// Remplissage non nul (alignement faux).
    Padding,
    /// Cristal de la fiche absent à sa place.
    MissingCrystal {
        /// Cristal attendu.
        id: CrystalId,
    },
    /// Cristal répété.
    DuplicateCrystal {
        /// Cristal répété.
        id: CrystalId,
    },
    /// Cristal que la fiche ne demande pas (ou hors de l'ordre).
    UnexpectedCrystal {
        /// Identifiant annoncé.
        id: CrystalId,
    },
    /// Longueur annoncée différente de celle de la fiche.
    LengthMismatch {
        /// Cristal.
        id: CrystalId,
        /// Longueur de la fiche.
        expected: u64,
        /// Longueur annoncée.
        found: u64,
    },
    /// Contenu dont l'identifiant recalculé n'est pas celui annoncé.
    Corrupt {
        /// Identifiant annoncé.
        id: CrystalId,
    },
    /// Octets après le dernier cristal, qui ne forment pas un en-tête.
    TrailingBytes,
}

impl From<IoError> for PackageError {
    fn from(_: IoError) -> Self {
        Self::Io
    }
}

/// Résultat d'une opération sur un fichier `.geode`.
pub type Result<T> = core::result::Result<T, PackageError>;

/// Paquet relu : tout ce qui le compose a été vérifié.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// Enveloppe (octets canoniques validés).
    pub envelope: Vec<u8>,
    /// Fiche encodée, telle que lue (son identifiant est celui de la fiche).
    pub card_bytes: Vec<u8>,
    /// Fiche décodée et validée.
    pub card: Card,
}

/// Enveloppe de G.2 : version, aucune section.
///
/// # Errors
/// Refus de l'écrivain canonique (jamais pour cette valeur).
pub fn empty_envelope() -> core::result::Result<Vec<u8>, CanonError> {
    canon::encode(|w| {
        w.u16(ENVELOPE_VERSION)?;
        w.sections(|_| Ok(()))
    })
}

fn check_envelope(bytes: &[u8]) -> Result<()> {
    canon::decode(bytes, |r| {
        r.version(ENVELOPE_VERSION)?;
        r.sections(|_| Ok(()))
    })
    .map_err(PackageError::Envelope)
}

/// Cristaux distincts de la fiche, par identifiant croissant, avec leur
/// longueur.
#[must_use]
pub fn crystals(card: &Card) -> Vec<(CrystalId, u64)> {
    let mut list: Vec<(CrystalId, u64)> = card.entries.iter().map(|e| (e.id, e.size)).collect();
    list.sort_unstable();
    list.dedup();
    list
}

/// Zéros à ajouter après `offset` octets pour atteindre un multiple de
/// [`BLOCK_SIZE`].
fn padding(offset: u64) -> usize {
    // 4 096 est une puissance de deux : le complément à 2⁶⁴ et le masque
    // donnent le reste à combler, entre 0 et 4 095.
    usize::try_from(offset.wrapping_neg() & BLOCK_MASK).unwrap_or(0)
}

/// Masque des octets à l'intérieur d'un bloc.
const BLOCK_MASK: u64 = 4095;

/// Écrivain qui compte les octets écrits.
struct Counted<'s> {
    sink: &'s mut dyn Sink,
    offset: u64,
}

impl Counted<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self.sink.write(bytes)?;
        self.offset = self.offset.saturating_add(bytes.len() as u64);
        Ok(())
    }

    /// Complète de zéros jusqu'au bloc suivant : un seul morceau d'au plus
    /// un bloc, pris dans un tampon fixe. Un remplissage calculé hors de
    /// cette borne est refusé au lieu d'être écrit (défense en profondeur :
    /// un mutant de `padding` a fait croître l'écrivain jusqu'à 28 Gio, le
    /// 2026-12-11).
    fn align(&mut self) -> Result<()> {
        const ZEROS: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];
        let zeros = ZEROS.get(..padding(self.offset)).ok_or(PackageError::Io)?;
        self.put(zeros)
    }

    fn prefixed(&mut self, bytes: &[u8]) -> Result<()> {
        let len = u32::try_from(bytes.len()).map_err(|_| PackageError::CardTooLong {
            len: bytes.len() as u64,
        })?;
        self.put(&len.to_le_bytes())?;
        self.put(bytes)
    }
}

/// Écrit le fichier `.geode` de `card`, d'enveloppe `envelope`. Le contenu
/// de chaque cristal est demandé à `content(id, émettre)`, qui le passe par
/// morceaux à `émettre` ; il est haché au passage et comparé à la fiche,
/// si bien qu'un fichier modifié entre le calcul de la fiche et l'écriture
/// est refusé. Déterministe : mêmes entrées, mêmes octets.
///
/// # Errors
/// Fiche invalide ([`PackageError::Card`]), enveloppe invalide, refus de
/// `sink` ou de `content`, [`PackageError::LengthMismatch`] ou
/// [`PackageError::Corrupt`] si un contenu n'est pas celui de la fiche.
pub fn write(
    sink: &mut dyn Sink,
    envelope: &[u8],
    card: &Card,
    content: &mut Contents<'_>,
) -> Result<()> {
    let card_bytes = card.encode().map_err(PackageError::Card)?;
    if envelope.is_empty() {
        return Err(PackageError::MissingEnvelope);
    }
    if envelope.len() > MAX_ENVELOPE_LEN {
        return Err(PackageError::EnvelopeTooLong {
            len: envelope.len() as u64,
        });
    }
    check_envelope(envelope)?;
    let mut out = Counted { sink, offset: 0 };
    out.put(&MAGIC)?;
    out.put(&PACKAGE_VERSION.to_le_bytes())?;
    out.prefixed(envelope)?;
    out.prefixed(&card_bytes)?;
    out.align()?;
    for (id, len) in crystals(card) {
        out.put(&id.0)?;
        out.put(&len.to_le_bytes())?;
        out.align()?;
        let mut builder = IdBuilder::new();
        let mut failed: Option<PackageError> = None;
        content(&id, &mut |chunk| {
            if failed.is_some() {
                return Err(PackageError::Io);
            }
            if builder.update(chunk).is_err() {
                failed = Some(PackageError::Corrupt { id });
                return Err(PackageError::Corrupt { id });
            }
            out.put(chunk)
        })?;
        if let Some(error) = failed {
            return Err(error);
        }
        if builder.len() != len {
            return Err(PackageError::LengthMismatch {
                id,
                expected: len,
                found: builder.len(),
            });
        }
        if builder.finish() != id {
            return Err(PackageError::Corrupt { id });
        }
        out.align()?;
    }
    Ok(())
}

/// Lecteur qui compte les octets lus et distingue la fin propre.
struct Input<'s> {
    source: &'s mut dyn Source,
    offset: u64,
}

impl Input<'_> {
    /// Remplit `buf` ; rend le nombre d'octets lus (moins que `buf` à la
    /// fin du fichier seulement).
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0usize;
        while done < buf.len() {
            let rest = buf.get_mut(done..).ok_or(PackageError::Io)?;
            let n = self.source.read(rest)?;
            if n == 0 {
                break;
            }
            if n > rest.len() {
                return Err(PackageError::Io);
            }
            done = done.saturating_add(n);
        }
        self.offset = self.offset.saturating_add(done as u64);
        Ok(done)
    }

    fn exact(&mut self, buf: &mut [u8]) -> Result<()> {
        if self.fill(buf)? == buf.len() {
            Ok(())
        } else {
            Err(PackageError::Truncated)
        }
    }

    fn u32(&mut self) -> Result<u32> {
        let mut b = [0; 4];
        self.exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// Lit `len` octets annoncés, après avoir vérifié `len ≤ max`.
    fn prefixed(&mut self, max: usize, too_long: fn(u64) -> PackageError) -> Result<Vec<u8>> {
        let len = self.u32()?;
        let n = usize::try_from(len).map_err(|_| too_long(u64::from(len)))?;
        if n > max {
            return Err(too_long(u64::from(len)));
        }
        // Lu par blocs : une longueur annoncée sans les octets qui suivent
        // n'alloue que ce qui a été lu.
        let mut out = Vec::new();
        let mut block = [0u8; BLOCK_SIZE];
        let mut left = n;
        while left > 0 {
            let chunk = block
                .get_mut(..left.min(BLOCK_SIZE))
                .ok_or(PackageError::Io)?;
            self.exact(chunk)?;
            out.extend_from_slice(chunk);
            left = left.saturating_sub(chunk.len());
        }
        Ok(out)
    }

    /// Lit le remplissage jusqu'au multiple de 4 096 suivant ; il doit être
    /// nul.
    fn align(&mut self) -> Result<()> {
        let mut pad = [0u8; BLOCK_SIZE];
        let pad = pad
            .get_mut(..padding(self.offset))
            .ok_or(PackageError::Io)?;
        self.exact(pad)?;
        if pad.iter().any(|&b| b != 0) {
            return Err(PackageError::Padding);
        }
        Ok(())
    }

    /// En-tête de cristal, ou `None` à la fin propre du fichier.
    fn header(&mut self) -> Result<Option<(CrystalId, u64)>> {
        let mut h = [0u8; HEADER_LEN];
        match self.fill(&mut h)? {
            0 => Ok(None),
            HEADER_LEN => {
                let (id, len) = h.split_at(32);
                let mut digest = [0u8; 32];
                digest.copy_from_slice(id);
                let mut l = [0u8; 8];
                l.copy_from_slice(len);
                Ok(Some((CrystalId(digest), u64::from_le_bytes(l))))
            }
            _ => Err(PackageError::TrailingBytes),
        }
    }
}

/// Lit et vérifie un fichier `.geode`. Le contenu de chaque cristal est
/// passé par morceaux à `sink(id, morceau)` **avant** d'être vérifié :
/// l'appelant ne doit rien en garder si `read` échoue (l'installation
/// écrit dans un espace provisoire, G.6).
///
/// # Errors
/// Toute variante de [`PackageError`] : la première règle violée, dans
/// l'ordre du fichier.
pub fn read(source: &mut dyn Source, sink: &mut dyn FnMut(&CrystalId, &[u8])) -> Result<Package> {
    let mut input = Input { source, offset: 0 };
    let mut head = [0u8; 8];
    input.exact(&mut head)?;
    let (magic, version) = head.split_at(6);
    if magic != MAGIC {
        return Err(PackageError::Magic);
    }
    let version = u16::from_le_bytes([
        version.first().copied().unwrap_or(0),
        version.get(1).copied().unwrap_or(0),
    ]);
    if version != PACKAGE_VERSION {
        return Err(PackageError::UnsupportedVersion { found: version });
    }
    let envelope = input.prefixed(MAX_ENVELOPE_LEN, |len| PackageError::EnvelopeTooLong {
        len,
    })?;
    if envelope.is_empty() {
        return Err(PackageError::MissingEnvelope);
    }
    check_envelope(&envelope)?;
    let card_bytes = input.prefixed(MAX_CARD_LEN, |len| PackageError::CardTooLong { len })?;
    let card = Card::decode(&card_bytes).map_err(PackageError::Card)?;
    input.align()?;
    let expected = crystals(&card);
    let mut previous: Option<CrystalId> = None;
    for &(id, len) in &expected {
        let Some((found, found_len)) = input.header()? else {
            return Err(PackageError::MissingCrystal { id });
        };
        if Some(found) == previous {
            return Err(PackageError::DuplicateCrystal { id: found });
        }
        if found > id {
            return Err(PackageError::MissingCrystal { id });
        }
        if found < id {
            return Err(PackageError::UnexpectedCrystal { id: found });
        }
        if found_len != len {
            return Err(PackageError::LengthMismatch {
                id,
                expected: len,
                found: found_len,
            });
        }
        input.align()?;
        let mut builder = IdBuilder::new();
        let mut block = [0u8; BLOCK_SIZE];
        let mut left = len;
        while left > 0 {
            let n = usize::try_from(left.min(4096)).unwrap_or(BLOCK_SIZE);
            let chunk = block.get_mut(..n).ok_or(PackageError::Io)?;
            input.exact(chunk)?;
            builder
                .update(chunk)
                .map_err(|_| PackageError::Corrupt { id })?;
            sink(&id, chunk);
            left = left.saturating_sub(n as u64);
        }
        if builder.finish() != id {
            return Err(PackageError::Corrupt { id });
        }
        input.align()?;
        previous = Some(id);
    }
    match input.header()? {
        None => Ok(Package {
            envelope,
            card_bytes,
            card,
        }),
        Some((found, _)) if Some(found) == previous => {
            Err(PackageError::DuplicateCrystal { id: found })
        }
        Some((found, _)) => Err(PackageError::UnexpectedCrystal { id: found }),
    }
}

/// Lit un fichier `.geode` entier en mémoire et le vérifie, sans garder
/// les contenus.
///
/// # Errors
/// Ceux de [`read`].
pub fn verify(bytes: &[u8]) -> Result<Package> {
    let mut source = bytes;
    read(&mut source, &mut |_, _| {})
}

/// Écrit un fichier `.geode` en mémoire, les contenus venant de
/// `contents` (identifiant, octets).
///
/// # Errors
/// Ceux de [`write()`] ; [`PackageError::MissingCrystal`] si un cristal de
/// la fiche manque à `contents`.
pub fn write_to_vec(
    envelope: &[u8],
    card: &Card,
    contents: &[(CrystalId, &[u8])],
) -> Result<Vec<u8>> {
    let mut out = vec![];
    write(&mut out, envelope, card, &mut |id, emit| {
        let (_, bytes) = contents
            .iter()
            .find(|(known, _)| known == id)
            .ok_or(PackageError::MissingCrystal { id: *id })?;
        emit(bytes)
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests;
