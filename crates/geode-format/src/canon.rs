//! Encodage binaire canonique (D3) : une seule suite d'octets par valeur.
//!
//! - Entiers petit-boutistes de taille fixe (`u8`, `u16`, `u32`, `u64`).
//! - Octets et chaînes préfixés d'un `u32` de longueur ; chaînes UTF-8
//!   validées (ni séquence surlongue, ni demi-code de substitution, ni
//!   point au-delà de U+10FFFF).
//! - Un enregistrement est une suite de champs dans un ordre fixé par le
//!   schéma, éventuellement suivie d'une **liste de sections** qui va
//!   jusqu'à sa fin : chaque section est une étiquette `u16`, une longueur
//!   `u32` et sa charge, elle-même un enregistrement. Les étiquettes sont
//!   **strictement croissantes** (ni doublon, ni désordre).
//! - Toute section que le schéma ne demande pas est **refusée**
//!   ([`CanonError::UnknownSection`]), quelle que soit son étiquette : rien
//!   n'est jamais ignoré, une valeur n'a donc qu'un encodage accepté
//!   (corrigé après la relecture de G.1, constat I-1). L'évolution d'un
//!   schéma passe par un numéro de version lu en tête
//!   ([`Reader::version`]) : un lecteur refuse fermement une version qu'il
//!   ne connaît pas.
//! - Aucun octet après le dernier champ d'un enregistrement sans sections.
//!
//! Le lecteur ne copie rien : il rend des tranches de l'entrée, après
//! avoir vérifié chaque longueur annoncée contre ce qui reste. Il
//! n'alloue donc jamais, et son travail est linéaire en la taille de
//! l'entrée. Ce qu'un schéma copie ensuite (`to_vec`) l'est après ces
//! vérifications.
//!
//! Un lecteur qui a refusé une lecture reste en échec : toute lecture
//! suivante et sa fin rendent le premier refus, même si le schéma l'a
//! avalé (`let _ =`, `.ok()`) ; aucune fin réussie n'est possible sur des
//! octets non validés (constat M-1).
//!
//! Le schéma décide si une section facultative vide et une section absente
//! sont deux valeurs distinctes ; l'encodage, lui, les distingue toujours.
//! Un schéma qui les confondrait perdrait l'injectivité : les schémas de
//! Géode lisent une section facultative en `Option`.

mod writer;

pub use writer::{SectionsWriter, Writer, encode};

/// Refus d'un encodage ou d'un décodage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonError {
    /// L'entrée finit avant la fin d'une valeur, ou annonce une longueur
    /// au-delà de ce qui reste.
    Truncated {
        /// Octets exigés.
        needed: u64,
        /// Octets restants.
        remaining: u64,
    },
    /// Des octets suivent le dernier champ d'un enregistrement.
    TrailingBytes {
        /// Octets en trop.
        remaining: u64,
    },
    /// Chaîne qui n'est pas de l'UTF-8 valide.
    InvalidUtf8 {
        /// Longueur du préfixe valide.
        valid_up_to: u64,
    },
    /// Deux sections portent la même étiquette.
    DuplicateSection {
        /// Étiquette répétée.
        tag: u16,
    },
    /// Une section suit une section d'étiquette plus grande.
    SectionOrder {
        /// Étiquette de la section précédente.
        previous: u16,
        /// Étiquette trouvée ensuite.
        found: u16,
    },
    /// Section que le schéma ne connaît pas (jamais ignorée).
    UnknownSection {
        /// Étiquette inconnue.
        tag: u16,
    },
    /// Version de schéma que ce lecteur ne connaît pas.
    UnsupportedVersion {
        /// Version lue.
        found: u16,
        /// Seule version connue.
        supported: u16,
    },
    /// Section exigée par le schéma, absente.
    MissingSection {
        /// Étiquette attendue.
        tag: u16,
    },
    /// Le schéma demande les sections hors de l'ordre croissant (erreur
    /// de programmation, jamais due à l'entrée).
    RequestOrder {
        /// Dernière étiquette demandée.
        previous: u16,
        /// Étiquette demandée ensuite.
        requested: u16,
    },
    /// Valeur trop longue pour son préfixe `u32` (à l'écriture).
    TooLong {
        /// Longueur de la valeur.
        len: u64,
    },
    /// Champ écrit après la liste de sections d'un enregistrement (erreur
    /// de programmation, à l'écriture).
    FieldAfterSections,
}

/// Résultat d'une opération de l'encodage canonique.
pub type Result<T> = core::result::Result<T, CanonError>;

/// Longueur en `u64` (sans perte sur les cibles de Silex).
fn len_u64(len: usize) -> u64 {
    len as u64
}

/// Lecteur des champs d'un enregistrement.
#[derive(Debug)]
pub struct Reader<'a> {
    /// Octets non encore lus.
    rest: &'a [u8],
    /// Premier refus : une fois posé, toute lecture et la fin le rendent.
    failed: Option<CanonError>,
}

impl<'a> Reader<'a> {
    /// Lecteur de `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            failed: None,
        }
    }

    /// Exécute `op` si aucun refus n'a eu lieu, et retient son refus.
    fn guarded<T>(&mut self, op: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = op(self);
        if let Err(error) = result {
            self.failed = Some(error);
        }
        result
    }

    /// Prend les `n` octets suivants, après avoir vérifié qu'ils existent.
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let truncated = CanonError::Truncated {
            needed: len_u64(n),
            remaining: len_u64(self.rest.len()),
        };
        let (taken, rest) = self.rest.split_at_checked(n).ok_or(truncated)?;
        self.rest = rest;
        Ok(taken)
    }

    /// Prend `N` octets fixes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Prend une valeur préfixée d'un `u32` de longueur.
    fn prefixed(&mut self) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.array()?);
        let truncated = CanonError::Truncated {
            needed: u64::from(len),
            remaining: len_u64(self.rest.len()),
        };
        self.take(usize::try_from(len).map_err(|_| truncated)?)
    }

    /// Lit un `u8`.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], ou le refus précédent.
    pub fn u8(&mut self) -> Result<u8> {
        self.guarded(|r| Ok(u8::from_le_bytes(r.array()?)))
    }

    /// Lit un `u16` petit-boutiste.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], ou le refus précédent.
    pub fn u16(&mut self) -> Result<u16> {
        self.guarded(|r| Ok(u16::from_le_bytes(r.array()?)))
    }

    /// Lit un `u32` petit-boutiste.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], ou le refus précédent.
    pub fn u32(&mut self) -> Result<u32> {
        self.guarded(|r| Ok(u32::from_le_bytes(r.array()?)))
    }

    /// Lit un `u64` petit-boutiste.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], ou le refus précédent.
    pub fn u64(&mut self) -> Result<u64> {
        self.guarded(|r| Ok(u64::from_le_bytes(r.array()?)))
    }

    /// Lit un numéro de version `u16` et refuse toute autre version que
    /// `supported` : un lecteur ancien échoue fermé devant une donnée plus
    /// récente, il ne la lit jamais à moitié.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], [`CanonError::UnsupportedVersion`], ou le
    /// refus précédent.
    pub fn version(&mut self, supported: u16) -> Result<()> {
        self.guarded(|r| {
            let found = u16::from_le_bytes(r.array()?);
            if found == supported {
                Ok(())
            } else {
                Err(CanonError::UnsupportedVersion { found, supported })
            }
        })
    }

    /// Lit des octets préfixés d'un `u32` de longueur, sans les copier.
    ///
    /// # Errors
    /// [`CanonError::Truncated`] si la longueur annoncée dépasse ce qui
    /// reste (vérifié avant tout usage de la longueur), ou le refus
    /// précédent.
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        self.guarded(Self::prefixed)
    }

    /// Lit `N` octets de taille fixée par le schéma (empreinte, adresse),
    /// sans préfixe de longueur.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], ou le refus précédent.
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.guarded(Self::array)
    }

    /// Lit une chaîne UTF-8 préfixée d'un `u32` de longueur.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], [`CanonError::InvalidUtf8`], ou le refus
    /// précédent.
    pub fn str(&mut self) -> Result<&'a str> {
        self.guarded(|r| {
            let bytes = r.prefixed()?;
            core::str::from_utf8(bytes).map_err(|error| CanonError::InvalidUtf8 {
                valid_up_to: len_u64(error.valid_up_to()),
            })
        })
    }

    /// Lit le reste de l'enregistrement comme une liste de sections, par
    /// `read`, puis la termine : toute section que `read` n'a pas demandée
    /// est refusée.
    ///
    /// La structure entière de la liste (en-têtes, longueurs, ordre
    /// strictement croissant) est vérifiée avant que `read` ne soit appelé ;
    /// rien n'est consommé si la liste est refusée.
    ///
    /// # Errors
    /// [`CanonError::Truncated`], [`CanonError::DuplicateSection`],
    /// [`CanonError::SectionOrder`], [`CanonError::UnknownSection`], ceux
    /// de `read`, ou le refus précédent.
    pub fn sections<T>(&mut self, read: impl FnOnce(&mut Sections<'a>) -> Result<T>) -> Result<T> {
        self.guarded(|r| {
            let list = r.rest;
            check_structure(list)?;
            let mut sections = Sections {
                cursor: Reader::new(list),
                last_requested: None,
            };
            let value = read(&mut sections)?;
            sections.finish()?;
            r.rest = &[];
            Ok(value)
        })
    }

    /// Termine l'enregistrement.
    ///
    /// # Errors
    /// Le premier refus d'une lecture, même avalé par le schéma ; sinon
    /// [`CanonError::TrailingBytes`] s'il reste des octets.
    pub fn finish(self) -> Result<()> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(CanonError::TrailingBytes {
                remaining: len_u64(self.rest.len()),
            })
        }
    }

    /// Lit l'en-tête de la section suivante et rend son étiquette et sa
    /// charge.
    fn section_header(&mut self) -> Result<(u16, &'a [u8])> {
        self.guarded(|r| {
            let tag = u16::from_le_bytes(r.array()?);
            let payload = r.prefixed()?;
            Ok((tag, payload))
        })
    }
}

/// Vérifie la structure d'une liste de sections : en-têtes entiers,
/// longueurs dans les bornes, étiquettes strictement croissantes. Un
/// passage linéaire, sans allocation.
fn check_structure(list: &[u8]) -> Result<()> {
    let mut reader = Reader::new(list);
    let mut previous: Option<u16> = None;
    while !reader.rest.is_empty() {
        let (tag, _) = reader.section_header()?;
        check_order(previous, tag)?;
        previous = Some(tag);
    }
    Ok(())
}

/// Refuse une étiquette qui ne suit pas strictement la précédente.
fn check_order(previous: Option<u16>, tag: u16) -> Result<()> {
    match previous.map(|previous| (previous, tag.cmp(&previous))) {
        Some((_, core::cmp::Ordering::Equal)) => Err(CanonError::DuplicateSection { tag }),
        Some((previous, core::cmp::Ordering::Less)) => Err(CanonError::SectionOrder {
            previous,
            found: tag,
        }),
        _ => Ok(()),
    }
}

/// Lecteur d'une liste de sections dont la structure est déjà vérifiée.
/// Comme [`Reader`], il reste en échec après un refus.
#[derive(Debug)]
pub struct Sections<'a> {
    /// Sections non encore lues ; porte aussi le premier refus.
    cursor: Reader<'a>,
    /// Dernière étiquette demandée par le schéma.
    last_requested: Option<u16>,
}

impl<'a> Sections<'a> {
    /// Étiquette de la section suivante, sans la consommer.
    fn peek_tag(&self) -> Result<Option<u16>> {
        if self.cursor.rest.is_empty() {
            return Ok(None);
        }
        Reader::new(self.cursor.rest).u16().map(Some)
    }

    /// Lit la section `tag` si elle est présente, par `read` sur sa charge
    /// (qui doit être entièrement lue). Une section d'étiquette plus petite
    /// encore non lue est inconnue du schéma : refusée.
    ///
    /// # Errors
    /// [`CanonError::UnknownSection`], refus de troncature, ceux de `read`,
    /// le refus précédent ; [`CanonError::RequestOrder`] si `tag` n'est pas
    /// plus grand que la dernière étiquette demandée.
    pub fn section<T>(
        &mut self,
        tag: u16,
        read: impl FnOnce(&mut Reader<'a>) -> Result<T>,
    ) -> Result<Option<T>> {
        let last_requested = &mut self.last_requested;
        self.cursor.guarded(|cursor| {
            if let Some(previous) = *last_requested
                && tag <= previous
            {
                return Err(CanonError::RequestOrder {
                    previous,
                    requested: tag,
                });
            }
            *last_requested = Some(tag);
            let next = match cursor.rest.get(..2) {
                Some(&[low, high]) => u16::from_le_bytes([low, high]),
                _ => return Ok(None),
            };
            if next > tag {
                return Ok(None);
            }
            if next < tag {
                return Err(CanonError::UnknownSection { tag: next });
            }
            let (_, payload) = cursor.section_header()?;
            let mut reader = Reader::new(payload);
            let value = read(&mut reader)?;
            reader.finish()?;
            Ok(Some(value))
        })
    }

    /// Comme [`Sections::section`], la section étant exigée.
    ///
    /// # Errors
    /// Ceux de [`Sections::section`] et [`CanonError::MissingSection`].
    pub fn required<T>(
        &mut self,
        tag: u16,
        read: impl FnOnce(&mut Reader<'a>) -> Result<T>,
    ) -> Result<T> {
        let found = self.section(tag, read)?;
        self.cursor
            .guarded(|_| found.ok_or(CanonError::MissingSection { tag }))
    }

    /// Termine la liste : toute section restante est inconnue du schéma.
    /// Appelé par [`Reader::sections`].
    fn finish(&mut self) -> Result<()> {
        if let Some(error) = self.cursor.failed {
            return Err(error);
        }
        match self.peek_tag()? {
            Some(tag) => Err(CanonError::UnknownSection { tag }),
            None => Ok(()),
        }
    }
}

/// Décode un enregistrement entier par `read`, qui doit tout lire. Toute
/// entrée acceptée est exactement l'encodage de la valeur rendue.
///
/// # Errors
/// Ceux de `read` (même avalés par `read`), et
/// [`CanonError::TrailingBytes`].
pub fn decode<'a, T>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> Result<T>,
) -> Result<T> {
    let mut reader = Reader::new(bytes);
    let value = read(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// En-tête de section : étiquette puis longueur.
    fn header(tag: u16, len: u32) -> Vec<u8> {
        let mut out = tag.to_le_bytes().to_vec();
        out.extend_from_slice(&len.to_le_bytes());
        out
    }

    fn section(tag: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = header(tag, u32::try_from(payload.len()).unwrap());
        out.extend_from_slice(payload);
        out
    }

    /// Schéma d'essai : un `u8` puis une liste de sections 2 (exigée,
    /// un `u16`) et 4 (facultative, une chaîne).
    fn read_doc(bytes: &[u8]) -> Result<(u8, u16, Option<&str>)> {
        decode(bytes, |r| {
            let a = r.u8()?;
            let (b, c) = r.sections(|s| {
                let b = s.required(2, |r| r.u16())?;
                let c = s.section(4, |r| r.str())?;
                Ok((b, c))
            })?;
            Ok((a, b, c))
        })
    }

    fn doc(sections: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![7];
        for s in sections {
            out.extend_from_slice(s);
        }
        out
    }

    #[test]
    fn fixed_fields_have_no_prefix() {
        let bytes = encode(|w| {
            w.fixed(&[1, 2, 3])?;
            w.u8(9)
        })
        .unwrap();
        assert_eq!(bytes, [1, 2, 3, 9]);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.fixed::<3>(), Ok([1, 2, 3]));
        assert_eq!(
            r.fixed::<2>(),
            Err(CanonError::Truncated {
                needed: 2,
                remaining: 1
            })
        );
        // Lecteur empoisonné : le refus reste.
        assert_eq!(
            r.u8(),
            Err(CanonError::Truncated {
                needed: 2,
                remaining: 1
            })
        );
        let mut w = Writer::new();
        w.sections(|_| Ok(())).unwrap();
        assert_eq!(w.fixed(&[1]), Err(CanonError::FieldAfterSections));
    }

    #[test]
    fn reads_little_endian_integers() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(0x0302));
        assert_eq!(r.u32(), Ok(0x0706_0504));
        assert_eq!(r.u64(), Ok(0x0f0e_0d0c_0b0a_0908));
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn truncated_integer_is_refused() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(
            r.u32(),
            Err(CanonError::Truncated {
                needed: 4,
                remaining: 3
            })
        );
    }

    #[test]
    fn reads_prefixed_bytes_and_strings() {
        let mut bytes = 3u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice("é".as_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let mut r = Reader::new(&bytes);
        assert_eq!(r.bytes(), Ok(&b"abc"[..]));
        assert_eq!(r.str(), Ok("é"));
        assert_eq!(r.bytes(), Ok(&b""[..]));
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn length_beyond_rest_is_refused() {
        let mut bytes = 4u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        assert_eq!(
            Reader::new(&bytes).bytes(),
            Err(CanonError::Truncated {
                needed: 4,
                remaining: 3
            })
        );
        // Longueur extrême.
        let mut bytes = u32::MAX.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"abcdef");
        assert_eq!(
            Reader::new(&bytes).bytes(),
            Err(CanonError::Truncated {
                needed: u64::from(u32::MAX),
                remaining: 6
            })
        );
    }

    #[test]
    fn invalid_and_overlong_utf8_is_refused() {
        for (bad, valid_up_to) in [
            (&b"a\xff"[..], 1),
            // « / » surlong sur deux octets.
            (&b"\xc0\xaf"[..], 0),
            // NUL surlong sur trois octets.
            (&b"\xe0\x80\x80"[..], 0),
            // Demi-code de substitution U+D800.
            (&b"\xed\xa0\x80"[..], 0),
            // Au-delà de U+10FFFF.
            (&b"\xf4\x90\x80\x80"[..], 0),
            // Séquence coupée.
            (&b"ab\xe2\x82"[..], 2),
        ] {
            let mut bytes = u32::try_from(bad.len()).unwrap().to_le_bytes().to_vec();
            bytes.extend_from_slice(bad);
            assert_eq!(
                Reader::new(&bytes).str(),
                Err(CanonError::InvalidUtf8 { valid_up_to }),
                "{bad:x?}"
            );
        }
    }

    #[test]
    fn trailing_bytes_are_refused() {
        assert_eq!(
            decode(&[1, 2], |r| r.u8()),
            Err(CanonError::TrailingBytes { remaining: 1 })
        );
        // Dans la charge d'une section aussi.
        let bytes = doc(&[section(2, &[1, 0, 9])]);
        assert_eq!(
            read_doc(&bytes),
            Err(CanonError::TrailingBytes { remaining: 1 })
        );
    }

    #[test]
    fn reads_sections_in_order() {
        let mut s4 = 2u32.to_le_bytes().to_vec();
        s4.extend_from_slice(b"hi");
        let bytes = doc(&[section(2, &[0x34, 0x12]), section(4, &s4)]);
        assert_eq!(read_doc(&bytes), Ok((7, 0x1234, Some("hi"))));
        // Section facultative absente.
        let bytes = doc(&[section(2, &[1, 0])]);
        assert_eq!(read_doc(&bytes), Ok((7, 1, None)));
    }

    #[test]
    fn missing_required_section_is_refused() {
        assert_eq!(
            read_doc(&doc(&[])),
            Err(CanonError::MissingSection { tag: 2 })
        );
    }

    #[test]
    fn duplicate_section_is_refused() {
        let bytes = doc(&[section(2, &[1, 0]), section(2, &[1, 0])]);
        assert_eq!(
            read_doc(&bytes),
            Err(CanonError::DuplicateSection { tag: 2 })
        );
    }

    #[test]
    fn disordered_sections_are_refused() {
        let bytes = doc(&[section(4, &0u32.to_le_bytes()), section(2, &[1, 0])]);
        assert_eq!(
            read_doc(&bytes),
            Err(CanonError::SectionOrder {
                previous: 4,
                found: 2
            })
        );
        // Désordre entre deux sections inconnues : la structure est refusée
        // avant même que le schéma ne lise.
        let bytes = doc(&[section(2, &[1, 0]), section(9, &[]), section(7, &[])]);
        assert_eq!(
            read_doc(&bytes),
            Err(CanonError::SectionOrder {
                previous: 9,
                found: 7
            })
        );
    }

    /// I-1 : toute section inconnue est refusée, paire ou impaire, avant,
    /// entre ou après les sections connues, et jusque dans la charge d'une
    /// section connue.
    #[test]
    fn every_unknown_section_is_refused() {
        for (bytes, tag) in [
            (doc(&[section(0, &[]), section(2, &[1, 0])]), 0),
            (doc(&[section(1, b"x"), section(2, &[1, 0])]), 1),
            (doc(&[section(2, &[1, 0]), section(3, b"yy")]), 3),
            (doc(&[section(2, &[1, 0]), section(6, &[])]), 6),
            (
                doc(&[section(2, &[1, 0]), section(u16::MAX, b"z")]),
                u16::MAX,
            ),
            (
                doc(&[
                    section(2, &[1, 0]),
                    section(3, &[]),
                    section(4, &0u32.to_le_bytes()),
                ]),
                3,
            ),
        ] {
            assert_eq!(
                read_doc(&bytes),
                Err(CanonError::UnknownSection { tag }),
                "{bytes:x?}"
            );
        }
        // Dans la charge d'une section connue.
        let inner = [&[1, 0][..], &section(5, b"q")].concat();
        let bytes = doc(&[section(2, &inner)]);
        let result = decode(&bytes, |r| {
            r.u8()?;
            r.sections(|s| s.required(2, |r| r.u16().and_then(|v| r.sections(|_| Ok(v)))))
        });
        assert_eq!(result, Err(CanonError::UnknownSection { tag: 5 }));
    }

    /// I-1 : l'encodage du constat (section 1 avant, 65 535 après) n'est
    /// plus accepté pour la valeur `(7, 0x1234)`.
    #[test]
    fn one_value_has_one_accepted_encoding() {
        let read = |bytes: &[u8]| {
            decode(bytes, |r| {
                let a = r.u8()?;
                let b = r.sections(|s| s.required(2, |r| r.u16()))?;
                Ok((a, b))
            })
        };
        let canonical = [7, 0x02, 0x00, 2, 0, 0, 0, 0x34, 0x12];
        assert_eq!(read(&canonical), Ok((7, 0x1234)));
        let mut padded = vec![7];
        padded.extend_from_slice(&[0x01, 0x00, 3, 0, 0, 0, b'x', b'y', b'z']);
        padded.extend_from_slice(&canonical[1..]);
        padded.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        assert_eq!(read(&padded), Err(CanonError::UnknownSection { tag: 1 }));
    }

    #[test]
    fn version_is_checked_exactly() {
        assert_eq!(decode(&[3, 0], |r| r.version(3)), Ok(()));
        for (bytes, found) in [([2u8, 0], 2), ([4, 0], 4), ([3, 1], 0x0103)] {
            assert_eq!(
                decode(&bytes, |r| r.version(3)),
                Err(CanonError::UnsupportedVersion {
                    found,
                    supported: 3
                })
            );
        }
        assert_eq!(
            decode(&[3], |r| r.version(3)),
            Err(CanonError::Truncated {
                needed: 2,
                remaining: 1
            })
        );
    }

    /// M-1 : un refus avalé par le schéma n'est jamais suivi d'une fin
    /// réussie, quelle que soit l'opération refusée.
    #[test]
    fn reader_stays_failed_after_a_refusal() {
        // Liste de sections refusée puis avalée (le cas du constat) : la
        // fin rend le refus au lieu d'accepter.
        let swallowed = decode(&[7u8, 0xff, 0xff, 0xff], |r| {
            r.u8()?;
            let _ = r.sections(|s| s.required(2, |r| r.u16()));
            Ok(())
        });
        assert_eq!(
            swallowed,
            Err(CanonError::Truncated {
                needed: 4,
                remaining: 1
            })
        );
        // `bytes` refusé puis avalé : même chose, sans dépendre de ce qui
        // a été consommé.
        let partial = decode(&[5, 0, 0, 0, 1, 2], |r| {
            let _ = r.bytes();
            Ok(())
        });
        assert_eq!(
            partial,
            Err(CanonError::Truncated {
                needed: 5,
                remaining: 2
            })
        );
        // Toute lecture suivante rend le premier refus, même si elle aurait
        // réussi seule.
        let mut r = Reader::new(&[2, 0, 0, 0, 0xc0, 0xaf, 1, 2]);
        let refused = CanonError::InvalidUtf8 { valid_up_to: 0 };
        assert_eq!(r.str(), Err(refused));
        assert_eq!(r.u8(), Err(refused));
        assert_eq!(r.u16(), Err(refused));
        assert_eq!(r.u32(), Err(refused));
        assert_eq!(r.u64(), Err(refused));
        assert_eq!(r.version(1), Err(refused));
        assert_eq!(r.bytes(), Err(refused));
        assert_eq!(r.sections(|_| Ok(())), Err(refused));
        assert_eq!(r.finish(), Err(refused));
    }

    /// M-1 dans une liste de sections : une section refusée puis avalée
    /// fait échouer la suite et la fin de la liste.
    #[test]
    fn sections_stay_failed_after_a_refusal() {
        let mut s4 = 2u32.to_le_bytes().to_vec();
        s4.extend_from_slice(&[0xc0, 0xaf]);
        let bytes = doc(&[section(2, &[1, 0]), section(4, &s4)]);
        let refused = CanonError::InvalidUtf8 { valid_up_to: 0 };
        let result = decode(&bytes, |r| {
            r.u8()?;
            r.sections(|s| {
                let _ = s.section(2, |r| r.u8());
                Ok(())
            })
        });
        assert_eq!(result, Err(CanonError::TrailingBytes { remaining: 1 }));
        let result = decode(&bytes, |r| {
            r.u8()?;
            r.sections(|s| {
                s.required(2, |r| r.u16())?;
                let _ = s.section(4, |r| r.str());
                Ok(())
            })
        });
        assert_eq!(result, Err(refused));
        // Une demande hors d'ordre avalée aussi.
        let result = decode(&bytes, |r| {
            r.u8()?;
            r.sections(|s| {
                let _ = s.section(4, |r| r.bytes());
                let _ = s.section(2, |r| r.u16());
                Ok(())
            })
        });
        assert_eq!(result, Err(CanonError::UnknownSection { tag: 2 }));
        // Section exigée absente, avalée.
        let result = decode(&doc(&[]), |r| {
            r.u8()?;
            r.sections(|s| {
                let _ = s.required(2, |r| r.u16());
                s.section(4, |r| r.str()).map(|_| ())
            })
        });
        assert_eq!(result, Err(CanonError::MissingSection { tag: 2 }));
    }

    #[test]
    fn section_length_beyond_rest_is_refused() {
        let mut bytes = doc(&[header(2, 3)]);
        bytes.extend_from_slice(&[1, 0]);
        assert_eq!(
            read_doc(&bytes),
            Err(CanonError::Truncated {
                needed: 3,
                remaining: 2
            })
        );
        // En-tête de section coupé.
        assert_eq!(
            read_doc(&doc(&[vec![2, 0, 0]])),
            Err(CanonError::Truncated {
                needed: 4,
                remaining: 1
            })
        );
    }

    #[test]
    fn sections_must_be_requested_in_increasing_order() {
        let bytes = doc(&[]);
        let result = decode(&bytes, |r| {
            r.u8()?;
            r.sections(|s| {
                s.section(4, |r| r.str())?;
                s.section(2, |r| r.u16())
            })
        });
        assert_eq!(
            result,
            Err(CanonError::RequestOrder {
                previous: 4,
                requested: 2
            })
        );
        // Une même étiquette deux fois aussi.
        let result = decode(&bytes, |r| {
            r.u8()?;
            r.sections(|s| {
                s.section(4, |r| r.str())?;
                s.section(4, |r| r.str())
            })
        });
        assert_eq!(
            result,
            Err(CanonError::RequestOrder {
                previous: 4,
                requested: 4
            })
        );
    }

    /// Travail borné : la plus longue liste de sections tenant dans `n`
    /// octets compte `n / 6` sections ; sa structure est vérifiée en un
    /// passage, puis la première section inconnue arrête tout.
    #[test]
    fn work_is_linear_in_input() {
        let count: u16 = 1000;
        let mut bytes = Vec::new();
        for tag in 0..count {
            bytes.extend_from_slice(&header(tag, 0));
        }
        assert_eq!(
            decode(&bytes, |r| r.sections(|_| Ok(()))),
            Err(CanonError::UnknownSection { tag: 0 })
        );
        let read_all = decode(&bytes, |r| {
            r.sections(|s| {
                for tag in 0..count {
                    s.required(tag, |_| Ok(()))?;
                }
                Ok(())
            })
        });
        assert_eq!(read_all, Ok(()));
        assert_eq!(bytes.len(), 6 * usize::from(count));
    }

    /// Une entrée tronquée à chaque octet est refusée sans panique, sauf à
    /// la frontière d'une section facultative : le reste est alors un
    /// autre enregistrement valide (l'intégrité vient de l'empreinte
    /// signée, jamais du format).
    #[test]
    fn every_truncation_is_refused() {
        let mut s4 = 2u32.to_le_bytes().to_vec();
        s4.extend_from_slice(b"hi");
        let bytes = doc(&[section(2, &[0x34, 0x12]), section(4, &s4)]);
        assert!(read_doc(&bytes).is_ok());
        let boundary = 1 + 6 + 2;
        for cut in 0..bytes.len() {
            let result = read_doc(&bytes[..cut]);
            if cut == boundary {
                assert_eq!(result, Ok((7, 0x1234, None)));
                continue;
            }
            assert!(
                matches!(
                    result,
                    Err(CanonError::Truncated { .. } | CanonError::MissingSection { .. })
                ),
                "coupé à {cut} : {result:?}"
            );
        }
    }
}
