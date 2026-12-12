//! Refus typés de la confiance : chaque attaque a son erreur exacte.

use geode_format::canon::CanonError;
use geode_format::card::CardError;

/// Rôle d'une métadonnée (D17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleKind {
    /// `root` : les clés et seuils de tous les rôles.
    Root,
    /// `targets` : délégations aux éditeurs et fiches retirées.
    Targets,
    /// `snapshot` : version et empreinte de chaque `targets`.
    Snapshot,
    /// `timestamp` : version et empreinte de `snapshot`.
    Timestamp,
    /// `publisher/<nom>` : les fiches d'un éditeur.
    Publisher,
}

/// Liste bornée et triée d'une métadonnée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    /// Signatures d'une métadonnée.
    Signatures,
    /// Clés d'un rôle.
    RoleKeys,
    /// Délégations de `targets`.
    Delegations,
    /// Préfixes d'une délégation.
    Prefixes,
    /// Fiches d'un éditeur.
    Cards,
    /// Fiches retirées.
    Withdrawn,
    /// Métadonnées d'éditeurs dans `snapshot`.
    Publishers,
}

/// Refus de la confiance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Encodage canonique refusé.
    Canon(CanonError),
    /// Schéma de clé inconnu.
    UnsupportedScheme {
        /// Valeur lue.
        found: u8,
    },
    /// Clé publique Ed25519 qui n'est pas un point valide, ou d'ordre
    /// faible.
    InvalidKey,
    /// Moitié post-quantique d'une signature de mauvaise longueur pour sa
    /// clé (absente pour une clé hybride, présente pour une clé
    /// provisoire).
    SignatureLength {
        /// Longueur lue.
        found: u64,
    },
    /// Liste plus longue que sa borne.
    TooMany {
        /// Liste concernée.
        list: List,
        /// Nombre annoncé.
        found: u64,
    },
    /// Liste vide alors qu'elle ne peut pas l'être.
    Empty {
        /// Liste concernée.
        list: List,
    },
    /// Liste qui n'est pas strictement croissante (doublon ou désordre) :
    /// une seule forme par valeur, et une clé ne compte qu'une fois.
    NotSorted {
        /// Liste concernée.
        list: List,
    },
    /// Seuil nul ou supérieur au nombre de clés du rôle.
    BadThreshold,
    /// Une même clé (ou une moitié de clé) sert à deux rôles, deux
    /// délégations, ou deux fois dans un rôle (D17).
    KeyReused,
    /// Métadonnée en ligne émise plus de `MAX_CLOCK_SKEW` après l'heure de
    /// base : clés en ligne volées, ou horloge locale en retard (Q9).
    IssuedInFuture {
        /// Rôle concerné.
        role: RoleKind,
    },
    /// Mise à jour en ligne sans horloge (`now == 0`) : sans heure, le gel
    /// serait sans fin ; seul le mode hors ligne explicite est admis (D21,
    /// D22).
    NoClock,
    /// Nom, préfixe, identifiant ou nom affiché hors de sa grammaire.
    InvalidName,
    /// Deux délégations dont un préfixe couvre l'autre : un identifiant
    /// n'appartient qu'à un éditeur.
    PrefixOverlap,
    /// Métadonnée d'un autre rôle que celui attendu.
    WrongRole {
        /// Rôle attendu.
        expected: RoleKind,
        /// Rôle lu.
        found: RoleKind,
    },
    /// Version nulle, longueur nulle ou hors borne, ou date d'émission
    /// après l'expiration.
    InvalidField,
    /// Moins de signatures valides que le seuil du rôle.
    Threshold {
        /// Rôle dont le seuil n'est pas atteint.
        role: RoleKind,
        /// Signatures valides de clés du rôle, comptées une fois.
        valid: u8,
        /// Seuil.
        needed: u8,
    },
    /// `root` suivante qui n'a pas le numéro N + 1.
    RootVersion {
        /// Version attendue.
        expected: u64,
        /// Version lue.
        found: u64,
    },
    /// Version inférieure à celle déjà retenue (retour arrière).
    Rollback {
        /// Rôle concerné.
        role: RoleKind,
        /// Version retenue.
        trusted: u64,
        /// Version offerte.
        offered: u64,
    },
    /// Métadonnée expirée à l'heure de référence (gel).
    Expired {
        /// Rôle expiré.
        role: RoleKind,
    },
    /// Version différente de celle que désigne la métadonnée parente
    /// (mélange d'instantanés).
    VersionMismatch {
        /// Rôle concerné.
        role: RoleKind,
        /// Version désignée.
        expected: u64,
        /// Version lue.
        found: u64,
    },
    /// Longueur différente de celle que désigne la métadonnée parente.
    LengthMismatch {
        /// Rôle concerné (`Publisher` aussi pour une fiche).
        role: RoleKind,
    },
    /// Empreinte différente de celle que désigne la métadonnée parente.
    HashMismatch {
        /// Rôle concerné (`Publisher` aussi pour une fiche).
        role: RoleKind,
    },
    /// Le transport a rendu plus que la borne de la demande (données sans
    /// fin) : coupé.
    TooLarge {
        /// Rôle demandé.
        role: RoleKind,
        /// Borne de la demande.
        max: u64,
    },
    /// Métadonnée absente du dépôt.
    Missing {
        /// Rôle absent.
        role: RoleKind,
    },
    /// Le transport a échoué.
    Transport {
        /// Rôle demandé.
        role: RoleKind,
    },
    /// Métadonnée d'éditeur absente de `snapshot`, ou retirée d'un
    /// `snapshot` à l'autre.
    NotInSnapshot,
    /// Métadonnée d'éditeur dont le nom n'est pas celui de la délégation.
    NameMismatch,
    /// Aucun éditeur n'est délégué pour cet identifiant.
    NotDelegated,
    /// Fiche hors des préfixes délégués à son éditeur.
    OutsideDelegation,
    /// Identifiant absent des fiches de son éditeur.
    UnknownApp,
    /// Identifiant épinglé à un autre dépôt (D27).
    PinnedRepository,
    /// Identifiant épinglé à un autre éditeur (D27).
    PinnedPublisher,
    /// Époque de délégation inférieure à celle de l'installation (D21).
    EpochRollback {
        /// Époque installée.
        installed: u64,
        /// Époque offerte.
        offered: u64,
    },
    /// Numéro de publication inférieur ou égal à celui installé, dans la
    /// même époque (D21).
    ReleaseRollback {
        /// Numéro installé.
        installed: u64,
        /// Numéro offert.
        offered: u64,
    },
    /// Fiche refusée par son décodage.
    Card(CardError),
    /// Fiche dont l'identifiant, le numéro ou l'éditeur n'est pas celui
    /// que signe l'éditeur.
    CardMismatch,
}

impl From<CanonError> for Error {
    fn from(error: CanonError) -> Self {
        Self::Canon(error)
    }
}
