//! Hachage des feuilles en parallèle, par un exécuteur fourni par
//! l'appelant (la bibliothèque reste `no_std` : elle ne crée aucun fil).
//!
//! Le contenu est coupé en tranches contiguës de blocs entiers,
//! [`TASKS_PER_WORKER`] par fil annoncé (une seule sur un fil), au plus
//! une par bloc ; chaque tâche écrit les empreintes de ses feuilles dans sa propre
//! part du niveau des feuilles (`&mut`, sans partage ni verrou). Les
//! niveaux supérieurs (1/128 du travail) sont hachés ensuite sur le fil de
//! l'appelant. Le résultat est identique à l'octet quel que soit le nombre
//! de fils, et même si l'exécuteur oublie une tâche : toute tâche non
//! exécutée est refaite sur le fil de l'appelant.

use alloc::vec;
use alloc::vec::Vec;

use super::{BLOCK_SIZE, CrystalId, hash_leaf, len_u64, reduce};
use crate::sha256::Digest;

/// Tâches par fil annoncé (au-delà d'un fil) : assez pour qu'un fil
/// rapide prenne plus de travail qu'un fil lent, peu pour que la file
/// reste courte (D41).
pub const TASKS_PER_WORKER: usize = 8;

/// Exécuteur de tâches fourni par l'appelant.
pub trait Executor {
    /// Nombre de tâches qu'il est utile de lancer à la fois (au moins 1 ;
    /// 0 est lu comme 1).
    fn workers(&self) -> usize;

    /// Exécute chaque tâche, en parallèle ou non, et ne rend la main
    /// qu'une fois toutes terminées. Une tâche oubliée est refaite par
    /// l'appelant ; une tâche exécutée deux fois donne le même résultat.
    fn run(&self, tasks: &mut [&mut (dyn FnMut() + Send)]);
}

/// Exécuteur sur le seul fil de l'appelant.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sequential;

impl Executor for Sequential {
    fn workers(&self) -> usize {
        1
    }

    fn run(&self, tasks: &mut [&mut (dyn FnMut() + Send)]) {
        for task in tasks {
            task();
        }
    }
}

/// Exécuteur à fils de la bibliothèque standard, pour les outils de
/// l'hôte : au plus `workers` fils, dans une portée (`std::thread::scope`).
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug)]
pub struct Threads {
    workers: usize,
}

#[cfg(feature = "std")]
impl Threads {
    /// Exécuteur à `workers` fils (au moins 1).
    #[must_use]
    pub fn new(workers: usize) -> Self {
        Self {
            workers: workers.max(1),
        }
    }
}

#[cfg(feature = "std")]
impl Executor for Threads {
    fn workers(&self) -> usize {
        self.workers
    }

    /// Au plus `workers` fils, qui prennent les tâches une à une dans une
    /// file commune : un fil rapide en exécute davantage.
    fn run(&self, tasks: &mut [&mut (dyn FnMut() + Send)]) {
        let threads = self.workers.min(tasks.len());
        let queue = std::sync::Mutex::new(tasks.iter_mut());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    // Un verrou empoisonné (une tâche a paniqué) arrête le
                    // fil ; la portée propage la panique.
                    while let Some(task) = queue.lock().ok().and_then(|mut queue| queue.next()) {
                        task();
                    }
                });
            }
        });
    }
}

/// Part du travail d'une tâche : une tranche de blocs entiers et la part
/// du niveau des feuilles qui lui revient.
struct Job<'a> {
    content: &'a [u8],
    leaves: &'a mut [Digest],
    done: bool,
}

impl Job<'_> {
    fn run(&mut self) {
        for (out, block) in self.leaves.iter_mut().zip(self.content.chunks(BLOCK_SIZE)) {
            *out = hash_leaf(block);
        }
        self.done = true;
    }
}

/// Niveau des feuilles d'un contenu, haché par `executor`.
pub(super) fn leaves(content: &[u8], executor: &dyn Executor) -> Vec<Digest> {
    let blocks = content.len().div_ceil(BLOCK_SIZE);
    let mut leaves = vec![[0; 32]; blocks];
    if blocks == 0 {
        return leaves;
    }
    let parts = match executor.workers() {
        0 | 1 => 1,
        workers => workers.saturating_mul(TASKS_PER_WORKER).min(blocks),
    };
    let per_part = blocks.div_ceil(parts);
    let mut jobs: Vec<Job<'_>> = content
        .chunks(per_part.saturating_mul(BLOCK_SIZE))
        .zip(leaves.chunks_mut(per_part))
        .map(|(content, leaves)| Job {
            content,
            leaves,
            done: false,
        })
        .collect();
    if jobs.len() > 1 {
        let mut closures: Vec<_> = jobs.iter_mut().map(|job| move || job.run()).collect();
        let mut tasks: Vec<&mut (dyn FnMut() + Send)> = closures
            .iter_mut()
            .map(|closure| closure as &mut (dyn FnMut() + Send))
            .collect();
        executor.run(&mut tasks);
    }
    for job in &mut jobs {
        if !job.done {
            job.run();
        }
    }
    drop(jobs);
    leaves
}

/// Racine d'un contenu, ses feuilles hachées par `executor` ; identique à
/// l'octet à [`root`](super::root).
#[must_use]
pub fn root_parallel(content: &[u8], executor: &dyn Executor) -> Digest {
    reduce(leaves(content, executor))
}

impl CrystalId {
    /// Identifiant d'un contenu entier, ses feuilles hachées par
    /// `executor` ; identique à l'octet à [`CrystalId::of`].
    #[must_use]
    pub fn of_parallel(content: &[u8], executor: &dyn Executor) -> Self {
        Self::from_root(len_u64(content), &root_parallel(content, executor))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::merkle::root;
    use core::cell::Cell;

    fn seq(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
    }

    /// Exécuteur fautif : annonce `workers` tâches, n'exécute qu'une tâche
    /// sur deux et la première deux fois.
    struct Faulty {
        workers: usize,
        calls: Cell<usize>,
    }

    impl Executor for Faulty {
        fn workers(&self) -> usize {
            self.workers
        }

        fn run(&self, tasks: &mut [&mut (dyn FnMut() + Send)]) {
            self.calls.set(self.calls.get() + 1);
            for task in tasks.iter_mut().step_by(2) {
                task();
            }
            if let Some(first) = tasks.first_mut() {
                first();
            }
        }
    }

    #[test]
    fn sequential_matches_root() {
        assert_eq!(Sequential.workers(), 1);
        for len in [0, 1, 4096, 4097, 2 * 4096 + 3] {
            let content = seq(len);
            assert_eq!(root_parallel(&content, &Sequential), root(&content));
            assert_eq!(
                CrystalId::of_parallel(&content, &Sequential),
                CrystalId::of(&content)
            );
        }
    }

    #[test]
    fn faulty_executor_cannot_change_the_result() {
        // Sous Miri, qui interprète SHA-256, un contenu plus petit.
        let blocks = if cfg!(miri) { 3 } else { 9 };
        let content = seq(blocks * 4096 + 1);
        for workers in [0, 1, 2, 3, 7, 64] {
            let faulty = Faulty {
                workers,
                calls: Cell::new(0),
            };
            assert_eq!(root_parallel(&content, &faulty), root(&content));
            // L'exécuteur n'est appelé que s'il y a plus d'une tâche.
            assert_eq!(faulty.calls.get(), usize::from(workers > 1));
        }
    }

    #[test]
    fn parts_never_exceed_blocks() {
        // Plus de fils que de blocs : une tâche par bloc au plus.
        let content = seq(3 * 4096);
        let faulty = Faulty {
            workers: 1000,
            calls: Cell::new(0),
        };
        assert_eq!(root_parallel(&content, &faulty), root(&content));
    }

    /// Exécuteur qui note le nombre de tâches reçues et les exécute.
    struct Recording {
        workers: usize,
        tasks: Cell<usize>,
    }

    impl Executor for Recording {
        fn workers(&self) -> usize {
            self.workers
        }

        fn run(&self, tasks: &mut [&mut (dyn FnMut() + Send)]) {
            self.tasks.set(tasks.len());
            Sequential.run(tasks);
        }
    }

    #[test]
    fn several_tasks_per_worker() {
        // Plusieurs tâches par fil : un fil rapide en prend davantage
        // qu'un fil lent (cœurs hétérogènes), au lieu d'attendre le plus
        // lent sur une part égale ; jamais plus d'une tâche par bloc.
        // Sous Miri, qui interprète SHA-256, un contenu plus petit.
        let (blocks, cases) = if cfg!(miri) {
            (6, [(2, 6), (3, 6), (64, 6)])
        } else {
            (
                48,
                [
                    (2, 2 * TASKS_PER_WORKER),
                    (3, 3 * TASKS_PER_WORKER),
                    (64, 48),
                ],
            )
        };
        let content = seq(blocks * 4096);
        for (workers, expected) in cases {
            let recording = Recording {
                workers,
                tasks: Cell::new(0),
            };
            assert_eq!(root_parallel(&content, &recording), root(&content));
            assert_eq!(recording.tasks.get(), expected, "{workers} fils");
        }
    }

    /// `executor` exécute chacune de `n` tâches exactement une fois.
    fn runs_every_task_once(executor: &dyn Executor, n: usize) {
        let mut counts = vec![0u8; n];
        let mut closures: Vec<_> = counts.iter_mut().map(|c| move || *c += 1).collect();
        let mut tasks: Vec<&mut (dyn FnMut() + Send)> = closures
            .iter_mut()
            .map(|c| c as &mut (dyn FnMut() + Send))
            .collect();
        executor.run(&mut tasks);
        drop(tasks);
        drop(closures);
        assert_eq!(counts, vec![1; n]);
    }

    #[test]
    fn sequential_runs_every_task_once() {
        runs_every_task_once(&Sequential, 5);
    }

    #[cfg(feature = "std")]
    #[test]
    fn threads_run_every_task_once() {
        assert_eq!(Threads::new(0).workers(), 1);
        assert_eq!(Threads::new(5).workers(), 5);
        for (workers, n) in [(5, 5), (3, 11), (8, 2), (1, 4)] {
            runs_every_task_once(&Threads::new(workers), n);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn threads_never_run_more_than_workers_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (active, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut closures: Vec<_> = (0..12)
            .map(|_| {
                || {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    for _ in 0..50 {
                        std::thread::yield_now();
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            })
            .collect();
        let mut tasks: Vec<&mut (dyn FnMut() + Send)> = closures
            .iter_mut()
            .map(|c| c as &mut (dyn FnMut() + Send))
            .collect();
        Threads::new(3).run(&mut tasks);
        let peak = peak.load(Ordering::SeqCst);
        assert!((1..=3).contains(&peak), "{peak} tâches à la fois");
    }

    #[cfg(feature = "std")]
    #[test]
    fn threads_match_root() {
        let blocks = if cfg!(miri) { 2 } else { 17 };
        let content = seq(blocks * 4096 + 9);
        for workers in [0, 1, 2, 4, 16, 64] {
            assert_eq!(
                root_parallel(&content, &Threads::new(workers)),
                root(&content)
            );
        }
    }
}
