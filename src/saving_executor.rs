use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use libafl::{
    executors::{Executor, ExitKind, HasObservers},
    inputs::{Input, UsesInput},
    observers::{ObserversTuple, UsesObservers},
    state::UsesState,
    Error,
};

/// The simulator writes how each run ended to this file (see FuzzerAPI.h).
pub const FUZZING_OUTCOME_FILE_VAR: &str = "FUZZING_OUTCOME_FILE";

/// A run may end in three ways only: a clean exit, a program the architectural
/// simulator discarded, or a finding with a cause. Discarded programs are
/// counted. Anything else is a simulator error: it is logged, its input is
/// kept, and the experiment report shows the count.
pub struct OutcomeCheck {
    /// Written by the simulator, one per fuzzer process.
    pub outcome_file: PathBuf,
    /// One line per simulator error, shared by all fuzzer processes.
    pub error_log: PathBuf,
    /// Inputs of the runs that ended in a simulator error.
    pub error_dir: PathBuf,
    /// One line per discarded program, shared by all fuzzer processes.
    pub discarded_log: PathBuf,
    pub core: usize,
    /// Name of the fuzzer's start-up placeholder input, which is not checked:
    /// it is not a program the simulator has to accept (in ELF mode it is not an ELF).
    pub exempt: Option<String>,
}

impl OutcomeCheck {
    /// The line the simulator left for the last run, if any.
    fn outcome(&self) -> Option<String> {
        let outcome = fs::read_to_string(&self.outcome_file).ok()?;
        Some(outcome.trim().to_owned())
    }

    /// None if the run ended properly, else what went wrong.
    fn error_of(exit_kind: &ExitKind, outcome: Option<&str>) -> Option<&'static str> {
        match (exit_kind, outcome) {
            (ExitKind::Ok, Some("clean" | "discarded")) => None,
            (ExitKind::Crash, Some(o)) if o.starts_with("finding ") => None,
            (ExitKind::Timeout, _) => Some("timeout"),
            (ExitKind::Ok, None) => Some("exit-without-outcome"),
            (ExitKind::Crash, None) => Some("killed-without-cause"),
            _ => Some("inconsistent"),
        }
    }

    fn record<I: Input>(&self, error: &str, input: &I, counter: usize) {
        let name = format!("{}-{}", self.core, counter);
        let _ = input.to_file(self.error_dir.join(&name));
        let line = format!("{} core={} error={error} input={name}\n", now_secs(), self.core);
        eprint!("[simulator error] {line}");
        append_line(&self.error_log, &line);
    }

    /// The input is not kept: a discard is not an error.
    fn record_discarded(&self) {
        append_line(&self.discarded_log, &format!("{} core={}\n", now_secs(), self.core));
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn append_line(log: &PathBuf, line: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub struct SavingExecutor<E> {
    inner: E,
    save_dir: Option<PathBuf>,
    counter: usize,
    outcome_check: OutcomeCheck,
}

impl<E> SavingExecutor<E> {
    /// Do not check the outcome of runs of this input (the start-up placeholder).
    pub fn exempt_from_outcome_check<I: Input>(&mut self, input: &I) {
        self.outcome_check.exempt = Some(input.generate_name(0));
    }

    pub fn new(inner: E, save_dir: Option<PathBuf>, outcome_check: OutcomeCheck) -> Self {
        Self {
            inner,
            save_dir,
            counter: 0,
            outcome_check,
        }
    }
}

impl<E: fmt::Debug> fmt::Debug for SavingExecutor<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavingExecutor")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<E> UsesState for SavingExecutor<E>
where
    E: UsesState,
{
    type State = E::State;
}

impl<E> UsesObservers for SavingExecutor<E>
where
    E: UsesObservers,
{
    type Observers = E::Observers;
}

impl<E> HasObservers for SavingExecutor<E>
where
    E: HasObservers,
{
    fn observers(&self) -> &Self::Observers {
        self.inner.observers()
    }

    fn observers_mut(&mut self) -> &mut Self::Observers {
        self.inner.observers_mut()
    }
}

impl<E, EM, Z> Executor<EM, Z> for SavingExecutor<E>
where
    E: Executor<EM, Z>,
    EM: UsesState<State = E::State>,
    Z: UsesState<State = E::State>,
    <E::State as UsesInput>::Input: Input,
{
    fn run_target(
        &mut self,
        fuzzer: &mut Z,
        state: &mut Self::State,
        mgr: &mut EM,
        input: &Self::Input,
    ) -> Result<ExitKind, Error> {
        self.counter += 1;
        if let Some(ref dir) = self.save_dir {
            let name = input.generate_name(self.counter - 1);
            let _ = input.to_file(dir.join(name));
        }
        let _ = fs::remove_file(&self.outcome_check.outcome_file);
        let exit_kind = self.inner.run_target(fuzzer, state, mgr, input)?;
        let exempt = self.outcome_check.exempt.as_deref() == Some(input.generate_name(0).as_str());
        if exempt {
            return Ok(exit_kind);
        }
        let outcome = self.outcome_check.outcome();
        if matches!(exit_kind, ExitKind::Ok) && outcome.as_deref() == Some("discarded") {
            self.outcome_check.record_discarded();
        }
        if let Some(error) = OutcomeCheck::error_of(&exit_kind, outcome.as_deref()) {
            self.outcome_check.record(error, input, self.counter);
        }
        Ok(exit_kind)
    }
}
