//! The time limits of a command that runs a local job (frankengit-lv8ri).
//!
//! Such a command has two limits. The job has its own one, chosen with an
//! option of the command. The whole command has another one, which also covers
//! opening the repository, reading the source, saving the result and closing.
//!
//! The limit of the whole command used to be 300 s like that of every other
//! command, so a job was killed after five minutes although its own limit
//! allowed an hour. Now it follows from the job's limit, unless the operator
//! chose one with `fg --timeout-secs <seconds> <command>`: that one always
//! wins, also when it is shorter than the job's limit.

use crate::decimal_seconds;
use fgit_node::{GitDaemonSessionTimeout, NodeRequestContext, OneNode};
use std::time::{Duration, Instant};

/// What the whole command may take beyond its job's own limit. It equals the
/// limit of a command without a job, so no command got less time than before.
pub const ROOM_AROUND_JOB: Duration = GitDaemonSessionTimeout::DEFAULT.duration();

/// The two limits of one running command, and when each of them began to count.
#[derive(Clone, Copy, Debug)]
pub struct JobTime {
    /// What the job's own limit covers, such as `workflow run`.
    job: &'static str,
    /// How an operator chooses the job's own limit.
    option: &'static str,
    own: Duration,
    /// The global `--timeout-secs`, only when the operator gave it.
    selected: Option<Duration>,
    command_began: Instant,
    job_began: Instant,
}

/// Which limit a [`ReachedLimit`] names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitKind {
    /// The limit of the whole command.
    Command,
    /// The job's own limit.
    Job,
}

/// A limit that ended a job, and what an operator can do about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReachedLimit {
    pub kind: LimitKind,
    pub limit: Duration,
    pub message: String,
}

impl JobTime {
    /// Starts the clock of the whole command and mints the context it runs
    /// under. `own` is the limit that the job itself gets.
    #[must_use]
    pub fn start(
        node: &OneNode,
        job: &'static str,
        option: &'static str,
        own: Duration,
    ) -> (Self, NodeRequestContext) {
        let time = Self::new(job, option, own, crate::command_timeout_override_duration());
        let limit = GitDaemonSessionTimeout::try_new(time.command_limit())
            .unwrap_or(GitDaemonSessionTimeout::DEFAULT);
        (time, node.command_request_context(Some(limit)))
    }

    fn new(
        job: &'static str,
        option: &'static str,
        own: Duration,
        selected: Option<Duration>,
    ) -> Self {
        let now = Instant::now();
        Self {
            job,
            option,
            own,
            selected,
            command_began: now,
            job_began: now,
        }
    }

    /// The limit of the whole command.
    #[must_use]
    pub fn command_limit(&self) -> Duration {
        self.selected
            .unwrap_or_else(|| self.own.saturating_add(ROOM_AROUND_JOB))
    }

    /// Starts the clock of the job itself anew. Call it right before the job
    /// when something else, such as a reservation, comes before it.
    pub fn job_starts(&mut self) {
        self.job_began = Instant::now();
    }

    /// The limit that has run out by now, if any. Ask only about a job that did
    /// not end by itself: a limit can also run out while a result is reported.
    #[must_use]
    pub fn reached(&self) -> Option<ReachedLimit> {
        let mut reached =
            self.reached_after(self.command_began.elapsed(), self.job_began.elapsed())?;
        reached.message = crate::program_name::format_usage(&reached.message);
        Some(reached)
    }

    /// Adds the limit that ended a job to the error the job ended with.
    #[must_use]
    pub fn explain(&self, error: String) -> String {
        match self.reached() {
            Some(reached) => format!("{error}; {}", reached.message),
            None => error,
        }
    }

    fn reached_after(&self, command: Duration, job: Duration) -> Option<ReachedLimit> {
        let own = decimal_seconds(self.own);
        let whole = self.command_limit();
        let seconds = decimal_seconds(whole);
        if command >= whole {
            let message = if self.selected.is_none() {
                format!(
                    "the whole command reached its time limit of {seconds} s: the limit of {own} s \
                     for the {} ({}) and {} s for the work around it. Choose a longer one with \
                     `fg --timeout-secs <seconds>` before the command name",
                    self.job,
                    self.option,
                    decimal_seconds(ROOM_AROUND_JOB),
                )
            } else if whole < self.own {
                format!(
                    "the whole command reached its time limit of {seconds} s, chosen with \
                     `fg --timeout-secs {seconds}` before the command name. The longer limit of \
                     {own} s for the {} ({}) cannot extend it: choose a longer one there, or \
                     leave the global option out",
                    self.job, self.option,
                )
            } else {
                format!(
                    "the whole command reached its time limit of {seconds} s, chosen with \
                     `fg --timeout-secs {seconds}` before the command name: choose a longer one \
                     there, or leave the global option out"
                )
            };
            return Some(ReachedLimit {
                kind: LimitKind::Command,
                limit: whole,
                message,
            });
        }
        (job >= self.own).then(|| ReachedLimit {
            kind: LimitKind::Job,
            limit: self.own,
            message: format!(
                "the {} reached its time limit of {own} s: choose a longer one with {} \
                 (at most 3600)",
                self.job, self.option,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn time(own: u64, selected: Option<Duration>) -> JobTime {
        JobTime::new("workflow run", "--limit", secs(own), selected)
    }

    #[test]
    fn a_job_gets_its_whole_limit_and_time_for_the_work_around_it() {
        // Below and above the 300 s that every other command gets.
        for own in [1, 60, 299, 300, 301, 600, 1800, 3600] {
            let limit = time(own, None).command_limit();
            assert_eq!(limit, secs(own + 300), "{own}");
            assert!(limit > GitDaemonSessionTimeout::DEFAULT.duration(), "{own}");
        }
    }

    #[test]
    fn a_global_limit_wins_whether_it_is_shorter_or_longer() {
        for (own, selected) in [(1800, 2), (60, 300), (600, 600), (60, 7200)] {
            assert_eq!(
                time(own, Some(secs(selected))).command_limit(),
                secs(selected)
            );
        }
        let fraction = Duration::from_millis(500);
        assert_eq!(time(60, Some(fraction)).command_limit(), fraction);
    }

    #[test]
    fn the_largest_values_do_not_overflow() {
        let longest = JobTime::new("job", "--limit", Duration::MAX, None);
        assert_eq!(longest.command_limit(), Duration::MAX);
        assert_eq!(
            time(3600, Some(Duration::MAX)).command_limit(),
            Duration::MAX
        );
        assert_eq!(longest.reached_after(secs(1), secs(1)), None);
    }

    #[test]
    fn nothing_is_blamed_on_a_limit_that_has_not_run_out() {
        let almost = secs(60).checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(time(60, None).reached_after(secs(61), almost), None);
        let almost = secs(5).checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(time(60, Some(secs(5))).reached_after(almost, almost), None);
        // The clocks have only just begun.
        assert_eq!(time(60, None).reached(), None);
        assert_eq!(time(60, None).explain("exit 1".into()), "exit 1");
    }

    #[test]
    fn the_limit_that_ran_out_is_named_with_its_value_and_its_option() {
        let reached = time(60, None).reached_after(secs(61), secs(60)).unwrap();
        assert_eq!((reached.kind, reached.limit), (LimitKind::Job, secs(60)));
        assert_eq!(
            reached.message,
            "the workflow run reached its time limit of 60 s: choose a longer one with --limit \
             (at most 3600)"
        );

        let reached = time(60, None).reached_after(secs(360), secs(59)).unwrap();
        assert_eq!(
            (reached.kind, reached.limit),
            (LimitKind::Command, secs(360))
        );
        for part in [
            "limit of 360 s",
            "60 s for the workflow run (--limit)",
            "300 s for the work around it",
            "`fg --timeout-secs <seconds>` before the command name",
        ] {
            assert!(reached.message.contains(part), "{part}: {reached:?}");
        }
    }

    #[test]
    fn a_global_limit_is_named_as_the_operator_wrote_it() {
        let half = Duration::from_millis(500);
        let reached = time(1800, Some(half)).reached_after(half, half).unwrap();
        assert_eq!((reached.kind, reached.limit), (LimitKind::Command, half));
        for part in [
            "limit of 0.5 s",
            "`fg --timeout-secs 0.5` before the command name",
            "1800 s for the workflow run (--limit) cannot extend it",
        ] {
            assert!(reached.message.contains(part), "{part}: {reached:?}");
        }
        // Both ran out: the longer limit of the job is not the reason.
        let reached = time(60, Some(secs(90)))
            .reached_after(secs(90), secs(89))
            .unwrap();
        assert_eq!(reached.kind, LimitKind::Command);
        assert!(!reached.message.contains("cannot extend"), "{reached:?}");
    }

    #[test]
    fn preparation_does_not_count_against_the_job() {
        let mut time = time(1, None);
        time.command_began = Instant::now().checked_sub(secs(2)).unwrap();
        time.job_began = time.command_began;
        assert_eq!(time.reached().unwrap().kind, LimitKind::Job);
        time.job_starts();
        assert_eq!(time.reached(), None);
    }
}
