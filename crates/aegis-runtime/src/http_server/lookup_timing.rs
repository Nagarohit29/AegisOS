//! Numeric diagnostics only. Keep the original single output write under
//! the guard. Its duration is available to the next owner, never this one.
use super::LookupState;
use std::io::Write;
use std::time::Instant;
use tokio::sync::OwnedMutexGuard;

pub(super) struct Release {
    at: Instant,
    held: u128,
    output: u128,
}

pub(super) struct Timing {
    queued: Instant,
    acquired: Instant,
    previous: LookupState,
}

impl Timing {
    pub(super) fn acquire(queued: Instant, slot: &mut LookupState) -> Self {
        // Invalidate the marker even if this task later expires without
        // authenticating. Never bridge a cancelled or unmeasured owner.
        Self {
            queued,
            acquired: Instant::now(),
            previous: slot.take(),
        }
    }

    pub(super) fn finish(
        self,
        mut slot: OwnedMutexGuard<LookupState>,
        submitted: Instant,
        started: Instant,
        mut out: impl Write,
    ) {
        let auth = started.elapsed().as_micros();
        // Cumulative microseconds preserve the previous split's exact sum.
        let wait = started.saturating_duration_since(self.queued).as_micros();
        let slot_wait = self
            .acquired
            .saturating_duration_since(self.queued)
            .as_micros();
        let submit = submitted.saturating_duration_since(self.queued).as_micros();
        let (valid, held, output, gap) = match self.previous {
            Some(last) => (
                1,
                last.held,
                last.output,
                self.acquired.saturating_duration_since(last.at).as_micros(),
            ),
            None => (0, 0, 0, 0),
        };
        let emitting = Instant::now();
        let written = writeln!(
            out,
            "soak_lookup_us={wait} {auth}\nsoak_lookup_split_us={slot_wait} {} {}\nsoak_lookup_guard_us={valid} {held} {output} {gap}",
            submit.saturating_sub(slot_wait),
            wait.saturating_sub(submit),
        );
        if written.is_ok() {
            let at = Instant::now();
            *slot = Some(Release {
                at,
                held: at.saturating_duration_since(self.acquired).as_micros(),
                output: at.saturating_duration_since(emitting).as_micros(),
            });
        }
        drop(slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    struct PausedOutput {
        entered: Option<mpsc::Sender<Instant>>,
        resume: mpsc::Receiver<()>,
    }

    impl Write for PausedOutput {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Some(entered) = self.entered.take() {
                entered.send(Instant::now()).unwrap();
                self.resume.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn slow_output_is_included_in_the_preceding_hold() {
        let lookup = Arc::new(tokio::sync::Mutex::new(None));
        let mut slot = lookup.clone().try_lock_owned().unwrap();
        let (entered, paused) = mpsc::channel();
        let (resume, waiting) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let timing = Timing::acquire(Instant::now(), &mut slot);
            timing.finish(
                slot,
                Instant::now(),
                Instant::now(),
                PausedOutput {
                    entered: Some(entered),
                    resume: waiting,
                },
            );
        });
        let queued = paused.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(lookup.try_lock().is_err());
        std::thread::sleep(Duration::from_millis(25));
        let blocked = queued.elapsed().as_micros();
        resume.send(()).unwrap();
        worker.join().unwrap();

        let mut next = lookup.try_lock_owned().unwrap();
        let timing = Timing::acquire(queued, &mut next);
        let previous = timing.previous.as_ref().unwrap();
        assert!(previous.held >= previous.output && previous.output >= blocked);
        let expected = format!(
            "soak_lookup_guard_us=1 {} {} ",
            previous.held, previous.output
        );
        let mut records = Vec::new();
        timing.finish(next, Instant::now(), Instant::now(), &mut records);
        assert!(String::from_utf8(records).unwrap().contains(&expected));
    }

    #[test]
    fn unreported_owner_breaks_the_timing_chain() {
        let lookup = Arc::new(tokio::sync::Mutex::new(None));
        let mut first = lookup.clone().try_lock_owned().unwrap();
        let timing = Timing::acquire(Instant::now(), &mut first);
        timing.finish(first, Instant::now(), Instant::now(), io::sink());
        let mut expired = lookup.clone().try_lock_owned().unwrap();
        assert!(
            Timing::acquire(Instant::now(), &mut expired)
                .previous
                .is_some()
        );
        drop(expired);
        let mut next = lookup.try_lock_owned().unwrap();
        assert!(
            Timing::acquire(Instant::now(), &mut next)
                .previous
                .is_none()
        );
    }
}
