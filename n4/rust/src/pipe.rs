//! Speed lab 2 (V2): a bounded, ordered "read -> parallel work -> in-order write" pipeline.
//!
//! The calling thread runs `produce` (read the next item) and `consume` (write a finished item,
//! strictly in input order); `threads` persistent workers run `work`. At most `depth` items are in
//! flight (read but not yet consumed), so memory stays bounded no matter how large the input is.
//! Workers are spawned once per call, not once per batch, and reading/writing on the calling
//! thread overlaps with the workers' compute. Neither the reader nor the writer has to be `Send`.
//!
//! Output order and bytes never depend on `threads` or `depth`.
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};

/// Run the pipeline. Returns the first error from `produce` or `consume`; a panic inside `work`
/// becomes `on_panic()` (items after it are not consumed). On error, workers stop after their
/// current item and are joined before this returns.
pub fn run<I, O, E, P, W, C, Q>(threads: usize, depth: usize, mut produce: P, work: W, mut consume: C, on_panic: Q) -> Result<(), E>
where
    I: Send,
    O: Send,
    P: FnMut() -> Result<Option<I>, E>,
    W: Fn(I) -> O + Sync,
    C: FnMut(O) -> Result<(), E>,
    Q: Fn() -> E,
{
    let threads = threads.max(1);
    let depth = depth.max(threads + 1);
    let work = &work;
    std::thread::scope(|s| {
        let (work_tx, work_rx) = sync_channel::<(u64, I)>(depth);
        let (res_tx, res_rx) = sync_channel::<(u64, Option<O>)>(depth);
        let work_rx = Arc::new(Mutex::new(work_rx));
        for _ in 0..threads {
            let rx = Arc::clone(&work_rx);
            let tx = res_tx.clone();
            s.spawn(move || worker(rx, tx, work));
        }
        drop(res_tx);
        drop(work_rx);
        let r = drive(depth, &mut produce, &mut consume, &on_panic, &work_tx, &res_rx);
        // Close our ends so every worker exits, then the scope joins them.
        drop(work_tx);
        drop(res_rx);
        r
    })
}

fn worker<I, O, W: Fn(I) -> O>(rx: Arc<Mutex<Receiver<(u64, I)>>>, tx: SyncSender<(u64, Option<O>)>, work: &W) {
    loop {
        let next = {
            let g = rx.lock().unwrap_or_else(|e| e.into_inner());
            g.recv()
        };
        let Ok((seq, item)) = next else { return };
        let out = catch_unwind(AssertUnwindSafe(|| work(item))).ok();
        let failed = out.is_none();
        if tx.send((seq, out)).is_err() || failed {
            return;
        }
    }
}

fn drive<I, O, E>(
    depth: usize,
    produce: &mut dyn FnMut() -> Result<Option<I>, E>,
    consume: &mut dyn FnMut(O) -> Result<(), E>,
    on_panic: &dyn Fn() -> E,
    work_tx: &SyncSender<(u64, I)>,
    res_rx: &Receiver<(u64, Option<O>)>,
) -> Result<(), E> {
    let mut pending: BTreeMap<u64, Option<O>> = BTreeMap::new();
    let mut next_out = 0u64;
    let mut seq = 0u64;
    let mut eof = false;
    let mut place = |seq: u64, o: Option<O>, pending: &mut BTreeMap<u64, Option<O>>, next_out: &mut u64| -> Result<(), E> {
        pending.insert(seq, o);
        while let Some(o) = pending.remove(next_out) {
            *next_out += 1;
            match o {
                Some(o) => consume(o)?,
                None => return Err(on_panic()),
            }
        }
        Ok(())
    };
    loop {
        // Keep the workers fed: read until `depth` items are in flight.
        while !eof && seq - next_out < depth as u64 {
            match produce()? {
                Some(item) => {
                    if work_tx.send((seq, item)).is_err() {
                        return Err(on_panic());
                    }
                    seq += 1;
                }
                None => eof = true,
            }
            // Write anything already finished without blocking.
            loop {
                match res_rx.try_recv() {
                    Ok((s, o)) => place(s, o, &mut pending, &mut next_out)?,
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Err(on_panic()),
                }
            }
        }
        if next_out == seq {
            return Ok(());
        }
        match res_rx.recv() {
            Ok((s, o)) => place(s, o, &mut pending, &mut next_out)?,
            Err(_) => return Err(on_panic()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_and_complete_for_many_shapes() {
        for threads in [1usize, 2, 3, 8] {
            for depth in [1usize, 2, 5, 32] {
                for n in [0u64, 1, 2, 7, 100, 1000] {
                    let mut i = 0u64;
                    let mut got = Vec::new();
                    run::<u64, u64, (), _, _, _, _>(
                        threads,
                        depth,
                        || {
                            if i < n {
                                i += 1;
                                Ok(Some(i - 1))
                            } else {
                                Ok(None)
                            }
                        },
                        |x| {
                            if x % 7 == 3 {
                                std::thread::yield_now();
                            }
                            x * 3 + 1
                        },
                        |o| {
                            got.push(o);
                            Ok(())
                        },
                        || (),
                    )
                    .unwrap();
                    assert_eq!(got, (0..n).map(|x| x * 3 + 1).collect::<Vec<_>>());
                }
            }
        }
    }

    #[test]
    fn errors_and_panics_stop_cleanly() {
        // consume error
        let mut i = 0u64;
        let r = run::<u64, u64, &str, _, _, _, _>(4, 8, || { i += 1; Ok(if i < 1000 { Some(i) } else { None }) }, |x| x, |o| if o == 50 { Err("stop") } else { Ok(()) }, || "panic");
        assert_eq!(r, Err("stop"));
        // produce error
        let mut i = 0u64;
        let r = run::<u64, u64, &str, _, _, _, _>(4, 8, || { i += 1; if i == 30 { Err("read") } else { Ok(Some(i)) } }, |x| x, |_| Ok(()), || "panic");
        assert_eq!(r, Err("read"));
        // worker panic
        let mut i = 0u64;
        let mut seen = 0u64;
        let r = run::<u64, u64, &str, _, _, _, _>(4, 8, || { i += 1; Ok(if i < 200 { Some(i) } else { None }) }, |x| { if x == 77 { panic!("boom") } x }, |_| { seen += 1; Ok(()) }, || "panic");
        assert_eq!(r, Err("panic"));
        assert_eq!(seen, 76);
    }
}
