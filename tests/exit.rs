//! The process may exit while other threads are still using libssh2, so nothing
//! may tear down libssh2's global state at exit.
//! <https://github.com/rust-lang/ssh2-rs/issues/383>
//!
//! This needs to be its own test binary so that the process exits with the
//! thread below still running. A data race here is only reported when run under
//! a tool such as ThreadSanitizer.

use std::sync::mpsc;
use std::thread;

#[test]
fn exit_while_another_thread_creates_sessions() {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _first = ssh2::Session::new().unwrap();
        tx.send(()).unwrap();
        loop {
            let _sess = ssh2::Session::new().unwrap();
        }
    });
    rx.recv().unwrap();
}
