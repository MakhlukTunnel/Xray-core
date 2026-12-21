use super::pool::Pool;
use mlua::Lua;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
#[test]
fn close_cancels_running_state_and_waits() {
    let pool = Arc::new(Pool::new(Duration::from_secs(10), |_| Ok(Lua::new())).unwrap());
    let p = pool.clone();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        p.with_state(|l| {
            tx.send(()).unwrap();
            l.load("while true do end").exec()
        })
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    pool.close();
    pool.close();
    assert!(
        worker
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("canceled")
    );
    assert!(
        pool.with_state(|_| Ok(()))
            .unwrap_err()
            .to_string()
            .contains("closed")
    );
}
#[test]
fn rejects_zero_timeout_and_replaces_expired_state() {
    assert!(Pool::new(Duration::ZERO, |_| Ok(Lua::new())).is_err());
    let count = Arc::new(AtomicUsize::new(0));
    let n = count.clone();
    let pool = Pool::new(Duration::from_millis(30), move |_| {
        n.fetch_add(1, Ordering::Relaxed);
        Ok(Lua::new())
    })
    .unwrap();
    assert!(
        pool.with_state(|l| l.load("while true do end").exec())
            .unwrap_err()
            .to_string()
            .contains("deadline exceeded")
    );
    pool.with_state(|_| Ok(())).unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 2);
}
#[test]
fn contention_grows_and_retains_sixteen_states() {
    fn borrow(pool: &Pool, depth: usize) -> mlua::Result<()> {
        pool.with_state(|l| {
            assert!(l.globals().get::<Value>("busy")?.is_nil());
            l.globals().set("busy", true)?;
            if depth > 1 {
                borrow(pool, depth - 1)?;
            }
            l.globals().set("busy", Value::Nil)
        })
    }
    use mlua::Value;
    let count = Arc::new(AtomicUsize::new(0));
    let n = count.clone();
    let pool = Pool::new(Duration::from_secs(3), move |_| {
        n.fetch_add(1, Ordering::Relaxed);
        Ok(Lua::new())
    })
    .unwrap();
    borrow(&pool, 18).unwrap();
    borrow(&pool, 18).unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 20);
}
