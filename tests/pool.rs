use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use sandboxinn::pool::Pool;

fn base() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/base"))
}

fn count_workspaces() -> usize {
    let prefix = format!("sandboxinn-{}-", std::process::id());
    fs::read_dir(std::env::temp_dir()).unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(&prefix))
        .count()
}

#[test]
fn pool_lifecycle() {
    // Fills to exactly 4, then stops
    let pool = Pool::new(base(), 4);
    thread::sleep(Duration::from_millis(500));
    assert_eq!(count_workspaces(), 4);

    // A dirty workspace never comes back
    let ws = pool.take().unwrap();
    fs::write(ws.path().join("hello.txt"), "dirty").unwrap();
    drop(ws);
    for _ in 0..10 {
        let ws = pool.take().unwrap();
        assert_eq!(fs::read_to_string(ws.path().join("hello.txt")).unwrap(), "from the base\n");
    }

    // 8 threads at once all get different workspaces, though only 4 were ready
    let held: Vec<_> = thread::scope(|s| {
        let handles: Vec<_> = (0..8).map(|_| s.spawn(|| pool.take().unwrap())).collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let unique: HashSet<_> = held.iter().map(|ws| ws.path()).collect();
    assert_eq!(unique.len(), 8);

    // Shutdown removes the spare ones but not those in use
    drop(pool);
    assert_eq!(count_workspaces(), 8);
    drop(held);
    assert_eq!(count_workspaces(), 0);

    // A bad base is an error, not a hang
    let broken = Pool::new(PathBuf::from("/does/not/exist"), 2);
    assert!(broken.take().is_err());
}