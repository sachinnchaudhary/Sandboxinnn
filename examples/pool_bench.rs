use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, Instant};

use sandboxinn::{jail, pool::Pool, snapshot::Workspace, types::ExecRequest};

const RUNS: u32 = 50;

fn average(name: &str, mut f: impl FnMut() -> Duration) {
    let total: Duration = (0..RUNS).map(|_| f()).sum();
    println!("{name:<22} {:?}", total / RUNS);
}

fn main() {
    let base = PathBuf::from("base");
    let pool = Pool::new(base.clone(), 4);

    average("create (no pool)", || {
        let t = Instant::now();
        let _ws = Workspace::create(&base).unwrap();
        t.elapsed()
    });
    average("take from pool", || {
        sleep(Duration::from_millis(20)); // let it refill
        let t = Instant::now();
        let _ws = pool.take().unwrap();
        t.elapsed()
    });
    let ws = pool.take().unwrap();
    average("run `true` in sandbox", || {
        let req = ExecRequest { argv: vec!["true".into()] };
        jail::run(&req, &ws.path()).unwrap().duration
    });
}