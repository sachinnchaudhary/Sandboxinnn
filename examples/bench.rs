// Where does the time go? Run: cargo build --release && cargo run --release --example bench
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use sandboxinn::{cgroup::Cgroup, jail, snapshot::Workspace, types::ExecRequest};

const RUNS: usize = 200;

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let value = f();
    (value, start.elapsed())
}

// Averages hide slow runs, so show percentiles.
fn show(name: &str, mut times: Vec<Duration>) {
    times.sort();
    let ms = |p: usize| times[(times.len() - 1) * p / 100].as_secs_f64() * 1000.0;
    println!("{name:<28} {:>8.2} {:>8.2} {:>8.2}", ms(50), ms(95), ms(99));
}

fn main() {
    let base = Path::new("base");
    let request = |argv: &[&str]| ExecRequest { argv: argv.iter().map(|s| s.to_string()).collect() };
    let (mut plain, mut create, mut run, mut python, mut drop_ws, mut cg_new, mut cg_drop) =
        (vec![], vec![], vec![], vec![], vec![], vec![], vec![]);

    jail::run(&request(&["true"]), &Workspace::create(base).unwrap().path()).unwrap(); // warm up
    for _ in 0..RUNS {
        plain.push(timed(|| Command::new("/usr/bin/true").status().unwrap()).1);

        let (ws, t) = timed(|| Workspace::create(base).unwrap());
        create.push(t);
        run.push(timed(|| jail::run(&request(&["true"]), &ws.path()).unwrap()).1);
        python.push(timed(|| jail::run(&request(&["python3", "-c", "pass"]), &ws.path()).unwrap()).1);
        drop_ws.push(timed(|| drop(ws)).1);

        let (cg, t) = timed(|| Cgroup::create().unwrap());
        cg_new.push(t);
        cg_drop.push(timed(|| drop(cg)).1);
    }

    println!("{:<28} {:>8} {:>8} {:>8}   (ms, {RUNS} runs)", "", "p50", "p95", "p99");
    show("`true`, no sandbox", plain);
    show("`true`, in the sandbox", run);
    show("python3, in the sandbox", python);
    show("  create a workspace", create);
    show("  delete a workspace", drop_ws);
    show("  create a cgroup", cg_new);
    show("  delete an empty cgroup", cg_drop);
}