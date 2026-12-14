use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;

use sandboxinn::{jail, snapshot::Workspace, types::ExecRequest};

fn boxes(root: &Path) -> usize {
    fs::read_dir(root).unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("box-"))
        .count()
}

#[test]
fn leftovers_are_cleaned_up() {
    // A leftover cgroup with a live process in it
    let own = fs::read_to_string("/proc/self/cgroup").unwrap();
    let root = Path::new("/sys/fs/cgroup").join(own.trim().strip_prefix("0::/").unwrap());
    let old_box = root.join("box-old");
    fs::create_dir(&old_box).unwrap();
    let mut orphan = Command::new("sleep").arg("1000").spawn().unwrap();
    fs::write(old_box.join("cgroup.procs"), orphan.id().to_string()).unwrap();
    // A leftover folder; this PID is above Linux's maximum, so it can't exist
    let old_dir = std::env::temp_dir().join("sandboxinn-4999999-0");
    fs::create_dir(&old_dir).unwrap();

    // The first run triggers setup() and reconcile()
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/base");
    let ws = Workspace::create(Path::new(base)).unwrap();
    let req = ExecRequest { argv: vec!["true".into()] };
    jail::run(&req, &ws.path()).unwrap();

    assert_eq!(orphan.wait().unwrap().signal(), Some(9));
    assert!(!old_dir.exists());
    assert_eq!(boxes(&root), 0);
}