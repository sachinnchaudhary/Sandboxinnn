use std::fs::{self, File};  
use std::io;  
use std::path::{Path, PathBuf};  
use std::sync::atomic::{AtomicU64, Ordering};  
use std::sync::LazyLock;  
use std::thread::sleep;  
use std::time::Duration;  

use crate::snapshot;  
use crate::types::Usage; 


const LIMITS: [(&str, &str); 5] = [  
    ("memory.max", "268435456"),   
    ("memory.swap.max", "0"),
    ("memory.oom.group", "1"),  
    ("pids.max", "64"),            
    ("cpu.max", "100000 100000"),
];

static NEXT_ID: AtomicU64 = AtomicU64::new(0);  
static ROOT: LazyLock<Result<PathBuf, String>> =  
   LazyLock::new(|| setup().map_err(|e| format!("cgroup setup failed (start it with cargo): {e}")));  

fn setup() -> io::Result<PathBuf> {  
    let own = fs::read_to_string("/proc/self/cgroup")?;   
    let own = own.trim().strip_prefix("0::/").ok_or(io::ErrorKind::Unsupported)?;  
    let root = Path::new("/sys/fs/cgroup").join(own);  

    let supervisor = root.join("supervisor");  
    fs::create_dir(&supervisor)?;  
    fs::write(supervisor.join("cgroup.procs"), "0")?;  
    fs::write(root.join("cgroup.subtree_control"), "+memory +pids +cpu")?;
    
    reconcile(&root)?; 
    Ok(root) 
}

fn reconcile(root: &Path) -> io::Result<()> {  
    for entry in fs::read_dir(root)? {  
        let entry = entry?; 
        if entry.file_name().to_string_lossy().starts_with("box-") {  
            drop(Cgroup { dir: entry.path() });
        }
    }
    snapshot::remove_stale()
}

pub struct Cgroup {  
    dir: PathBuf,  
}

impl Cgroup { 
    pub fn create() -> io::Result<Self> {  
        let root = ROOT.as_ref().map_err(|e| io::Error::other(e.as_str()))?;  
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);  
        let dir = root.join(format!("box-{id}"));  
        fs::create_dir(&dir)?;
        let cg = Cgroup { dir };
        for (file, value) in LIMITS {
            fs::write(cg.dir.join(file), value)?;
        }
        Ok(cg)
    }

    pub fn procs(&self) -> io::Result<File> { 
        File::options().write(true).open(self.dir.join("cgroup.procs"))
    }

    pub fn kill(&self) -> io::Result<()> {  
        fs::write(self.dir.join("cgroup.kill"), "1")?;  
        for file in ["memory.max", "cpu.max"] {  
            fs::write(self.dir.join(file), "max")?;   
        } 
        Ok(())
    }
    
    pub fn usage(&self) -> io::Result<Usage> {  
        Ok(Usage {  
            memory_peak: self.read("memory.peak")?.trim().parse().unwrap_or(0),  
            cpu_time: Duration::from_micros(self.field("cpu.stat", "usage_usec")?),
            oom_kills: self.field("memory.events", "oom_kill")?,
            forks_denied: self.field("pids.events", "max")?,
        })
    }

    fn read(&self, file: &str) -> io::Result<String> {  
        fs::read_to_string(self.dir.join(file))
    }

    fn field(&self, file: &str, key: &str) -> io::Result<u64> {
        let text = self.read(file)?;
        let value = text.lines()
            .filter_map(|line| line.split_once(' '))
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| v.parse().ok());
        value.ok_or_else(|| io::Error::other(format!("no {key} in {file}")))
    }
}

impl Drop for Cgroup {  
    fn drop(&mut self) {  
        let _ = self.kill();  
        for _ in 0..1000 {  
            match fs::remove_dir(&self.dir) {  
                Err(e) if e.kind() == io::ErrorKind::ResourceBusy => sleep(Duration::from_millis(1)),  
                _ => return,  
            }
        }
        eprintln!("warning: could not remove {}", self.dir.display());  
    }
}