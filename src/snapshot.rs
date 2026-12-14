use std::ffi::CString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

pub struct Workspace {
    dir: PathBuf, // tmpfs holding upper/, work/ and merged/
}

impl Workspace {
    pub fn create(base: &Path) -> io::Result<Self> {
        // , : and \ have special meaning in overlay options, so refuse them
        let base = base.canonicalize()?;
        let base = base.to_str().filter(|p| !p.contains([',', ':', '\\'])).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported character in base path")
        })?;

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sandboxinn-{}-{id}", std::process::id()));
        fs::create_dir(&dir)?;

        // Build ws first: if a later step fails, Drop still cleans up.
        let ws = Workspace { dir };
        // nr_inodes stops "a million empty files", which size= doesn't count
        mount("tmpfs", &ws.dir, "size=64m,nr_inodes=16k,mode=700")?;
        for name in ["upper", "work", "merged"] {
            fs::create_dir(ws.dir.join(name))?;
        }
        let d = ws.dir.display();
        let options = format!("lowerdir={base},upperdir={d}/upper,workdir={d}/work");
        mount("overlay", &ws.path(), &options)?;
        Ok(ws)
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join("merged")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // Reverse order. Ignore errors: some mounts may not exist.
        let _ = unmount(&self.path());
        let _ = unmount(&self.dir);
        let _ = fs::remove_dir(&self.dir); // never remove_dir_all: a failed unmount is safe
    }
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn path_cstr(p: &Path) -> io::Result<CString> {
    cstr(p.to_str().ok_or(io::ErrorKind::InvalidInput)?)
}

fn mount(fstype: &str, target: &Path, options: &str) -> io::Result<()> {
    let fstype = cstr(fstype)?;
    let target = path_cstr(target)?;
    let options = cstr(options)?;
    // SAFETY: all pointers are valid C strings that outlive the call.
    let rc = unsafe {
        libc::mount(fstype.as_ptr(), target.as_ptr(), fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV, options.as_ptr().cast())
    };
    if rc != 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

fn unmount(target: &Path) -> io::Result<()> {
    let target = path_cstr(target)?;
    // SAFETY: target is a valid C string.
    if unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn remove_stale() -> io::Result<()> {  
    for entry in fs::read_dir(std::env::temp_dir())? {  
        let entry = entry?;  
        let name = entry.file_name();  
        let pid = name.to_str()
           .and_then(|n| n.strip_prefix("sandboxinn-")) 
           .and_then(|n| n.split('-').next())
           .and_then(|p| p.parse::<u32>().ok());
        if let Some(pid) = pid && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = fs::remove_dir(entry.path());
    }
  }
Ok(())
}

