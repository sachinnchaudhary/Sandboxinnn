use std::io;  
use std::path::PathBuf;  
use std::sync::mpsc::{sync_channel, Receiver};  
use std::sync::Mutex;  
use std::thread::{self, JoinHandle};  

use crate::snapshot::Workspace;  

pub struct Pool { 
    ready: Option<Mutex<Receiver<io::Result<Workspace>>>>, 
    worker: Option<JoinHandle<()>>,  
}

impl Pool {  
    pub fn new(base: PathBuf, size: usize) -> Self {  
        assert!(size > 0, "pool size must be at least 1");  
        let (tx, rx) = sync_channel(size - 1);  
        let worker = thread::spawn(move || {  
            while tx.send(Workspace::create(&base)).is_ok() { }
        });  
        Pool { ready : Some(Mutex::new(rx)), worker: Some(worker) }
    }

    pub fn take(&self) -> io::Result<Workspace> {  
        let ready = self.ready.as_ref().expect("only None during drop");  
        let rx = ready.lock().unwrap_or_else(|e| e.into_inner());  
        rx.recv().map_err(|_| io::Error::other("pool worker died"))? 
    }
}

impl Drop for Pool {  
    fn drop(&mut self) {  
        drop(self.ready.take());  
        if let Some(worker) = self.worker.take() {  
            let _ = worker.join();  
        }
    }
}


