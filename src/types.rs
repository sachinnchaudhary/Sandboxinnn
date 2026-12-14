use std::time::Duration;  
use serde::{Deserialize, Serialize};    

#[derive(Debug, Deserialize)]  
#[serde(deny_unknown_fields)] 
pub struct ExecRequest {   
    pub argv: Vec<String>,  
}


#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")] 
pub enum ExitReason {  
    Exited(i32),
    Signaled(i32),
    Timeout, 
    Oom, 
    PidsMax,
    Seccomp,  
}

#[derive(Debug)]  
pub struct ExecReceipt {  
    pub reason: ExitReason,  
    pub stdout: Vec<u8>,  
    pub stderr: Vec<u8>,  
    pub stdout_total: u64,
    pub stderr_total: u64,   
    pub duration: Duration,  
    pub usage: Usage,
}

#[derive(Debug)]  
pub struct Usage {  
    pub memory_peak: u64,  
    pub cpu_time: Duration,  
    pub oom_kills: u64,  
    pub forks_denied: u64,   
}



