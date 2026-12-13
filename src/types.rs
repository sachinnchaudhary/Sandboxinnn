use std::time::Duration;  

#[derive(Debug)]  
pub struct ExecRequest {   
    pub argv: Vec<String>,  
}


#[derive(Debug, PartialEq)] 
pub enum ExitReason {  
    Exited(i32),
    Signaled(i32),
    Timeout,   
}

#[derive(Debug)]  
pub struct ExecReceipt {  
    pub reason: ExitReason,  
    pub stdout: Vec<u8>,  
    pub stderr: Vec<u8>,  
    pub stdout_total: u64,
    pub stderr_total: u64,   
    pub duration: Duration,  
}

