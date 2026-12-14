use std::path::Path;  
use sandboxinn::{jail, snapshot::Workspace, types::ExecRequest};

fn main() {  
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|a| a == "--shim") {  
        sandboxinn::shim::main(&argv[1..]);   
    }  
    let result = Workspace::create(Path::new("base"))
    .and_then(|ws| jail::run(&ExecRequest { argv }, &ws.path()));
    match result { 
        Ok(r) => {  
            println!("{:?} in {:?}", r.reason, r.duration);
            println!("{:?}", r.usage);
            show("stdout", &r.stdout, r.stdout_total);
            show("stderr", &r.stderr, r.stderr_total);
        }
    Err(e) => {
        eprintln!("sandbox error: {e}"); 
        std::process::exit(1); 
    }
 }
}

fn show(name: &str, kept: &[u8], total: u64) {  
    println!("{name}: kept {} of {total} bytes", kept.len());  
    let preview = &kept[..kept.len().min(1000)];  
    println!("{}", String::from_utf8_lossy(preview));  
}
