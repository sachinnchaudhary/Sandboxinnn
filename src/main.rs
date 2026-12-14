use std::path::{Path, PathBuf};    
use sandboxinn::{jail, server, snapshot::Workspace, types::ExecRequest};

fn main() {  
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|a| a == "--shim") {  
        sandboxinn::shim::main(&argv[1..]);   
    }  
    if argv.first().is_some_and(|a| a == "serve") {  
        if let Err(e) = serve(argv.get(1)) {  
            eprintln!("server error: {e}");  
            std::process::exit(1);  
        }
        return;  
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

fn serve(socket: Option<&String>) -> std::io::Result<()> {  
    let socket = match socket {  
        Some(path) => PathBuf::from(path),  
        None => std::env::var_os("XDG_RUNTIME_DIR") 
              .map(|dir| PathBuf::from(dir).join("sandboxinn.sock"))  
              .ok_or_else(|| std::io::Error::other("XDG_RUNTIME_DIR is not set: give a socket path"))?,  
    };  
    eprintln!("socket: {}", socket.display());
    server::serve(&socket, "base".into())
}

fn show(name: &str, kept: &[u8], total: u64) {  
    println!("{name}: kept {} of {total} bytes", kept.len());  
    let preview = &kept[..kept.len().min(1000)];  
    println!("{}", String::from_utf8_lossy(preview));  
}
