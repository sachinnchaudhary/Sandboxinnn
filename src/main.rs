use sandboxinn::{jail, types::ExecRequest};   
  
fn main() {  
    let argv: Vec<String> = std::env::args().skip(1).collect();  
    match jail::run(&ExecRequest {argv }) { 
        Ok(r) => {  
            println!("{:?} in {:?}", r.reason, r.duration);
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
