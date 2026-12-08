// argus/polyglot/rust/port_scanner.rs
// ------------------------------------------------------------
// Go / Rust role in cybersecurity:
//   - Building modern security tools, CLI tools,
//     secure systems programming
//
// A tiny async TCP port scanner written in Rust.
// Authorized labs only.
//
// Build:   rustc port_scanner.rs -o port_scanner
// Run:     ./port_scanner 127.0.0.1 1-1024
// ------------------------------------------------------------

use std::env;
use std::net::{TcpStream, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use std::thread;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: {} <host> <port-range>", args[0]);
        eprintln!("Example: {} 127.0.0.1 1-1024", args[0]);
        std::process::exit(1);
    }

    let host = &args[1];
    let ports = parse_range(&args[2]);

    let mut handles = vec![];

    for port in ports {
        let host = host.to_string();
        handles.push(thread::spawn(move || {
            let addr = format!("{}:{}", host, port);
            let socket: SocketAddr = match addr.parse() {
                Ok(a) => a,
                Err(_) => return,
            };
            if TcpStream::connect_timeout(&socket, Duration::from_secs(2)).is_ok() {
                println!("open\ttcp/{}", port);
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }
}

fn parse_range(s: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() == 1 {
        if let Ok(p) = parts[0].parse::<u16>() {
            ports.push(p);
        }
        return ports;
    }
    if let (Ok(start), Ok(end)) = (parts[0].parse::<u16>(), parts[1].parse::<u16>()) {
        for p in start..=end {
            ports.push(p);
        }
    }
    ports
}
