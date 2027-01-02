//! The built program, not a test build of the library: it has the real authority over servers,
//! which checks everybody's rights, and never the stand-in of the tests. That one reads no links
//! and no letters, so those two routes would not be there (501).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hollow_blobd::store::{ScopeRow, Store};

struct Box_(Child);

impl Drop for Box_ {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Status and body of one exchange; None while nobody listens.
fn ask(port: u16, method: &str, path: &str, headers: &str, body: &[u8]) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let head = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n", body.len());
    s.write_all(head.as_bytes()).ok()?;
    // It answers and closes without reading a body it refuses.
    let _ = s.write_all(body);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n")?;
    Some((head.split(' ').nth(1)?.parse().ok()?, body.to_string()))
}

/// A box's folder in which one server has space. Its rights cannot be read.
fn data_with_a_server(tag: &str) -> PathBuf {
    let base = std::env::var_os("HOLLOW_TEST_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let data = base.join(format!("hollow_blobd_{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    Store::open(&data, 1 << 30).unwrap().put_scope(&[0xab; 32], &a_server()).unwrap();
    data
}

fn a_server() -> ScopeRow {
    ScopeRow { server: "00".repeat(20), owner: "owner".into(), roster: "{}".into(), bytes: 1 << 20, max_file: 0, keep_days: 0, created: 1 }
}

fn program(data: &Path, port: u16) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hollow-blobd"));
    c.env_clear()
        .env("BLOBD_DATA", data)
        .env("BLOBD_LISTEN", format!("127.0.0.1:{port}"))
        .env("BLOBD_TLS", "off")
        .env("BLOBD_PUBLIC_URL", "https://storage.example.org")
        .env("BLOBD_QUOTA_GB", "1");
    c
}

/// The command an operator types before he gives the box away ends the space of every server on
/// it, and tells him so.
#[test]
fn releasing_the_owner_ends_every_servers_space() {
    let data = data_with_a_server("release");
    let run = || {
        let out = program(&data, 1).arg("release-owner").output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stderr).unwrap()
    };
    let said = run();
    assert!(said.contains("servers that lost their space on this box: 1.") && said.contains("owner released"), "{said}");
    let mut s = Store::open(&data, 1 << 30).unwrap();
    assert!(!s.has_scope(&[0xab; 32]).unwrap() && s.scopes().unwrap().is_empty());
    assert!(!run().contains("servers"), "and none the second time");
    while s.tidy_step(1).unwrap() {}
    assert!(s.put_scope(&[0xab; 32], &a_server()).unwrap().1, "nothing of it is left");
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn the_program_lets_nobody_in_without_his_rights() {
    // One server whose rights cannot be read, and none under any other name.
    let data = data_with_a_server("program");
    // A free port, given back: somebody else may take it first, so there are more tries.
    let (port, _running) = (0..5)
        .find_map(|_| {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let child = Box_(program(&data, port).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
            let up = (0..200).any(|_| {
                std::thread::sleep(Duration::from_millis(50));
                ask(port, "GET", "/status", "", b"").is_some_and(|(status, _)| status == 200)
            });
            up.then_some((port, child))
        })
        .expect("the program serves");

    let (_, status) = ask(port, "GET", "/status", "", b"").unwrap();
    assert!(status.contains("\"features\":[\"server1\"]"), "and no removals yet: {status}");
    let (slot, id) = ("cd".repeat(16), "ef".repeat(32));
    for (h, lock) in [("ab".repeat(32), 500), ("ac".repeat(32), 404)] {
        let place = format!("s={h}&slot={slot}");
        let header = format!("Hbp-Place: {h}.{slot}\r\n");
        let asked: [(&str, String, &str, &[u8], u16); 15] = [
            ("PUT", format!("/s/{h}"), "", b"{}", 401),
            ("DELETE", format!("/s/{h}?created=1"), "", b"", 401),
            ("GET", format!("/s/{h}/state?c={}", "00".repeat(16)), "", b"", lock),
            ("POST", format!("/s/{h}/have"), "", b"{}", 400),
            ("POST", format!("/s/{h}/clear"), "", b"", 401),
            ("POST", format!("/s/{h}/lock"), "", b"{}", lock),
            ("POST", format!("/s/{h}/orders"), "", b"{}", lock),
            ("GET", format!("/s/{h}/orders?after=0"), "", b"", 400),
            ("PUT", format!("/b/{id}?{place}"), "", b"{}", 400),
            ("POST", format!("/m/{id}?{place}&size=16"), "", b"{}", 400),
            ("POST", format!("/b/{id}/mark?{place}"), "", b"", 401),
            ("GET", format!("/b/{id}"), &header, b"", 404),
            ("GET", format!("/b/{id}.idx"), &header, b"", 404),
            ("GET", format!("/b/{id}.one"), &header, b"", 404),
            ("HEAD", format!("/b/{id}"), &header, b"", 404),
        ];
        for (method, path, headers, body, want) in asked {
            let (status, said) = ask(port, method, &path, headers, body).unwrap();
            assert_eq!(status, want, "{method} {path}: {said}");
        }
    }
    assert_eq!(ask(port, "GET", &format!("/b/{id}"), "", b"").unwrap().0, 404, "its owner's own space serves on");
    let _ = std::fs::remove_dir_all(&data);
}
