use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    time::Instant,
};
#[cfg(target_os = "linux")]
use std::{io, os::unix::net::UnixListener, thread};

#[cfg(target_os = "linux")]
use super::{ClientId, Listed, Request, Response, Selector, ask, connect, own_uid};
use super::{ControlSocket, TIMEOUT, serve};
use crate::pd::store::tests::{Dir, chmod};

#[cfg(target_os = "linux")]
fn listed() -> Listed {
    Listed {
        prefix: "2001:db8:1::/56".parse().unwrap(),
        interface: "eth1".to_owned(),
        next_hop: "fe80::a".parse().unwrap(),
        client: "0003ff".to_owned(),
        iaid: 7,
        link_layer: None,
        remaining_lifetime: Some(9),
        ingress_filter: None,
        loop_filter: None,
        route: None,
    }
}

#[cfg(target_os = "linux")]
/// What `ask` gets if `answer` answers, and the request that this saw.
fn exchange(request: &Request, response: &Response) -> (Response, Option<Request>) {
    let dir = Dir::new("ask");
    let path = dir.0.join("control.sock");
    let socket = ControlSocket::open(&path, dir.me()).unwrap();
    let mut seen = None;
    let received = thread::scope(|scope| {
        let client = scope.spawn(|| ask(&path, request).unwrap());
        let (stream, _) = socket.listener().unwrap().accept().unwrap();
        serve(&stream, |request| {
            seen = Some(request);
            response.clone()
        })
        .unwrap();
        drop(stream);
        client.join().unwrap()
    });
    (received, seen)
}

// macOS can't set a timeout once the other side is gone, and the relay agent runs on Linux only
#[cfg(target_os = "linux")]
#[test]
fn requests_and_responses() {
    let client: ClientId = "00:03:FF".parse().unwrap();
    for (request, text) in [
        (Request::List, r#""list""#),
        (Request::Clear(Selector::All), r#"{"clear":"all"}"#),
        (
            Request::Clear(Selector::Client(client)),
            r#"{"clear":{"client":"0003ff"}}"#,
        ),
        (
            Request::Clear(Selector::Prefix(listed().prefix)),
            r#"{"clear":{"prefix":"2001:db8:1::/56"}}"#,
        ),
        (
            Request::Clear(Selector::Interface("eth1".to_owned())),
            r#"{"clear":{"interface":"eth1"}}"#,
        ),
    ] {
        assert_eq!(serde_json::to_string(&request).unwrap(), text);
        for response in [
            // more than fits into the buffer of a socket
            Response::Bindings(vec![listed(); 10_000]),
            Response::Cleared(3),
            Response::Error("no".to_owned()),
        ] {
            let result = exchange(&request, &response);
            assert_eq!(result, (response, Some(request.clone())));
        }
    }
    for text in ["", "0", "00", "0003f", "zz0000", &"00".repeat(131)] {
        assert!(text.parse::<ClientId>().is_err(), "{text}");
    }
}

/// If nobody takes the connections, for example because the relay agent is stopped, that is an
/// error at once.
#[cfg(target_os = "linux")]
#[test]
fn nobody_accepts() {
    use nix::sys::socket::{Backlog, listen};
    let dir = Dir::new("full");
    let path = dir.0.join("control.sock");
    let socket = ControlSocket::open(&path, dir.me()).unwrap();
    listen(&socket.listener, Backlog::new(1).unwrap()).unwrap();
    let start = Instant::now();
    let waiting: Vec<_> = (0..10).map_while(|_| connect(&path).ok()).collect();
    assert!((1..10).contains(&waiting.len()), "{}", waiting.len());
    let err = ask(&path, &Request::List).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    let err = ControlSocket::open(&path, dir.me()).unwrap_err();
    assert_eq!(err.to_string(), "another process listens on it");
    assert!(start.elapsed() < TIMEOUT);
    assert_eq!(own_uid().unwrap(), dir.me());
}

/// What isn't a request gets an error, and one that is too long or doesn't end gets none.
#[test]
fn bad_requests() {
    let send = |bytes: &[u8], close: bool| {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(bytes).unwrap();
        if close {
            theirs.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let start = Instant::now();
        let result = serve(&ours, |request| panic!("{request:?}"));
        drop(ours);
        let mut response = String::new();
        // the end may come as an error if something is left unread
        let _ = theirs.read_to_string(&mut response);
        (result, response, start.elapsed())
    };
    let long = vec![b' '; 5000];
    for bytes in [
        &b""[..],
        b"\xff\xff",
        b"{\"clear\":{}}",
        b"\"other\"",
        b"[[[[",
        &long[..4096],
    ] {
        let (result, response, _) = send(bytes, true);
        assert!(result.is_ok());
        assert!(
            response.starts_with("{\"error\":\"not a request: "),
            "{response}"
        );
    }
    let (result, response, _) = send(&long, true);
    assert!(result.is_err() && response.is_empty());
    let (result, response, elapsed) = send(b"\"list\"", false);
    assert!(result.is_err() && response.is_empty());
    assert!(elapsed < 2 * TIMEOUT, "{elapsed:?}");
}

/// One that is used stays, and one that a killed process left behind is replaced.
// only on Linux can the relay agent connect to it, to find out which it is
#[cfg(target_os = "linux")]
#[test]
fn a_socket_is_there() {
    let dir = Dir::new("leftover");
    let path = dir.0.join("control.sock");
    let socket = ControlSocket::open(&path, dir.me()).unwrap();
    let err = ControlSocket::open(&path, dir.me()).unwrap_err();
    assert_eq!(err.to_string(), "another process listens on it");
    // the first one is still the one that answers
    assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), socket.file.1);
    drop(socket);

    drop(UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    let socket = ControlSocket::open(&path, dir.me()).unwrap();
    assert!(connect(&path).is_ok());
    drop(socket);
    assert!(!path.exists());
}

#[test]
fn the_socket_file() {
    let dir = Dir::new("socket");
    let path = dir.0.join("control.sock");
    let socket = ControlSocket::open(&path, dir.me()).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    drop(socket);
    assert!(!path.exists());

    let socket = ControlSocket::open(&path, dir.me()).unwrap();
    // replaced by somebody else, whose it is now
    fs::remove_file(&path).unwrap();
    fs::write(&path, "x").unwrap();
    drop(socket);
    let err = ControlSocket::open(&path, dir.me())
        .unwrap_err()
        .to_string();
    assert_eq!(err, "there is a file that isn't a socket");
    assert_eq!(fs::read(&path).unwrap(), b"x");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("elsewhere", &path).unwrap();
    assert!(ControlSocket::open(&path, dir.me()).is_err());
    fs::remove_file(&path).unwrap();

    for mode in [0o755, 0o701, 0o770] {
        chmod(&dir.0, mode);
        let err = ControlSocket::open(&path, dir.me())
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs mode 0700"), "{err}");
    }
    chmod(&dir.0, 0o700);
    if dir.me() != 0 {
        let err = ControlSocket::open(&path, dir.me() + 1).unwrap_err();
        assert!(err.to_string().ends_with("it belongs to another user"));
    }
}
