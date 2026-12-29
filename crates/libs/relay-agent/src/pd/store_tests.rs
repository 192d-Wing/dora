use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use super::{MAX_FILE, Saved, Slot, Snapshot, is_ours, load, save, write_all};
use crate::{
    config::MAX_BINDINGS,
    pd::{
        routes::Origin,
        table::{Binding, Hop},
    },
};

/// A directory of its own, removed on drop.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Self {
        // short: the path of a socket has at most 107 bytes
        let dir = Path::new("/tmp").join(format!("dora-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        chmod(&dir, 0o700);
        Self(dir)
    }

    /// Who runs the test
    pub fn me(&self) -> u32 {
        fs::metadata(&self.0).unwrap().uid()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn snapshot() -> Snapshot {
    let now = Instant::now();
    let binding = |prefix: &str, link_layer, expires| Binding {
        prefix: prefix.parse().unwrap(),
        hop: Hop {
            client: 1,
            address: "fe80::a".parse().unwrap(),
        },
        duid: vec![0, 3, 0xff].into(),
        iaid: 7,
        link_layer,
        expires,
    };
    Snapshot {
        names: ["eth1".to_owned(), "eth2".to_owned()].into(),
        now,
        wall: SystemTime::UNIX_EPOCH + Duration::from_millis(5_000_900),
        nft_table: false,
        routes: vec![],
        bindings: vec![
            binding("2001:db8:1::/56", Some([2, 0, 0, 0, 0, 0xa]), None),
            binding(
                "2001:db8:2::/56",
                None,
                Some(now + Duration::from_millis(1500)),
            ),
        ],
    }
}

#[test]
fn saved_and_loaded() {
    let dir = Dir::new("store");
    let path = dir.0.join("bindings.json");
    assert_eq!(load(&path, dir.me()), Ok(Saved::default()));
    // what a killed process left behind
    fs::write(dir.0.join("bindings.json.tmp"), "{").unwrap();
    save(&path, &snapshot()).unwrap();
    let names: Vec<_> = fs::read_dir(&dir.0).unwrap().collect();
    assert_eq!(names.len(), 1);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);

    let saved = load(&path, dir.me()).unwrap();
    assert_eq!(saved.written_at, 5000);
    let [first, second] = &saved.bindings[..] else {
        panic!("{saved:?}");
    };
    assert_eq!(first.expires_at, None);
    assert_eq!(first.link_layer, Some([2, 0, 0, 0, 0, 0xa]));
    assert_eq!((&first.interface[..], first.iaid), ("eth2", 7));
    assert_eq!(first.duid[..], [0, 3, 0xff]);
    assert_eq!((second.link_layer, second.expires_at), (None, Some(5002)));

    // what it was before there were filters, unless they are used
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.starts_with(r#"{"version":1,"written_at":5000,"bindings":["#),
        "{text}"
    );
    assert!(!saved.nft_table);
    let filtered = Snapshot {
        nft_table: true,
        ..snapshot()
    };
    save(&path, &filtered).unwrap();
    assert!(load(&path, dir.me()).unwrap().nft_table);
    assert!(saved.routes.is_empty());
    let origin = Origin {
        table: 100,
        protocol: 87,
    };
    let routed = Snapshot {
        routes: vec![origin],
        ..snapshot()
    };
    save(&path, &routed).unwrap();
    assert_eq!(load(&path, dir.me()).unwrap().routes, [origin]);

    // atomic: another file under the same name
    let before = fs::metadata(&path).unwrap().ino();
    save(&path, &snapshot()).unwrap();
    assert_ne!(fs::metadata(&path).unwrap().ino(), before);
}

#[test]
fn not_usable() {
    let dir = Dir::new("damaged");
    let path = dir.0.join("bindings.json");
    save(&path, &snapshot()).unwrap();
    let good = fs::read_to_string(&path).unwrap();
    let error = |text: &str| {
        fs::write(&path, text).unwrap();
        load(&path, dir.me()).unwrap_err()
    };
    let half = &good[..good.len() / 2];
    for damaged in [
        "",
        "[]",
        "{}",
        "\0\0\0",
        half,
        &good.replace("2001:db8:1::/56", "x"),
    ] {
        assert!(error(damaged).starts_with("it is damaged: "), "{damaged}");
    }
    let edited = |from: &str, to: &str| {
        assert!(good.contains(from), "{from} in {good}");
        error(&good.replacen(from, to, 1))
    };
    assert_eq!(
        edited("\"version\":1", "\"version\":2"),
        "it has version 2, not 1"
    );
    // of a newer version whose other fields nobody knows
    assert_eq!(error("{\"version\":2,\"x\":1}"), "it has version 2, not 1");
    for (from, to) in [
        ("2001:db8:1::/56", "2001:db8:1::1/56"),
        ("fe80::a", "2001:db8::a"),
        ("0003ff", "0003f"),
        ("0003ff", "03ff"),
        ("0003ff", "0003\u{e9}f"),
        ("02:00:00:00:00:0a", "02:00"),
        ("\"expires_at\":null", "\"expires_at\":4294972296"),
    ] {
        assert_eq!(edited(from, to), "it is damaged: binding 0", "{to}");
    }
    assert!(edited("\"iaid\"", "\"other\":1,\"iaid\"").starts_with("it is damaged"));

    // too large, not a file, or open to others
    let file = File::create(&path).unwrap();
    file.set_len(MAX_FILE).unwrap();
    assert!(load(&path, dir.me()).is_err());
    fs::write(&path, &good).unwrap();
    chmod(&path, 0o666);
    assert!(load(&path, dir.me()).is_err());
    chmod(&path, 0o600);
    assert!(load(&path, dir.me()).is_ok());
    chmod(&dir.0, 0o777);
    assert!(
        load(&path, dir.me())
            .unwrap_err()
            .starts_with("others can write to ")
    );
    chmod(&dir.0, 0o700);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(load(&path, dir.me()).is_err());
    assert!(load(&dir.0.join("missing/bindings.json"), dir.me()).is_err());
}

/// Whoever owns the directory or the file can replace it.
#[test]
fn owners() {
    let dir = Dir::new("owner");
    let path = dir.0.join("bindings.json");
    save(&path, &snapshot()).unwrap();
    let (metadata, me) = (fs::metadata(&path).unwrap(), dir.me());
    assert!(is_ours(&metadata, me));
    assert_eq!(is_ours(&metadata, me + 1), me == 0);
    if me != 0 {
        let err = load(&path, me + 1).unwrap_err();
        assert_eq!(err, format!("{} belongs to another user", dir.0.display()));
    }
    // root may
    assert_eq!(
        load(Path::new("/dora-missing"), me + 1),
        Ok(Saved::default())
    );
}

/// The largest table fits into the file that can be read.
#[test]
fn the_largest_table() {
    let dir = Dir::new("largest");
    let path = dir.0.join("bindings.json");
    let mut largest = snapshot();
    largest.names = ["\u{1}".repeat(15)].into();
    let mut binding = largest.bindings[0].clone();
    binding.hop.client = 0;
    binding.hop.address = "fe80::1111:2222:3333:4444".parse().unwrap();
    binding.duid = vec![0xff; 130].into();
    binding.iaid = u32::MAX;
    binding.expires = Some(largest.now + Duration::from_secs(u64::from(u32::MAX) - 1));
    largest.bindings = vec![binding; MAX_BINDINGS];
    save(&path, &largest).unwrap();
    assert_eq!(load(&path, dir.me()).unwrap().bindings.len(), MAX_BINDINGS);
}

/// Only the newest is written, the last one also after the end, and a failure is no end.
#[test]
fn the_writing_thread() {
    let dir = Dir::new("thread");
    let path = dir.0.join("bindings.json");
    let slot = Slot::default();
    for written_at in 1..=3 {
        slot.put(Snapshot {
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(written_at),
            ..snapshot()
        });
    }
    slot.stop();
    write_all(&path, &slot, save);
    assert_eq!(load(&path, dir.me()).unwrap().written_at, 3);

    // it can't be replaced
    let path = dir.0.join("directory");
    fs::create_dir(&path).unwrap();
    let slot = Slot::default();
    slot.put(snapshot());
    let writer = {
        let (path, slot) = (path.clone(), slot.clone());
        std::thread::spawn(move || write_all(&path, &slot, save))
    };
    let failed = || !path.with_extension("tmp").exists() && slot.lock().newest.is_none();
    while !failed() {
        std::thread::yield_now();
    }
    fs::remove_dir(&path).unwrap();
    slot.put(Snapshot {
        wall: SystemTime::UNIX_EPOCH + Duration::from_secs(9),
        ..snapshot()
    });
    slot.stop();
    writer.join().unwrap();
    assert_eq!(load(&path, dir.me()).unwrap().written_at, 9);
}
