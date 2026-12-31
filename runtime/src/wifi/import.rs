// SPDX-License-Identifier: AGPL-3.0-only

//! One file in the player's MTP storage. Only its name and file identity
//! survive the wait for an answer. The password never goes to the interface.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Seek};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use sonora_ui::wifi::Import;

const LIMIT: usize = 1024;

pub(super) struct Credentials {
    pub name: String,
    pub password: String,
    pub hidden: bool,
}

fn parse(bytes: &[u8]) -> Result<Credentials, Import> {
    if bytes.len() > LIMIT {
        return Err(Import::Invalid);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Import::Invalid)?;
    let mut name = None;
    let mut password = None;
    let mut hidden = None;
    for line in text.strip_prefix('\u{feff}').unwrap_or(text).lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(Import::Invalid)?;
        match key {
            "ssid" if name.is_none() => name = Some(value),
            "password" if password.is_none() => password = Some(value),
            "hidden" if hidden.is_none() => {
                hidden = Some(value.parse().map_err(|_| Import::Invalid)?)
            }
            _ => return Err(Import::Invalid),
        }
    }
    let name = name.ok_or(Import::Name)?;
    // Reject invisible or directional formatting that can mislead the
    // owner about the name in the question.
    if name.trim().is_empty() || name.len() > 32 || name.chars().any(|c| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}'..='\u{200f}' | '\u{feff}')) {
        return Err(Import::Name);
    }
    // Never let a missing or truncated password select an open network.
    let password = password
        .filter(|p| super::valid_password(p))
        .ok_or(Import::Password)?;
    Ok(Credentials {
        name: name.to_owned(),
        password: password.to_owned(),
        hidden: hidden.unwrap_or(false),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl Stamp {
    fn of(m: &Metadata) -> Option<Self> {
        (m.is_file() && m.nlink() == 1).then(|| Self {
            device: m.dev(),
            inode: m.ino(),
            size: m.len(),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }

    fn open(self, path: &Path) -> Result<(File, Credentials), Import> {
        if self.size > LIMIT as u64 {
            return Err(Import::Invalid);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Import::Read)?;
        let credentials = self.read(&file)?;
        Ok((file, credentials))
    }

    fn read(self, mut file: &File) -> Result<Credentials, Import> {
        let check = || {
            if Stamp::of(&file.metadata().map_err(|_| Import::Read)?) != Some(self) {
                return Err(Import::Read);
            }
            Ok(())
        };
        check()?;
        let mut bytes = Vec::new();
        file.rewind().map_err(|_| Import::Read)?;
        file.take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Import::Read)?;
        check()?;
        if bytes.len() as u64 != self.size {
            return Err(Import::Read);
        }
        parse(&bytes)
    }
}

#[derive(Default)]
pub(super) struct Inbox {
    seen: Option<(Stamp, Instant)>,
    // Pin the inode so a replacement cannot reuse its number while
    // the question is up. No password is held in application state.
    pending: Option<(Stamp, File, String)>,
    refused: Option<Stamp>,
    unreadable: bool,
}

impl Inbox {
    /// MTP publishes a finished upload by rename. Also wait for two
    /// separate looks in case a file is still changing.
    pub fn look(&mut self, path: &Path, now: Instant) -> Option<Import> {
        if self.pending.is_some() {
            return None;
        }
        let stamp = match fs::symlink_metadata(path) {
            Ok(m) => Stamp::of(&m),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(_) => {
                return (!std::mem::replace(&mut self.unreadable, true)).then_some(Import::Read);
            }
        };
        self.unreadable = false;
        let Some(stamp) = stamp else {
            self.seen = None;
            self.refused = None;
            return None;
        };
        if self.refused == Some(stamp) {
            return None;
        }
        match self.seen {
            Some((last, at)) if stamp == last => {
                if now.duration_since(at) < Duration::from_secs(1) {
                    return None;
                }
            }
            _ => {
                self.seen = Some((stamp, now));
                return None;
            }
        }
        self.seen = None;
        match stamp.open(path) {
            Ok((file, credentials)) => {
                self.pending = Some((stamp, file, credentials.name.clone()));
                Some(Import::Ask(credentials.name))
            }
            Err(error) => Some(self.remove(path, stamp).err().unwrap_or(error)),
        }
    }

    fn remove(&mut self, path: &Path, stamp: Stamp) -> Result<(), Import> {
        // A replacement needs its own question. Never follow a link.
        if fs::symlink_metadata(path).ok().as_ref().and_then(Stamp::of) != Some(stamp) {
            return Err(Import::Read);
        }
        fs::remove_file(path).map_err(|_| {
            self.refused = Some(stamp);
            Import::Delete
        })
    }

    pub fn answer(&mut self, path: &Path, join: bool) -> Result<Option<Credentials>, Import> {
        let Some((stamp, file, name)) = self.pending.take() else {
            return Ok(None);
        };
        let credentials = join.then(|| stamp.read(&file)).transpose();
        // Fail closed if the plaintext cannot be removed. Do this before
        // the potentially slow join, even when the second read failed.
        self.remove(path, stamp)?;
        let credentials = credentials?;
        if credentials.as_ref().is_some_and(|c| c.name != name) {
            return Err(Import::Read);
        }
        Ok(credentials)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const GOOD: &str = "ssid=Harbor House\npassword=imaginary key\n";

    #[test]
    fn values_are_literal_and_hidden_is_optional() {
        let c = parse(GOOD.as_bytes()).unwrap();
        assert_eq!(c.name, "Harbor House");
        assert!(!c.hidden);
        let password = r#"  =café\#"!'=$  "#;
        let file = format!("\u{feff}hidden=true\r\npassword={password}\r\nssid= Dock = 3 \r\n");
        let c = parse(file.as_bytes()).unwrap();
        assert!(c.hidden);
        assert_eq!(c.name, " Dock = 3 ");
        assert!(c.password == password);
        assert!(
            !parse(format!("{GOOD}hidden=false").as_bytes())
                .unwrap()
                .hidden
        );
    }

    #[test]
    fn incomplete_and_ambiguous_files_are_rejected() {
        for (file, error) in [
            ("", Import::Name),
            ("password=imaginary", Import::Name),
            ("ssid= \npassword=imaginary", Import::Name),
            ("ssid=Harbor", Import::Password),
            ("ssid=Harbor\npassword=", Import::Password),
            ("ssid=Harbor\npassword=short", Import::Password),
            ("ssid=Harbor\npassword=sample\0key", Import::Password),
            ("ssid=a\u{202e}b\npassword=imaginary", Import::Name),
        ] {
            assert_eq!(parse(file.as_bytes()).err(), Some(error));
        }
        for tail in [
            "hidden=yes",
            "hidden=1",
            "hidden=true\nhidden=false",
            "ssid=again",
            "password=imaginary",
            "unknown=value",
            "bad line",
        ] {
            assert!(matches!(
                parse(format!("{GOOD}{tail}").as_bytes()),
                Err(Import::Invalid)
            ));
        }
        assert!(matches!(
            parse(b"ssid=\xff\npassword=imaginary"),
            Err(Import::Invalid)
        ));
        assert!(matches!(parse(&[b'\n'; LIMIT + 1]), Err(Import::Invalid)));
    }

    #[test]
    fn lengths_are_measured_in_utf8_bytes() {
        let accepts = |name: &str, password: &str| {
            parse(format!("ssid={name}\npassword={password}").as_bytes()).is_ok()
        };
        assert!(accepts(&"ä".repeat(16), &"x".repeat(63)));
        assert!(accepts("a", "12345678"));
        assert!(!accepts(&"ä".repeat(17), "12345678"));
        assert!(!accepts("a", &"ä".repeat(32)));
    }

    #[test]
    fn only_a_finished_regular_file_is_offered_and_only_that_file_is_used() {
        let root = std::env::temp_dir().join(format!("sonora-files-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let path = root.join("wifi.txt");
        let part = root.join(".wifi.part");
        let mut inbox = Inbox::default();
        let start = Instant::now();
        let look =
            |inbox: &mut Inbox, second| inbox.look(&path, start + Duration::from_secs(second));
        fs::write(&part, GOOD).unwrap();
        assert_eq!(look(&mut inbox, 0), None);
        symlink(&part, &path).unwrap();
        assert_eq!(look(&mut inbox, 1), None);
        assert_eq!(look(&mut inbox, 2), None);
        fs::remove_file(&path).unwrap();
        fs::hard_link(&part, &path).unwrap();
        assert_eq!(look(&mut inbox, 3), None);
        assert_eq!(look(&mut inbox, 4), None);
        fs::remove_file(&path).unwrap();
        fs::write(&path, "ssid=Harbor").unwrap();
        assert_eq!(look(&mut inbox, 5), None);
        fs::write(&path, GOOD).unwrap();
        assert_eq!(look(&mut inbox, 6), None);
        assert_eq!(look(&mut inbox, 6), None);
        let ask = Some(Import::Ask("Harbor House".into()));
        assert_eq!(look(&mut inbox, 7), ask);
        assert_eq!(look(&mut inbox, 8), None);
        // Another upload under the same name needs a separate answer.
        fs::rename(&part, &path).unwrap();
        assert!(matches!(inbox.answer(&path, true), Err(Import::Read)));
        assert_eq!(look(&mut inbox, 9), None);
        assert_eq!(look(&mut inbox, 10), ask);
        assert!(inbox.answer(&path, false).unwrap().is_none());
        assert!(!path.exists());
        fs::write(&path, [0; LIMIT + 1]).unwrap();
        assert_eq!(look(&mut inbox, 11), None);
        assert_eq!(look(&mut inbox, 12), Some(Import::Invalid));
        assert!(!path.exists());

        fs::write(&path, GOOD).unwrap();
        assert_eq!(look(&mut inbox, 13), None);
        assert_eq!(look(&mut inbox, 14), ask);
        // A privileged test runner can still unlink in a read-only folder.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        let result = inbox.answer(&path, true);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        if path.exists() {
            assert!(matches!(result, Err(Import::Delete)));
            assert_eq!(look(&mut inbox, 15), None);
            assert_eq!(look(&mut inbox, 16), None);
        } else {
            assert!(result.unwrap().is_some());
        }
        fs::remove_dir_all(root).unwrap();
    }
}
