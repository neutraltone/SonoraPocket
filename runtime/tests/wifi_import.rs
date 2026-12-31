// SPDX-License-Identifier: AGPL-3.0-only

//! Exercise the real worker over a local socket, without a radio.

use std::fs;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sonora_runtime::device::Network;
use sonora_runtime::wifi::{self, Command};
use sonora_ui::wifi::Import;

struct Radio {
    socket: &'static str,
    file: &'static str,
}

impl Network for Radio {
    fn supplicant(&self) -> &'static str {
        self.socket
    }

    fn wifi_file(&self) -> Option<&'static str> {
        Some(self.file)
    }
}

#[test]
fn only_a_confirmed_and_completed_profile_replaces_the_saved_one() {
    let root = std::env::temp_dir().join(format!("sonora-radio-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = |name| {
        root.join(name)
            .into_os_string()
            .into_string()
            .unwrap()
            .leak()
    };
    let radio = Arc::new(Radio {
        socket: path("radio"),
        file: path("wifi.txt"),
    });
    let socket = UnixDatagram::bind(radio.socket).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (commands, states) = wifi::start(radio.clone(), root.to_str().unwrap(), || {});
    commands
        .send(Command::Watch {
            scan: true,
            files: true,
        })
        .unwrap();

    let mut events = PathBuf::new();
    let mut added = 0;
    let mut removed = Vec::new();
    let mut saved = 0;
    for (attempt, expected) in [(1, Import::Failed), (2, Import::Joined)] {
        fs::write(
            radio.file,
            "ssid=Pier\npassword= imaginary=key! \nhidden=true\n",
        )
        .unwrap();
        let mut confirmed = false;
        let mut hidden = false;
        let mut password = false;
        let mut selected = false;
        let until = Instant::now() + Duration::from_secs(12);
        loop {
            assert!(Instant::now() < until, "the worker did not finish");
            let mut buffer = [0; 256];
            let (len, from) = socket.recv_from(&mut buffer).unwrap();
            let from = from.as_pathname().unwrap();
            let command = std::str::from_utf8(&buffer[..len]).unwrap();
            let reply = match command {
                "LIST_NETWORKS" => "id\tssid\tbssid\tflags\n1\tPier\tany\t[CURRENT]\n",
                "ADD_NETWORK" => {
                    assert!(confirmed && !std::path::Path::new(radio.file).exists());
                    added += 1;
                    "2\n"
                }
                "SET_NETWORK 2 ssid 50696572" => "OK",
                "SET_NETWORK 2 psk \" imaginary=key! \"" => {
                    password = true;
                    "OK"
                }
                "SET_NETWORK 2 scan_ssid 1" => {
                    hidden = true;
                    "OK"
                }
                "ATTACH" => {
                    events = from.to_owned();
                    "OK"
                }
                "SELECT_NETWORK 2" => {
                    assert!(password && hidden);
                    selected = true;
                    socket.send_to(b"<3>change", &events).unwrap();
                    "OK"
                }
                "STATUS" if selected && attempt == 2 => "wpa_state=COMPLETED\nssid=Pier\nid=2\n",
                "STATUS" => {
                    if selected {
                        // The previous connection still has the same name.
                        socket.send_to(b"<3>WRONG_KEY", &events).unwrap();
                        selected = false;
                    }
                    "wpa_state=COMPLETED\nssid=Pier\nid=1\n"
                }
                "REMOVE_NETWORK 1" => {
                    removed.push(1);
                    "OK"
                }
                "REMOVE_NETWORK 2" => {
                    removed.push(2);
                    "OK"
                }
                "SAVE_CONFIG" => {
                    saved += 1;
                    "OK"
                }
                "SIGNAL_POLL" | "SCAN_RESULTS" => "",
                _ => "OK",
            };
            socket.send_to(reply.as_bytes(), from).unwrap();
            let mut done = false;
            for message in states.try_iter().filter_map(|s| s.import) {
                if message == Import::Ask("Pier".into()) {
                    assert!(!confirmed);
                    assert_eq!(added, attempt - 1);
                    commands.send(Command::Import(true)).unwrap();
                    confirmed = true;
                } else {
                    assert_eq!(message, expected);
                    done = true;
                }
            }
            if done {
                break;
            }
        }
        assert_eq!(added, attempt);
        assert_eq!(saved, attempt - 1);
        assert_eq!(removed, if attempt == 1 { vec![2] } else { vec![2, 1] });
    }
    drop(commands);
    drop(socket);
    fs::remove_dir_all(root).unwrap();
}
