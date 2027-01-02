use super::*;
use ammonite_ssh_config::discovery;
use ammonite_ssh_config::hosts::{local_user, parse_port, Host, Source};
use ammonite_ssh_config::remote::{self, Action, HostCheck, Interaction, Trust};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

pub(super) struct HostsUi {
    pub page: Page,
    pub status: gtk::Label,
    pub hosts: RefCell<Vec<Host>>,
    pub discovered: RefCell<Vec<Host>>,
    pub selected: RefCell<Vec<Host>>,
    pub scanning: Cell<bool>,
    pub started: Cell<bool>,
    pub waking: RefCell<HashMap<String, Arc<AtomicBool>>>,
}

pub(super) struct HostControls {
    pub add: gtk::Button,
    pub discover: gtk::Button,
    pub scan: gtk::Button,
    pub distribute: gtk::Button,
    pub rotate: gtk::Button,
}

impl HostsUi {
    pub fn new() -> (Self, HostControls) {
        let add = gtk::Button::with_label("Add Host…");
        let discover = gtk::Button::with_label("Discover");
        discover.set_tooltip_text(Some("Look for SSH servers announced by Avahi"));
        let scan = gtk::Button::with_label("Scan Network");
        scan.set_tooltip_text(Some("Scan the local network for SSH servers"));
        let distribute = gtk::Button::with_label("Distribute Key…");
        let rotate = gtk::Button::with_label("Regenerate and Distribute…");
        rotate.add_css_class("suggested-action");

        let page = make_page("Computers you share with and SSH servers.", &[&discover, &scan, &add]);

        let bottom = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        bottom.set_margin_top(8);
        bottom.set_margin_bottom(12);
        let status = single_label("Select hosts to distribute a key.");
        status.set_hexpand(true);
        status.add_css_class("dim-label");
        bottom.append(&status);
        bottom.append(&distribute);
        bottom.append(&rotate);
        let clamp = adw::Clamp::builder()
            .maximum_size(900)
            .child(&bottom)
            .build();
        clamp.set_margin_start(18);
        clamp.set_margin_end(18);
        page.root.append(&clamp);

        (
            Self {
                page,
                status,
                hosts: RefCell::new(Vec::new()),
                discovered: RefCell::new(Vec::new()),
                selected: RefCell::new(Vec::new()),
                scanning: Cell::new(false),
                started: Cell::new(false),
                waking: RefCell::new(HashMap::new()),
            },
            HostControls {
                add,
                discover,
                scan,
                distribute,
                rotate,
            },
        )
    }
}

fn same_discovered(saved: &Host, d: &Host) -> bool {
    saved.port == d.port && saved.address.eq_ignore_ascii_case(&d.address)
}

fn set_host_selected(
    selected: &RefCell<Vec<Host>>,
    h: &Host,
    active: bool,
    changed: impl FnOnce(),
) {
    {
        let mut s = selected.borrow_mut();
        s.retain(|x| x != h);
        if active {
            s.push(h.clone());
        }
    }
    // The callback reads the selection, so release the mutable borrow first.
    changed();
}

impl Ui {
    pub(super) fn refresh_hosts(self: &U) {
        let mut hosts = match self.store.all_saved_hosts() {
            Ok(h) => h,
            Err(e) => {
                self.error("Cannot Read Hosts", &e);
                Vec::new()
            }
        };
        for d in self.hosts_ui.discovered.borrow().iter() {
            if !hosts.iter().any(|h| same_discovered(h, d)) {
                hosts.push(d.clone());
            }
        }
        {
            let mut sel = self.hosts_ui.selected.borrow_mut();
            sel.retain(|s| hosts.contains(s));
        }
        *self.hosts_ui.hosts.borrow_mut() = hosts.clone();

        preserve_scroll(&self.hosts_ui.page, || {
            clear(&self.hosts_ui.page.list);
            let peers = self.link_ui.unpaired(&hosts);
            let none = hosts.is_empty() && peers.is_empty();
            for p in peers {
                if !hosts.iter().any(|h| h.link.is_none() && h.address == p.address) {
                    self.hosts_ui.page.list.append(&self.peer_row(p));
                }
            }
            let all = hosts.clone();
            if none {
                empty_row(
                    &self.hosts_ui.page.list,
                    "No SSH hosts found. Add a host manually or scan the network.",
                );
            }
            for h in hosts {
                let mut source = h.source_label().to_string();
                if h.link.is_some() {
                    source = format!("Paired · {source}");
                }
                if matches!(h.source, Source::Saved | Source::Config) {
                    if let Some(d) = self
                        .hosts_ui
                        .discovered
                        .borrow()
                        .iter()
                        .find(|d| same_discovered(&h, d))
                    {
                        source.push_str(&format!(" · Found by {}", d.source_label()));
                    }
                }
                let mac_opt = ammonite_ssh_config::wake::known_mac(&self.store, &h);
                let hid = h.stable_id();
                let is_waking = self.hosts_ui.waking.borrow().contains_key(&hid);
                if is_waking {
                    source = format!("Waking {}… · {source}", h.name);
                }
                if let Some(mac) = &mac_opt {
                    source.push_str(&format!(" · MAC {mac}"));
                }
                let (row, outer) =
                    detail_row(&h.name, &[h.endpoint(), source], "network-server-symbolic");
                let check = gtk::CheckButton::new();
                check.set_valign(gtk::Align::Center);
                check.set_tooltip_text(Some("Select this host"));
                check.set_active(self.hosts_ui.selected.borrow().contains(&h));
                outer.prepend(&check);
                {
                    let ui = self.clone();
                    let h = h.clone();
                    check.connect_toggled(move |c| {
                        set_host_selected(&ui.hosts_ui.selected, &h, c.is_active(), || {
                            ui.update_host_status();
                        });
                    });
                }

                if let Some(mac) = mac_opt.clone() {
                    if is_waking {
                        let cancel_btn = gtk::Button::with_label("Cancel");
                        cancel_btn.set_valign(gtk::Align::Center);
                        let ui = self.clone();
                        let hid2 = hid.clone();
                        cancel_btn.connect_clicked(move |_| ui.cancel_wake(&hid2));
                        outer.append(&cancel_btn);
                    } else {
                        let wake_btn = gtk::Button::with_label("Wake");
                        wake_btn.set_valign(gtk::Align::Center);
                        wake_btn.set_tooltip_text(Some("Send Wake-on-LAN without blocking the app"));
                        let ui = self.clone();
                        let h2 = h.clone();
                        let mac2 = mac.clone();
                        wake_btn.connect_clicked(move |_| ui.start_wake(h2.clone(), mac2.clone()));
                        outer.append(&wake_btn);
                    }
                }
                if h.link.is_some() {
                    outer.append(&self.manage_button(&h));
                    self.hosts_ui.page.list.append(&row);
                    continue;
                }
                if let Some(p) = self.link_ui.peer_at(&h.address, &all) {
                    outer.append(&self.pair_button(p));
                }
                if matches!(h.source, Source::Avahi | Source::Scan) {
                    let save = icon_button("list-add-symbolic", "Save Host");
                    let ui = self.clone();
                    let h2 = h.clone();
                    save.connect_clicked(move |_| ui.add_host_dialog(Some(h2.clone())));
                    outer.append(&save);
                } else if h.source == Source::Saved {
                    let remove = icon_button("user-trash-symbolic", "Remove Saved Host");
                    let ui = self.clone();
                    let h2 = h.clone();
                    remove.connect_clicked(move |_| {
                        let h3 = h2.clone();
                        ui.confirm(
                            &format!("Remove “{}”?", h2.name),
                            "This removes the saved host from the list. Keys on the remote host are not changed.",
                            "Remove",
                            move |ui| match ui.store.remove_saved_host(&h3) {
                                Ok(()) => ui.refresh_hosts(),
                                Err(e) => ui.error("Cannot Remove Host", &e),
                            },
                        );
                    });
                    outer.append(&remove);
                }
                self.hosts_ui.page.list.append(&row);
            }
        });
        self.update_host_status();
    }

    fn update_host_status(&self) {
        if self.hosts_ui.scanning.get() {
            return;
        }
        let n = self.hosts_ui.selected.borrow().len();
        let s = match n {
            0 => "Select hosts to distribute a key.".to_string(),
            1 => "1 host selected.".to_string(),
            n => format!("{n} hosts selected."),
        };
        self.hosts_ui.status.set_text(&s);
    }

    pub(super) fn discover_hosts(self: &U, active_scan: bool) {
        if self.hosts_ui.scanning.get() {
            return;
        }
        self.hosts_ui.started.set(true);
        self.hosts_ui.scanning.set(true);
        self.hosts_ui.status.set_text(if active_scan {
            "Scanning the local network…"
        } else {
            "Looking for SSH servers with Avahi…"
        });
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = if active_scan {
                discovery::scan_lan()
            } else {
                discovery::browse_avahi()
            };
            let _ = tx.send(r);
        });
        let ui = self.clone();
        glib::timeout_add_local(Duration::from_millis(80), move || {
            let r = match rx.try_recv() {
                Ok(r) => r,
                Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                Err(_) => Err("Discovery stopped unexpectedly.".into()),
            };
            ui.hosts_ui.scanning.set(false);
            match r {
                Ok(found) => {
                    {
                        let mut d = ui.hosts_ui.discovered.borrow_mut();
                        // Keep previous scan results when refreshing passive discovery.
                        if active_scan {
                            d.retain(|h| h.source != Source::Scan);
                        } else {
                            d.retain(|h| h.source != Source::Avahi);
                        }
                        for h in found {
                            if let Some(i) = d.iter().position(|o| same_discovered(o, &h)) {
                                if h.source == Source::Avahi {
                                    d[i] = h;
                                }
                            } else {
                                d.push(h);
                            }
                        }
                    }
                    ui.refresh_hosts();
                }
                Err(e) => {
                    ui.update_host_status();
                    ui.hosts_ui.status.set_text(&e);
                }
            }
            glib::ControlFlow::Break
        });
    }

    pub(super) fn add_host_dialog(self: &U, existing: Option<Host>) {
        let f = Form::new("Add Host", "Add");
        let initial =
            existing.unwrap_or_else(|| Host::new("", "", 22, &local_user(), Source::Saved));
        let name = f.entry(
            "Name (optional)",
            if initial.name == initial.address {
                ""
            } else {
                &initial.name
            },
        );
        let address = f.entry("Hostname or IP Address", &initial.address);
        let port = f.entry("Port", &initial.port.to_string());
        let user = f.entry("User", &initial.user);
        let known_mac = if initial.address.is_empty() {
            String::new()
        } else {
            ammonite_ssh_config::wake::known_mac(&self.store, &initial).unwrap_or_default()
        };
        let mac = f.entry("MAC Address (optional)", &known_mac);
        mac.set_placeholder_text(Some("f8:b1:56:cc:79:14"));
        let ui = self.clone();
        let ff = f.clone();
        f.submit.connect_clicked(move |_| {
            let result = (|| {
                let p = parse_port(&port.text())?;
                let a = address.text().trim().to_string();
                let n = name.text().trim().to_string();
                let mut h = Host::new(
                    if n.is_empty() { &a } else { &n },
                    &a,
                    p,
                    user.text().trim(),
                    Source::Saved,
                );
                let entered = mac.text().trim().to_string();
                if !entered.is_empty() {
                    h.mac = Some(
                        ammonite_ssh_config::mac_config::normalize(&entered).ok_or_else(|| {
                            "Enter a MAC address such as f8:b1:56:cc:79:14, or leave it empty."
                                .to_string()
                        })?,
                    );
                }
                if let Some(m) = &h.mac {
                    if let Some(existing) = ammonite_ssh_config::wake::known_mac(&ui.store, &h) {
                        if &existing != m {
                            return Err(format!(
                                "This host already has MAC address {existing}. Leave the MAC field empty or enter the saved address."
                            ));
                        }
                    }
                }
                ui.store.save_host(&h)?;
                if let Some(m) = &h.mac {
                    ammonite_ssh_config::wake::record_manual_mac(&ui.store, &h, m)?;
                }
                Ok(())
            })();
            match result {
                Ok(()) => {
                    ff.dialog.close();
                    ui.refresh_hosts();
                    ui.toast("Host saved");
                }
                Err(e) => ff.show_error(&e),
            }
        });
        f.dialog.present(Some(&self.window));
    }

    pub(super) fn distribute_dialog(self: &U, regenerate: bool) {
        let hosts = self.hosts_ui.selected.borrow().clone();
        if hosts.is_empty() {
            self.error("No Hosts Selected", "Select one or more hosts first.");
            return;
        }
        let keys: Vec<KeyInfo> = self
            .key_data
            .borrow()
            .iter()
            .filter(|k| k.has_private && k.public_key.is_some())
            .cloned()
            .collect();
        if keys.is_empty() {
            self.error("No SSH Keys", "Create or import a private SSH key first.");
            return;
        }
        let f = Form::new(
            if regenerate {
                "Regenerate and Distribute Key"
            } else {
                "Distribute Existing Key"
            },
            "Continue",
        );
        let labels: Vec<String> = keys
            .iter()
            .map(|k| format!("{} — {}", k.name, k.fingerprint))
            .collect();
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        let choice = gtk::DropDown::from_strings(&refs);
        f.field("Key", &choice);
        let current = f.password("Current Key Passphrase (if encrypted)");
        let new_pass = gtk::PasswordEntry::builder()
            .show_peek_icon(true)
            .activates_default(true)
            .build();
        let confirm_pass = gtk::PasswordEntry::builder()
            .show_peek_icon(true)
            .activates_default(true)
            .build();
        let local = gtk::CheckButton::with_label(
            "Also replace the old key in this computer’s authorized keys",
        );
        local.set_active(true);
        if regenerate {
            f.field("New Key Passphrase (optional)", &new_pass);
            f.field("Confirm New Key Passphrase", &confirm_pass);
            f.body.append(&local);
        }
        let names = hosts
            .iter()
            .map(|h| format!("• {} ({})", h.name, h.endpoint()))
            .collect::<Vec<_>>()
            .join("\n");
        f.field("Selected Hosts", &text_label(&names));

        let ui = self.clone();
        let ff = f.clone();
        f.submit.connect_clicked(move |_| {
            let Some(key) = keys.get(choice.selected() as usize).cloned() else { return };
            let pass = secret(&current);
            let np = secret(&new_pass);
            if regenerate && *np != *secret(&confirm_pass) {
                ff.show_error("The new passphrases do not match.");
                return;
            }
            let host_list = hosts.iter().map(|h| h.name.clone()).collect::<Vec<_>>().join(", ");
            let (heading, body, action) = if regenerate {
                (
                    format!("Regenerate “{}”?", key.name),
                    format!(
                        "A new Ed25519 key will be installed on: {host_list}. After login with the new key is verified on every selected host, the previous key will be removed from those hosts and archived on this computer. If any host fails, the previous key remains active. Hosts that are not selected will keep the previous key."
                    ),
                    "Regenerate and Distribute",
                )
            } else {
                (
                    format!("Distribute “{}”?", key.name),
                    format!("Add this public key to the authorized keys on: {host_list}."),
                    "Distribute",
                )
            };
            let d = adw::AlertDialog::new(Some(&heading), Some(&body));
            d.set_heading_use_markup(false);
            d.set_body_use_markup(false);
            d.add_response("cancel", "Cancel");
            d.add_response("go", action);
            d.set_response_appearance("go", adw::ResponseAppearance::Suggested);
            d.set_default_response(Some("cancel"));
            d.set_close_response("cancel");
            let ui2 = ui.clone();
            let ff2 = ff.clone();
            let hosts2 = hosts.clone();
            let swap = local.is_active();
            d.connect_response(None, move |_, response| {
                if response != "go" {
                    return;
                }
                ff2.dialog.close();
                let action = if regenerate {
                    Action::Regenerate { new_passphrase: np.clone(), swap_local_authorized: swap }
                } else {
                    Action::Distribute
                };
                ui2.start_distribution(key.clone(), pass.clone(), hosts2.clone(), action);
            });
            d.present(Some(&ui.window));
        });
        f.dialog.present(Some(&self.window));
    }

    fn start_distribution(
        self: &U,
        key: KeyInfo,
        pass: Zeroizing<String>,
        hosts: Vec<Host>,
        action: Action,
    ) {
        if self.busy.get() {
            return;
        }
        self.busy.set(true);
        let progress = adw::AlertDialog::new(
            Some("Distributing Key"),
            Some("Connecting to the selected hosts…"),
        );
        progress.set_can_close(false);
        progress.present(Some(&self.window));

        let (tx, rx) = mpsc::channel::<Message>();
        let store = self.store.clone();
        std::thread::spawn(move || {
            let mut interaction = ChannelInteraction { tx: tx.clone() };
            let result = remote::run(&store, &key, &pass, &hosts, action, &mut interaction);
            let _ = tx.send(Message::Done(result));
        });

        let ui = self.clone();
        glib::timeout_add_local(Duration::from_millis(80), move || loop {
            match rx.try_recv() {
                Ok(Message::Trust(check, reply)) => show_trust(&ui, check, reply),
                Ok(Message::Hardware(host, old, new, reply)) => {
                    show_hardware(&ui, host, old, new, reply)
                }
                Ok(Message::Progress(text)) => {
                    progress.set_body(&text);
                    ui.hosts_ui.status.set_text(&text);
                }
                Ok(Message::Password(host, reply)) => show_password(&ui, host, reply),
                Ok(Message::Done(result)) => {
                    progress.force_close();
                    ui.busy.set(false);
                    ui.refresh();
                    ui.refresh_hosts();
                    match result {
                        Ok(report) => {
                            let mut body = report.summary;
                            for r in report.results {
                                body.push_str(&format!(
                                    "\n\n{} {}: {}",
                                    if r.ok { "✓" } else { "✗" },
                                    r.host,
                                    r.message
                                ));
                            }
                            ui.error(
                                if report.success {
                                    "Distribution Complete"
                                } else {
                                    "Distribution Needs Attention"
                                },
                                &body,
                            );
                        }
                        Err(e) => ui.error("Cannot Distribute Key", &e),
                    }
                    return glib::ControlFlow::Break;
                }
                Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    progress.force_close();
                    ui.busy.set(false);
                    ui.refresh();
                    ui.error(
                        "Cannot Distribute Key",
                        "The distribution stopped unexpectedly.",
                    );
                    return glib::ControlFlow::Break;
                }
            }
        });
    }

    fn notify_desktop(self: &U, id: &str, title: &str, body: &str) {
        if let Some(app) = self.window.application() {
            let n = gio::Notification::new(title);
            n.set_body(Some(body));
            app.send_notification(Some(id), &n);
        }
    }

    pub(super) fn cancel_wake(self: &U, host_id: &str) {
        if let Some(flag) = self.hosts_ui.waking.borrow_mut().remove(host_id) {
            flag.store(true, Ordering::SeqCst);
        }
        self.refresh_hosts();
    }

    pub(super) fn start_wake(self: &U, host: Host, mac: String) {
        let hid = host.stable_id();
        if self.hosts_ui.waking.borrow().contains_key(&hid) {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.hosts_ui.waking.borrow_mut().insert(hid.clone(), cancel.clone());
        self.refresh_hosts();

        let store = self.store.clone();
        let h_bg = host.clone();
        let mac_bg = mac.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = ammonite_ssh_config::wake::wake_with_backoff(
                &mac_bg,
                ammonite_ssh_config::wake::DEFAULT_BACKOFF,
                &cancel,
                &mut || ammonite_ssh_config::wake::reachable(&h_bg),
                &mut |m| ammonite_ssh_config::wake::send_for_host(&store, &h_bg, m),
            );
            let _ = tx.send(res);
        });

        let ui = self.clone();
        let name = host.name.clone();
        glib::timeout_add_local(Duration::from_millis(150), move || {
            match rx.try_recv() {
                Ok(res) => {
                    ui.hosts_ui.waking.borrow_mut().remove(&hid);
                    ui.refresh_hosts();
                    match res {
                        Ok(ammonite_ssh_config::wake::WakeOutcome::Awake) => {
                            let msg = format!("{name} is awake and reachable.");
                            ui.toast(&msg);
                            ui.notify_desktop(&format!("wake-{hid}"), &format!("{name} is awake"), &msg);
                        }
                        Ok(ammonite_ssh_config::wake::WakeOutcome::TimedOut) => {
                            let msg = format!("{name} did not respond after 15 minutes.");
                            ui.toast(&msg);
                            ui.notify_desktop(&format!("wake-{hid}"), &format!("Could not wake {name}"), &msg);
                        }
                        Ok(ammonite_ssh_config::wake::WakeOutcome::Cancelled) => {
                            ui.toast(&format!("Cancelled waking {name}."));
                        }
                        Err(e) => {
                            ui.error("Cannot Wake Host", &e);
                        }
                    }
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    ui.hosts_ui.waking.borrow_mut().remove(&hid);
                    ui.refresh_hosts();
                    glib::ControlFlow::Break
                }
            }
        });
    }
}

enum Message {
    Trust(HostCheck, mpsc::Sender<bool>),
    Hardware(Host, String, String, mpsc::Sender<bool>),
    Progress(String),
    Password(Host, mpsc::Sender<Option<Zeroizing<String>>>),
    Done(ammonite_ssh_config::Result<remote::Report>),
}

struct ChannelInteraction {
    tx: mpsc::Sender<Message>,
}

impl Interaction for ChannelInteraction {
    fn trust(&mut self, check: &HostCheck) -> bool {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Message::Trust(check.clone(), tx)).is_err() {
            return false;
        }
        rx.recv().unwrap_or(false)
    }

    fn hardware_changed(&mut self, host: &Host, old: &str, new: &str) -> bool {
        let (tx, rx) = mpsc::channel();
        if self
            .tx
            .send(Message::Hardware(
                host.clone(),
                old.to_string(),
                new.to_string(),
                tx,
            ))
            .is_err()
        {
            return false;
        }
        rx.recv().unwrap_or(false)
    }

    fn progress(&mut self, message: &str) {
        let _ = self.tx.send(Message::Progress(message.to_string()));
    }

    fn password(&mut self, host: &Host) -> Option<Zeroizing<String>> {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Message::Password(host.clone(), tx)).is_err() {
            return None;
        }
        rx.recv().ok().flatten()
    }
}

fn show_trust(ui: &U, check: HostCheck, reply: mpsc::Sender<bool>) {
    let new = format!("{} {}", check.pinned.key_type, check.pinned.fingerprint);
    let changed = check.trust == Trust::Changed;
    let (heading, body) = if changed {
        let old = check
            .old
            .iter()
            .map(|k| format!("{} {}", k.key_type, k.fingerprint))
            .collect::<Vec<_>>()
            .join("\n");
        (
            "Host Key Changed",
            format!(
                "The SSH host key for {} has changed. This can happen after reinstalling the server, but it can also mean that someone is intercepting the connection.\n\nPrevious fingerprint:\n{}\n\nNew fingerprint:\n{}\n\nOnly replace the saved key if you have verified the new fingerprint.",
                check.host.endpoint(),
                old,
                new
            ),
        )
    } else {
        (
            "Trust This Host?",
            format!(
                "This is the first connection to {}.\n\nHost key fingerprint:\n{}\n\nVerify this fingerprint before trusting the host.",
                check.host.endpoint(),
                new
            ),
        )
    };
    let d = adw::AlertDialog::new(Some(heading), Some(&body));
    d.set_heading_use_markup(false);
    d.set_body_use_markup(false);
    d.add_response("cancel", "Cancel");
    d.add_response(
        "trust",
        if changed {
            "Replace Host Key"
        } else {
            "Trust and Continue"
        },
    );
    d.set_response_appearance(
        "trust",
        if changed {
            adw::ResponseAppearance::Destructive
        } else {
            adw::ResponseAppearance::Suggested
        },
    );
    d.set_default_response(Some("cancel"));
    d.set_close_response("cancel");
    d.connect_response(None, move |_, r| {
        let _ = reply.send(r == "trust");
    });
    d.present(Some(&ui.window));
}

fn show_hardware(ui: &U, host: Host, old: String, new: String, reply: mpsc::Sender<bool>) {
    let body = format!(
        "The MAC address of {} does not match the saved address. The network adapter or the machine at this address may have changed.\n\nSaved MAC address:\n{old}\n\nCurrent MAC address:\n{new}\n\nOnly update the saved address if you recognize this change.",
        host.endpoint()
    );
    let d = adw::AlertDialog::new(Some("Hardware Changed"), Some(&body));
    d.set_heading_use_markup(false);
    d.set_body_use_markup(false);
    d.add_response("cancel", "Abort");
    d.add_response("update", "Update MAC and Continue");
    d.set_response_appearance("update", adw::ResponseAppearance::Destructive);
    d.set_default_response(Some("cancel"));
    d.set_close_response("cancel");
    d.connect_response(None, move |_, r| {
        let _ = reply.send(r == "update");
    });
    d.present(Some(&ui.window));
}

fn show_password(ui: &U, host: Host, reply: mpsc::Sender<Option<Zeroizing<String>>>) {
    let d = adw::AlertDialog::new(
        Some("Login Password"),
        Some(&format!(
            "Enter the password for {} to install the SSH key.",
            host.endpoint()
        )),
    );
    d.set_body_use_markup(false);
    let entry = gtk::PasswordEntry::builder()
        .show_peek_icon(true)
        .activates_default(true)
        .build();
    d.set_extra_child(Some(&entry));
    d.add_response("cancel", "Cancel");
    d.add_response("login", "Log In");
    d.set_response_appearance("login", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("login"));
    d.set_close_response("cancel");
    d.connect_response(None, move |_, r| {
        if r == "login" {
            let _ = reply.send(Some(secret(&entry)));
        } else {
            let _ = reply.send(None);
        }
    });
    d.present(Some(&ui.window));
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn toggling_hosts_releases_selection_before_updating_status() {
        let selected = RefCell::new(Vec::new());
        let a = Host::new("a", "192.0.2.10", 22, "alice", Source::Config);
        let b = Host::new("b", "fd00::2", 22, "bob", Source::Saved);
        let seen = RefCell::new(Vec::new());
        for (h, active) in [(&a, true), (&b, true), (&a, true), (&a, false), (&b, false)] {
            set_host_selected(&selected, h, active, || {
                seen.borrow_mut().push(selected.borrow().clone());
            });
        }
        assert_eq!(
            *seen.borrow(),
            vec![
                vec![a.clone()],
                vec![a.clone(), b.clone()],
                vec![b.clone(), a.clone()],
                vec![b.clone()],
                vec![],
            ]
        );
    }
}
