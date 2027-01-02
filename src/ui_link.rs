//! Sharing controls on the Hosts page.
use super::*;
use crate::linkctl;
use ammonite_ssh_config::hosts::Host;
use ammonite_ssh_config::link::{cap_label, Edge, Pairing, Peer, Status, Transport, CAPS};
use serde_json::{json, Value};

pub(super) struct LinkUi {
    pub status: RefCell<Option<Status>>,
    bar: gtk::Box,
    share: gtk::Switch,
    receive: gtk::Switch,
    blocked: gtk::Button,
    by_address: gtk::Button,
    note: gtk::Label,
    syncing: Cell<bool>,
    sub: RefCell<Option<gio::SignalSubscription>>,
    shown_request: RefCell<String>,
}

const SHARES: [&str; 4] = ["public", "documents", "both", "none"];
const SHARE_LABELS: [&str; 4] = ["Public", "Documents", "Public and Documents", "Nothing"];

fn form(title: &str, action: &str) -> Rc<Form> {
    let f = Form::new(title, action);
    f.body.set_spacing(10);
    f.body.set_size_request(440, -1);
    f
}

fn spaced(c: &str) -> String {
    if c.len() == 6 && c.is_ascii() {
        format!("{} {}", &c[..3], &c[3..])
    } else {
        c.into()
    }
}

fn switch_row(title: &str, note: &str, on: bool, enabled: bool) -> (gtk::Box, gtk::Switch) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
    text.set_hexpand(true);
    text.append(&text_label(title));
    if !note.is_empty() {
        let n = text_label(note);
        n.add_css_class("dim-label");
        n.add_css_class("caption");
        text.append(&n);
    }
    let s = gtk::Switch::new();
    s.set_active(on);
    s.set_valign(gtk::Align::Center);
    s.update_property(&[gtk::accessible::Property::Label(title)]);
    row.append(&text);
    row.append(&s);
    row.set_sensitive(enabled);
    (row, s)
}

fn labelled(label: &str, w: &impl IsA<gtk::Widget>) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    b.append(&gtk::Label::new(Some(label)));
    w.set_valign(gtk::Align::Center);
    b.append(w);
    b
}

impl LinkUi {
    pub fn new(page: &Page) -> Self {
        let bar = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 18);
        let (share, receive) = (gtk::Switch::new(), gtk::Switch::new());
        row.append(&labelled("Sharing", &share));
        row.append(&labelled("Accept pairing requests", &receive));
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        row.append(&spacer);
        let blocked = gtk::Button::with_label("Blocked…");
        let by_address = gtk::Button::with_label("Pair by Address…");
        row.append(&blocked);
        row.append(&by_address);
        bar.append(&row);
        let note = single_label("");
        note.add_css_class("dim-label");
        note.add_css_class("caption");
        bar.append(&note);
        let clamp = adw::Clamp::builder().maximum_size(900).child(&bar).build();
        clamp.set_margin_start(18);
        clamp.set_margin_end(18);
        clamp.set_margin_bottom(12);
        page.root
            .insert_child_after(&clamp, page.root.first_child().as_ref());
        bar.set_visible(false);
        Self {
            status: RefCell::new(None),
            bar,
            share,
            receive,
            blocked,
            by_address,
            note,
            syncing: Cell::new(false),
            sub: RefCell::new(None),
            shown_request: RefCell::new(String::new()),
        }
    }

    pub fn peer_at(&self, address: &str, hosts: &[Host]) -> Option<Peer> {
        self.unpaired(hosts)
            .into_iter()
            .find(|p| p.address == address)
    }

    pub fn unpaired(&self, hosts: &[Host]) -> Vec<Peer> {
        let s = self.status.borrow();
        let Some(s) = s.as_ref() else {
            return Vec::new();
        };
        s.peers
            .iter()
            .filter(|p| {
                !hosts
                    .iter()
                    .any(|h| h.link.as_ref().is_some_and(|l| l.peer_id == p.id))
            })
            .cloned()
            .collect()
    }
}

fn format_cert_status(valid_until: u64) -> String {
    let now = ammonite_ssh_config::ca::now_unix();
    if valid_until == 0 {
        "Not issued yet".into()
    } else if valid_until <= now {
        "Expired".into()
    } else {
        let rem = valid_until - now;
        if rem >= 3600 {
            format!("Valid ({}h {}m left)", rem / 3600, (rem % 3600) / 60)
        } else {
            format!("Valid ({}m left)", (rem / 60).max(1))
        }
    }
}

impl Ui {
    fn link_call(self: &U, op: &str, args: Value) -> Option<Value> {
        let r = linkctl::call(op, args);
        self.sync_link();
        r.map_err(|e| self.error("Chain Link", &e)).ok()
    }

    fn link_call_async(
        self: &U,
        op: &'static str,
        args: Value,
        on_done: impl FnOnce(U, ammonite_ssh_config::Result<Value>) + 'static,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(linkctl::call(op, args));
        });
        let ui = self.clone();
        let mut on_done = Some(on_done);
        glib::timeout_add_local(Duration::from_millis(50), move || {
            match rx.try_recv() {
                Ok(r) => {
                    ui.sync_link();
                    if let Some(cb) = on_done.take() {
                        cb(ui.clone(), r);
                    }
                    glib::ControlFlow::Break
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => glib::ControlFlow::Break,
            }
        });
    }

    pub(super) fn start_link(self: &U) {
        let l = &self.link_ui;
        for (sw, op) in [(&l.share, "sharing"), (&l.receive, "receive")] {
            let ui = self.clone();
            sw.connect_active_notify(move |s| {
                if !ui.link_ui.syncing.get() {
                    ui.link_call(op, json!({"on": s.is_active()}));
                }
            });
        }
        let ui = self.clone();
        l.blocked.connect_clicked(move |_| ui.blocked_dialog());
        let ui = self.clone();
        l.by_address.connect_clicked(move |_| ui.pair_dialog(None));
        if let Ok(c) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) {
            let ui = self.clone();
            let sub = c.subscribe_to_signal(
                Some(linkctl::NAME),
                Some(linkctl::LINK),
                Some("Changed"),
                Some(linkctl::PATH),
                None,
                gio::DBusSignalFlags::NONE,
                move |_| ui.sync_link(),
            );
            *l.sub.borrow_mut() = Some(sub);
        }
        self.sync_link();
    }

    pub(super) fn sync_link(self: &U) {
        let l = &self.link_ui;
        let new = linkctl::status().ok();
        let old = l.status.replace(new.clone());
        l.bar.set_visible(new.is_some());
        let Some(s) = new else { return };
        l.syncing.set(true);
        l.share.set_active(s.sharing);
        l.receive.set_active(s.receive);
        l.syncing.set(false);
        l.receive.set_sensitive(s.sharing);
        l.by_address.set_sensitive(s.sharing);
        l.blocked.set_visible(!s.blocked.is_empty());
        let note = if !s.error.is_empty() {
            s.error.clone()
        } else if !s.input_error.is_empty() {
            s.input_error.clone()
        } else if !s.sharing {
            "Sharing is off. This computer is hidden from the network.".into()
        } else if s.announced {
            format!("Visible on the local network as {}.", s.name)
        } else if !s.listening {
            "Not visible: pairing requests are off and no host is paired.".into()
        } else {
            "Sharing is on.".into()
        };
        l.note.set_text(&note);
        let saved = self.store.all_saved_hosts().unwrap_or_default();
        let stale = {
            let shown = self.hosts_ui.hosts.borrow();
            saved.iter().any(|h| !shown.contains(h))
        };
        if stale || old.as_ref().map(|o| &o.peers) != Some(&s.peers) {
            self.refresh_hosts();
        }
        if let Some(p) = s.pairing {
            if p.active() && !p.outgoing && *l.shown_request.borrow() != p.request {
                self.pairing_dialog(&p.request);
            }
        }
    }

    pub(super) fn pair_button(self: &U, p: Peer) -> gtk::Button {
        let b = gtk::Button::with_label("Pair…");
        b.set_valign(gtk::Align::Center);
        b.add_css_class("suggested-action");
        let ui = self.clone();
        b.connect_clicked(move |_| ui.pair_dialog(Some(p.clone())));
        b
    }

    pub(super) fn peer_row(self: &U, p: Peer) -> gtk::ListBoxRow {
        let (row, outer) = detail_row(
            &p.name,
            &[
                format!("{} · {}", p.host, p.address),
                "Chain Link · Not paired".into(),
            ],
            "computer-symbolic",
        );
        outer.append(&self.pair_button(p));
        row
    }

    fn pair_dialog(self: &U, peer: Option<Peer>) {
        let title = peer.as_ref().map_or("Pair by Address".to_string(), |p| {
            format!("Pair with {}", p.name)
        });
        let f = form(&title, "Pair");
        let addr = peer.is_none().then(|| f.entry("IPv4 Address", ""));
        f.body.append(&text_label("Choose what to share. Someone at the other computer must press its power button to accept."));
        let avail = self
            .link_ui
            .status
            .borrow()
            .as_ref()
            .map(|s| s.available.clone())
            .unwrap_or_default();
        let mut checks = Vec::new();
        for c in CAPS {
            let ok = avail.iter().any(|a| a == c)
                && peer.as_ref().is_none_or(|p| p.caps.iter().any(|x| x == c));
            let label = if ok && c == "input" {
                format!("{} (control it from this computer)", cap_label(c))
            } else if ok {
                cap_label(c).to_string()
            } else if c == "input" {
                format!("{} (needs Lan Mouse)", cap_label(c))
            } else {
                format!("{} (coming soon)", cap_label(c))
            };
            let cb = gtk::CheckButton::with_label(&label);
            cb.set_active(ok);
            cb.set_sensitive(ok);
            f.body.append(&cb);
            checks.push((c, cb));
        }
        let share_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let share_label = text_label("Folders to share with it");
        share_label.set_hexpand(true);
        share_label.set_xalign(0.0);
        let share = gtk::DropDown::from_strings(&SHARE_LABELS);
        share.set_valign(gtk::Align::Center);
        share.update_property(&[gtk::accessible::Property::Label("Folders to share with it")]);
        share_row.append(&share_label);
        share_row.append(&share);
        f.body.append(&share_row);
        let (ui, ff) = (self.clone(), f.clone());
        f.submit.connect_clicked(move |_| {
            let target = match (&peer, &addr) {
                (Some(p), _) => p.id.clone(),
                (_, Some(e)) => e.text().trim().to_string(),
                _ => return,
            };
            let caps: Vec<&str> = checks
                .iter()
                .filter(|(_, c)| c.is_active())
                .map(|(n, _)| *n)
                .collect();
            let offer = SHARES.get(share.selected() as usize).copied().unwrap_or("public");
            match linkctl::call("pair", json!({"target": target, "caps": caps, "share": offer})) {
                Ok(v) => {
                    ff.dialog.close();
                    ui.pairing_dialog(v["request"].as_str().unwrap_or(""));
                }
                Err(e) => ff.show_error(&e),
            }
        });
        f.dialog.present(Some(&self.window));
    }

    fn pairing_dialog(self: &U, request: &str) {
        *self.link_ui.shown_request.borrow_mut() = request.to_string();
        let f = form("Pairing", "Confirm PIN");
        f.submit.set_visible(false);
        let head = text_label("");
        head.add_css_class("title-2");
        head.set_xalign(0.5);
        let code = text_label("");
        code.add_css_class("title-1");
        code.set_xalign(0.5);
        code.set_selectable(true);
        let body = text_label("");
        body.set_xalign(0.5);
        body.set_justify(gtk::Justification::Center);
        let pin = gtk::Entry::new();
        pin.set_placeholder_text(Some("Six-digit PIN"));
        pin.set_activates_default(true);
        pin.set_visible(false);
        let block = gtk::Button::with_label("Block This Device");
        block.set_visible(false);
        for w in [
            head.upcast_ref::<gtk::Widget>(),
            code.upcast_ref(),
            body.upcast_ref(),
            pin.upcast_ref(),
            block.upcast_ref(),
        ] {
            f.body.append(w);
        }
        let req = request.to_string();
        let done = Rc::new(Cell::new(false));
        {
            let (ff, req, pin) = (f.clone(), req.clone(), pin.clone());
            f.submit.connect_clicked(move |b| {
                match linkctl::call("pin", json!({"request": req, "pin": pin.text().as_str()})) {
                    Ok(_) => b.set_sensitive(false),
                    Err(e) => ff.show_error(&e),
                }
            });
        }
        {
            let req = req.clone();
            block.connect_clicked(move |_| {
                let _ = linkctl::call("block", json!({"request": req}));
            });
        }
        {
            let (req, done) = (req.clone(), done.clone());
            f.dialog.connect_closed(move |_| {
                if !done.replace(true) {
                    let _ = linkctl::call("cancel", json!({"request": req}));
                }
            });
        }
        let (ui, ff) = (self.clone(), f.clone());
        let last: RefCell<Option<Pairing>> = RefCell::new(None);
        let render = move || -> bool {
            let p = linkctl::status()
                .ok()
                .and_then(|s| s.pairing)
                .filter(|p| p.request == req);
            let Some(p) = p else {
                done.set(true);
                ff.dialog.force_close();
                return false;
            };
            if last.borrow().as_ref() == Some(&p) {
                return true;
            }
            *last.borrow_mut() = Some(p.clone());
            let power_prompt = p.active() && p.method == "button";
            let mut frame: gtk::Widget = ff.body.clone().upcast();
            while let Some(parent) = frame.parent() {
                if parent == *ff.dialog.upcast_ref::<gtk::Widget>() {
                    break;
                }
                frame = parent;
            }
            {
                let frame = frame;
                if power_prompt {
                    if let Some(display) = gtk::gdk::Display::default() {
                        POWER_PROMPT_CSS.with(|loaded| {
                            if !loaded.replace(true) {
                                let css = gtk::CssProvider::new();
                                css.load_from_string(
                                    ".chain-link-power-prompt { border: 3px solid #e01b24; border-radius: 12px; }"
                                );
                                gtk::style_context_add_provider_for_display(
                                    &display,
                                    &css,
                                    gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
                                );
                            }
                        });
                    }
                    frame.add_css_class("chain-link-power-prompt");
                } else {
                    frame.remove_css_class("chain-link-power-prompt");
                }
            }
            if !p.active() {
                done.set(true);
                ui.refresh_hosts();
                if p.state == "paired" || (!p.outgoing && p.state != "failed") {
                    ff.dialog.force_close();
                    ui.toast(&p.message);
                } else {
                    head.set_text("Not paired");
                    code.set_visible(false);
                    pin.set_visible(false);
                    block.set_visible(false);
                    ff.submit.set_visible(false);
                    ff.cancel.set_label("Close");
                    body.set_text(&p.message);
                }
                return false;
            }
            if p.state == "connecting" {
                head.set_text(&format!("Contacting {}…", p.peer_name));
            } else if !p.outgoing {
                head.set_text("Pairing request");
                code.set_text(&spaced(if p.method == "pin" { &p.pin } else { &p.code }));
                body.set_text(p.body.split_once('\n').map_or(p.body.as_str(), |x| x.1));
                ff.cancel.set_label("Decline");
                block.set_visible(true);
            } else if p.method == "pin" {
                head.set_text(&format!("Enter the PIN shown on {}", p.peer_name));
                body.set_text(&format!("{} has no usable power button. Type the PIN from its screen within {} seconds.", p.peer_name, p.seconds));
                pin.set_visible(true);
                ff.submit.set_visible(true);
                pin.grab_focus();
            } else {
                head.set_text(&format!("Confirm on {}", p.peer_name));
                code.set_text(&spaced(&p.code));
                body.set_text(&format!(
                    "Check that {} shows this code, then press its power button within {} seconds.",
                    p.peer_name, p.seconds
                ));
            }
            true
        };
        if render() {
            f.dialog.present(Some(&self.window));
            let d = f.dialog.clone();
            glib::timeout_add_local(Duration::from_millis(300), move || {
                if d.parent().is_some() && render() {
                    glib::ControlFlow::Continue
                } else {
                    glib::ControlFlow::Break
                }
            });
        }
    }

    fn blocked_dialog(self: &U) {
        let f = form("Blocked Devices", "Done");
        f.cancel.set_visible(false);
        let list = self
            .link_ui
            .status
            .borrow()
            .as_ref()
            .map(|s| s.blocked.clone())
            .unwrap_or_default();
        for b in list {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            let l = text_label(&format!("{} ({})", b.name, b.address));
            l.set_hexpand(true);
            let btn = gtk::Button::with_label("Unblock");
            row.append(&l);
            row.append(&btn);
            let (ui, r) = (self.clone(), row.clone());
            btn.connect_clicked(move |_| {
                if ui.link_call("unblock", json!({"id": b.id})).is_some() {
                    r.set_visible(false);
                }
            });
            f.body.append(&row);
        }
        let d = f.dialog.clone();
        f.submit.connect_clicked(move |_| {
            d.close();
        });
        f.dialog.present(Some(&self.window));
    }

    pub(super) fn manage_button(self: &U, h: &Host) -> gtk::Button {
        let b = gtk::Button::with_label("Sharing…");
        b.set_valign(gtk::Align::Center);
        let (ui, id) = (self.clone(), h.stable_id());
        b.connect_clicked(move |_| ui.manage_dialog(&id));
        b
    }

    pub(super) fn manage_dialog(self: &U, id: &str) {
        let Ok(Some(h)) = self.store.find_host(id) else {
            return;
        };
        let Some(l) = h.link.clone() else { return };
        let f = form(&h.name, "Done");
        f.cancel.set_visible(false);
        let fp: String = l.fingerprint.chars().take(24).collect();
        let info = text_label(&format!("{}\nFingerprint {fp}", h.endpoint()));
        info.add_css_class("dim-label");
        f.body.append(&info);
        let avail = self
            .link_ui
            .status
            .borrow()
            .as_ref()
            .map(|s| s.available.clone())
            .unwrap_or_default();
        let id = id.to_string();
        let wire = |s: &gtk::Switch, feature: &'static str| {
            let (ui, id) = (self.clone(), id.clone());
            s.connect_active_notify(move |s| {
                let v = if s.is_active() { "on" } else { "off" };
                ui.link_call("set", json!({"host": id, "feature": feature, "value": v}));
            });
        };
        for c in CAPS {
            let on = match c {
                "input" => l.sharing.input,
                "clipboard" => l.sharing.clipboard,
                "audio" => l.extra.get("audio_link").and_then(|v| v.as_str()) == Some("on"),
                "screen" => l.sharing.screen,
                _ => l.sharing.remote_workspace,
            };
            // Audio is a local choice made after pairing; it needs no pairing grant.
            let ready = c == "audio" || avail.iter().any(|a| a == c);
            let granted = c == "audio" || l.granted.iter().any(|g| g == c);
            let role = if l.input_control {
                format!("Control {} from this computer", h.name)
            } else {
                format!("Let {} control this computer", h.name)
            };
            let note = if !ready && c == "input" {
                "Needs Lan Mouse"
            } else if !ready {
                "Coming soon"
            } else if !granted {
                "Not approved when pairing"
            } else if c == "input" {
                role.as_str()
            } else if c == "audio" {
                "Use its speakers and microphone on this computer (off by default)"
            } else {
                ""
            };
            let trouble = if c == "input" && ready && granted && l.input_control {
                self.link_ui.status.borrow().as_ref().map(|s| s.input_error.clone()).unwrap_or_default()
            } else {
                String::new()
            };
            let note = if trouble.is_empty() { note } else { trouble.as_str() };
            let (row, s) = switch_row(cap_label(c), note, on, ready && granted);
            wire(&s, c);
            f.body.append(&row);
            if c == "input" && ready && granted && l.input_control {
                let (row, sw) = switch_row("Screen edge", "Move the pointer across this edge", false, true);
                sw.set_visible(false);
                let d = gtk::DropDown::from_strings(&["Right", "Left", "Top", "Bottom"]);
                d.set_valign(gtk::Align::Center);
                d.update_property(&[gtk::accessible::Property::Label("Screen edge")]);
                let cur = Edge::ALL.iter().position(|e| *e == l.input_edge).unwrap_or(0) as u32;
                d.set_selected(cur);
                let (ui, id, last) = (self.clone(), id.clone(), Cell::new(cur));
                d.connect_selected_notify(move |d| {
                    let n = d.selected();
                    let Some(e) = Edge::ALL.get(n as usize) else { return };
                    if n == last.get() {
                        return;
                    }
                    let args = json!({"host": id, "feature": "edge", "value": e.as_str()});
                    if ui.link_call("set", args).is_some() {
                        last.set(n);
                    } else {
                        d.set_selected(last.get());
                    }
                });
                row.append(&d);
                f.body.append(&row);
            }
        }
        let t = match l.transport {
            Transport::Auto => "Automatic",
            Transport::Direct => "Direct",
            Transport::Ssh => "SSH",
        };
        let (row, sw) = switch_row(
            "Transport",
            &format!("{t} · Choosing SSH is coming soon"),
            false,
            false,
        );
        sw.set_visible(false);
        f.body.append(&row);
        f.body
            .append(&gtk::Separator::new(gtk::Orientation::Horizontal));

        let (row, ssh) = switch_row(
            "Allow SSH shell access",
            &format!(
                "Lets {} sign in to your account on this computer with a full shell.",
                h.name
            ),
            l.ssh_shell_access,
            true,
        );
        f.body.append(&row);
        {
            let (ui, id, name) = (self.clone(), id.clone(), h.name.clone());
            let busy = Rc::new(Cell::new(false));
            ssh.connect_active_notify(move |s| {
                if busy.get() {
                    return;
                }
                let set = {
                    let (ui, id) = (ui.clone(), id.clone());
                    move |v: &str| {
                        ui.link_call("set", json!({"host": id, "feature": "ssh", "value": v}));
                    }
                };
                if !s.is_active() {
                    set("off");
                    return;
                }
                busy.set(true);
                s.set_active(false);
                busy.set(false);
                let (s, busy) = (s.clone(), busy.clone());
                ui.confirm(
                    &format!("Allow {name} full shell access?"),
                    "Anyone using that computer will be able to run commands as you on this one.",
                    "Allow",
                    move |_| {
                        busy.set(true);
                        s.set_active(true);
                        busy.set(false);
                        set("on");
                    },
                );
            });
        }
        let (restrict_row, restrict_sw) = switch_row(
            "Restrict to this computer's addresses",
            "Pin SSH certificates to this peer's known IP addresses (off by default so VPN works).",
            l.ssh_restrict_ip,
            true,
        );
        f.body.append(&restrict_row);
        {
            let (ui, id) = (self.clone(), id.clone());
            restrict_sw.connect_active_notify(move |s| {
                let v = if s.is_active() { "on" } else { "off" };
                ui.link_call_async(
                    "set",
                    json!({"host": id, "feature": "ssh-restrict", "value": v}),
                    |ui, r| {
                        if let Err(e) = r {
                            ui.error("Chain Link", &e);
                        }
                    },
                );
            });
        }

        let share_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let share_label = text_label("Folders to share with it");
        share_label.set_hexpand(true);
        share_label.set_xalign(0.0);
        let share = gtk::DropDown::from_strings(&SHARE_LABELS);
        share.set_valign(gtk::Align::Center);
        share.update_property(&[gtk::accessible::Property::Label("Folders to share with it")]);
        let current = l
            .extra
            .get("share_offer")
            .and_then(|v| v.as_str())
            .and_then(|v| SHARES.iter().position(|s| *s == v))
            .unwrap_or(0) as u32;
        share.set_selected(current);
        share_row.append(&share_label);
        share_row.append(&share);
        f.body.append(&share_row);
        let peer_offer = l
            .extra
            .get("share_peer_offer")
            .and_then(|v| v.as_str())
            .map(|v| match v {
                "public" => "Public",
                "documents" => "Documents",
                "both" => "Public and Documents",
                "none" => "nothing",
                _ => "unknown",
            });
        let peer_label = text_label(&match peer_offer {
            Some(p) => format!("It shares with this computer: {p}"),
            None => "It shares with this computer: not known yet".to_string(),
        });
        peer_label.add_css_class("dim-label");
        f.body.append(&peer_label);
        {
            let (ui, id, last) = (self.clone(), id.clone(), Cell::new(current));
            share.connect_selected_notify(move |d| {
                let n = d.selected();
                let Some(v) = SHARES.get(n as usize) else { return };
                if n == last.get() {
                    return;
                }
                last.set(n);
                ui.link_call_async("share", json!({"host": id, "offer": v}), |ui, r| {
                    if let Err(e) = r {
                        ui.error("Chain Link", &e);
                    }
                });
            });
        }

        let cert_label = text_label(&format!(
            "SSH certificate: {}",
            format_cert_status(l.cert_valid_until)
        ));
        cert_label.add_css_class("dim-label");
        f.body.append(&cert_label);

        let cert_btns = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let renew_btn = gtk::Button::with_label("Renew now");
        let revoke_btn = gtk::Button::with_label("Revoke");
        revoke_btn.add_css_class("destructive-action");
        cert_btns.append(&renew_btn);
        cert_btns.append(&revoke_btn);
        f.body.append(&cert_btns);
        {
            let (ui, id, lbl, btn) = (self.clone(), id.clone(), cert_label.clone(), renew_btn.clone());
            renew_btn.connect_clicked(move |_| {
                btn.set_sensitive(false);
                lbl.set_text("SSH certificate: Renewing…");
                let (lbl2, btn2) = (lbl.clone(), btn.clone());
                ui.link_call_async("cert_renew", json!({"host": id}), move |ui, r| {
                    btn2.set_sensitive(true);
                    match r {
                        Ok(v) => {
                            let ts = v["valid_until"].as_u64().unwrap_or(0);
                            lbl2.set_text(&format!("SSH certificate: {}", format_cert_status(ts)));
                            ui.toast("SSH certificate renewed.");
                        }
                        Err(e) => {
                            lbl2.set_text("SSH certificate: Renewal failed");
                            ui.error("Cannot Renew Certificate", &e);
                        }
                    }
                });
            });
        }
        {
            let (ui, id, name, d) = (self.clone(), id.clone(), h.name.clone(), f.dialog.clone());
            revoke_btn.connect_clicked(move |_| {
                let (id, d) = (id.clone(), d.clone());
                ui.confirm(
                    &format!("Revoke “{name}”?"),
                    "This revokes this computer's SSH certificate in the KRL and unpairs it immediately.",
                    "Revoke",
                    move |ui| {
                        let d2 = d.clone();
                        ui.link_call_async("cert_revoke", json!({"host": id}), move |ui, r| {
                            match r {
                                Ok(_) => {
                                    d2.close();
                                    ui.refresh_hosts();
                                    ui.toast("Peer revoked.");
                                }
                                Err(e) => ui.error("Cannot Revoke Peer", &e),
                            }
                        });
                    },
                );
            });
        }

        let unpair = gtk::Button::with_label("Unpair…");
        unpair.add_css_class("destructive-action");
        f.body.append(&unpair);
        let (ui, d) = (self.clone(), f.dialog.clone());
        unpair.connect_clicked(move |_| {
            let (id, d) = (id.clone(), d.clone());
            ui.confirm(&format!("Unpair “{}”?", h.name), "This deletes the pairing keys and removes this host's access to your account. The host stays in the list.", "Unpair", move |ui| {
                if ui.link_call("unpair", json!({"host": id})).is_some() {
                    d.close();
                    ui.refresh_hosts();
                }
            });
        });
        let d = f.dialog.clone();
        f.submit.connect_clicked(move |_| {
            d.close();
        });
        f.dialog.present(Some(&self.window));
    }
}

thread_local! {
    static POWER_PROMPT_CSS: Cell<bool> = const { Cell::new(false) };
}
