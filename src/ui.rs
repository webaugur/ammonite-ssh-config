use adw::prelude::*;
use ammonite_ssh_config::authorized::AuthorizedEntry;
use ammonite_ssh_config::store::{read_import_file, KeyInfo, KeyType, Store};
use gtk::{gio, glib, pango};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;
use zeroize::Zeroizing;

#[path = "ui_hosts.rs"]
mod ui_hosts;
#[path = "ui_link.rs"]
mod ui_link;

pub const APP_ID: &str = "com.webaugur.AmmoniteLink";

struct Page {
    root: gtk::Box,
    scroll: gtk::ScrolledWindow,
    list: gtk::ListBox,
}

pub struct Ui {
    store: Store,
    window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: adw::ViewStack,
    keys: Page,
    authorized: Page,
    hosts_ui: ui_hosts::HostsUi,
    link_ui: ui_link::LinkUi,
    key_data: RefCell<Vec<KeyInfo>>,
    auth_data: RefCell<Vec<AuthorizedEntry>>,
    busy: Cell<bool>,
}

type U = Rc<Ui>;

fn text_label(text: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_wrap(true);
    l.set_wrap_mode(pango::WrapMode::WordChar);
    l
}

fn single_label(text: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_ellipsize(pango::EllipsizeMode::End);
    l.set_max_width_chars(60);
    l.set_tooltip_text(Some(text));
    l
}

fn icon_button(icon: &str, tooltip: &str) -> gtk::Button {
    let b = gtk::Button::from_icon_name(icon);
    b.set_tooltip_text(Some(tooltip));
    b.set_valign(gtk::Align::Center);
    b.add_css_class("flat");
    b.update_property(&[gtk::accessible::Property::Label(tooltip)]);
    b
}

fn make_page(description: &str, actions: &[&gtk::Button]) -> Page {
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    top.set_margin_top(18);
    top.set_margin_bottom(12);
    let desc = text_label(description);
    desc.set_hexpand(true);
    desc.add_css_class("dim-label");
    top.append(&desc);
    for a in actions {
        a.set_valign(gtk::Align::Center);
        top.append(*a);
    }
    let top_clamp = adw::Clamp::builder().maximum_size(900).child(&top).build();
    top_clamp.set_margin_start(18);
    top_clamp.set_margin_end(18);
    root.append(&top_clamp);

    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("boxed-list");
    list.set_valign(gtk::Align::Start);
    let clamp = adw::Clamp::builder().maximum_size(900).child(&list).build();
    clamp.set_margin_start(18);
    clamp.set_margin_end(18);
    clamp.set_margin_bottom(18);
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(&clamp)
        .build();
    root.append(&scroll);
    Page { root, scroll, list }
}

fn clear(list: &gtk::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

fn empty_row(list: &gtk::ListBox, message: &str) {
    let l = text_label(message);
    l.set_xalign(0.5);
    l.set_justify(gtk::Justification::Center);
    l.add_css_class("dim-label");
    l.set_margin_top(36);
    l.set_margin_bottom(36);
    l.set_margin_start(18);
    l.set_margin_end(18);
    let row = gtk::ListBoxRow::new();
    row.set_activatable(false);
    row.set_child(Some(&l));
    list.append(&row);
}

fn detail_row(title: &str, lines: &[String], icon: &str) -> (gtk::ListBoxRow, gtk::Box) {
    let row = gtk::ListBoxRow::new();
    row.set_activatable(false);
    let outer = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    outer.set_margin_top(10);
    outer.set_margin_bottom(10);
    outer.set_margin_start(12);
    outer.set_margin_end(12);
    let image = gtk::Image::from_icon_name(icon);
    image.set_pixel_size(24);
    outer.append(&image);
    let details = gtk::Box::new(gtk::Orientation::Vertical, 3);
    details.set_hexpand(true);
    let t = single_label(title);
    t.add_css_class("heading");
    details.append(&t);
    for line in lines {
        let l = single_label(line);
        l.add_css_class("dim-label");
        l.add_css_class("caption");
        details.append(&l);
    }
    outer.append(&details);
    row.set_child(Some(&outer));
    (row, outer)
}

fn preserve_scroll(page: &Page, f: impl FnOnce()) {
    let adj = page.scroll.vadjustment();
    let value = adj.value();
    f();
    glib::idle_add_local_once(move || {
        let max = (adj.upper() - adj.page_size()).max(adj.lower());
        adj.set_value(value.min(max));
    });
}

struct Form {
    dialog: adw::Dialog,
    body: gtk::Box,
    submit: gtk::Button,
    cancel: gtk::Button,
    error: gtk::Label,
}

impl Form {
    fn new(title: &str, action: &str) -> Rc<Self> {
        let dialog = adw::Dialog::builder()
            .title(title)
            .content_width(480)
            .follows_content_size(true)
            .build();
        let toolbar = adw::ToolbarView::new();
        let header = adw::HeaderBar::new();
        header.set_show_end_title_buttons(false);
        header.set_show_start_title_buttons(false);
        let cancel = gtk::Button::with_mnemonic("_Cancel");
        let submit = gtk::Button::with_label(action);
        submit.add_css_class("suggested-action");
        header.pack_start(&cancel);
        header.pack_end(&submit);
        toolbar.add_top_bar(&header);

        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        body.set_margin_top(18);
        body.set_margin_bottom(18);
        body.set_margin_start(18);
        body.set_margin_end(18);
        let error = text_label("");
        error.add_css_class("error");
        error.set_visible(false);

        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&body);
        let errbox = gtk::Box::new(gtk::Orientation::Vertical, 0);
        errbox.set_margin_start(18);
        errbox.set_margin_end(18);
        errbox.set_margin_bottom(12);
        errbox.append(&error);
        outer.append(&errbox);
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(560)
            .child(&outer)
            .build();
        toolbar.set_content(Some(&scroll));
        dialog.set_child(Some(&toolbar));
        dialog.set_default_widget(Some(&submit));
        let d = dialog.clone();
        cancel.connect_clicked(move |_| {
            d.close();
        });
        Rc::new(Self {
            dialog,
            body,
            submit,
            cancel,
            error,
        })
    }

    fn field(&self, label: &str, widget: &impl IsA<gtk::Widget>) {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let l = text_label(label);
        l.add_css_class("heading");
        b.append(&l);
        b.append(widget);
        self.body.append(&b);
    }

    fn entry(&self, label: &str, value: &str) -> gtk::Entry {
        let e = gtk::Entry::new();
        e.set_text(value);
        e.set_activates_default(true);
        self.field(label, &e);
        e
    }

    fn password(&self, label: &str) -> gtk::PasswordEntry {
        let e = gtk::PasswordEntry::builder()
            .show_peek_icon(true)
            .activates_default(true)
            .build();
        self.field(label, &e);
        e
    }

    fn types(&self) -> gtk::DropDown {
        let labels: Vec<&str> = KeyType::ALL.iter().map(|k| k.label()).collect();
        let d = gtk::DropDown::from_strings(&labels);
        d.set_selected(0);
        self.field("Key Type", &d);
        d
    }

    fn textarea(&self, label: &str) -> gtk::TextView {
        let t = gtk::TextView::new();
        t.set_wrap_mode(gtk::WrapMode::Char);
        t.set_monospace(true);
        t.set_top_margin(8);
        t.set_bottom_margin(8);
        t.set_left_margin(8);
        t.set_right_margin(8);
        let s = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .min_content_height(110)
            .max_content_height(110)
            .child(&t)
            .build();
        s.add_css_class("card");
        self.field(label, &s);
        t
    }

    fn show_error(&self, msg: &str) {
        self.error.set_text(msg);
        self.error.set_visible(true);
    }

    fn set_busy(&self, busy: bool) {
        self.submit.set_sensitive(!busy);
        self.cancel.set_sensitive(!busy);
        self.body.set_sensitive(!busy);
        self.dialog.set_can_close(!busy);
    }
}

fn buffer_text(t: &gtk::TextView) -> Zeroizing<String> {
    let b = t.buffer();
    let (s, e) = b.bounds();
    Zeroizing::new(b.text(&s, &e, false).to_string())
}

fn secret(e: &gtk::PasswordEntry) -> Zeroizing<String> {
    Zeroizing::new(e.text().to_string())
}

fn selected_type(d: &gtk::DropDown) -> KeyType {
    KeyType::ALL
        .get(d.selected() as usize)
        .copied()
        .unwrap_or(KeyType::Ed25519)
}

fn default_comment() -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "user".into());
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let host = host.trim();
    if host.is_empty() {
        user
    } else {
        format!("{user}@{host}")
    }
}

impl Ui {
    fn toast(&self, msg: &str) {
        let t = adw::Toast::new(msg);
        t.set_use_markup(false);
        t.set_timeout(5);
        self.toasts.add_toast(t);
    }

    fn error(&self, heading: &str, msg: &str) {
        let d = adw::AlertDialog::new(Some(heading), Some(msg));
        d.set_heading_use_markup(false);
        d.set_body_use_markup(false);
        d.add_response("close", "Close");
        d.set_close_response("close");
        d.present(Some(&self.window));
    }

    fn confirm(self: &U, heading: &str, body: &str, action: &str, yes: impl Fn(&U) + 'static) {
        let d = adw::AlertDialog::new(Some(heading), Some(body));
        d.set_heading_use_markup(false);
        d.set_body_use_markup(false);
        d.add_response("cancel", "Cancel");
        d.add_response("remove", action);
        d.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
        d.set_default_response(Some("cancel"));
        d.set_close_response("cancel");
        let ui = self.clone();
        d.connect_response(None, move |_, response| {
            if response == "remove" {
                yes(&ui);
            }
        });
        d.present(Some(&self.window));
    }

    fn copy(&self, public: &str) {
        self.window.clipboard().set_text(public);
        self.toast("Public key copied");
    }

    fn refresh(self: &U) {
        match self.store.list() {
            Ok(keys) => {
                *self.key_data.borrow_mut() = keys.clone();
                preserve_scroll(&self.keys, || {
                    clear(&self.keys.list);
                    if keys.is_empty() {
                        empty_row(
                            &self.keys.list,
                            "No SSH keys yet. Create a key or import an existing one.",
                        );
                    }
                    for k in keys {
                        self.keys.list.append(&self.key_row(k));
                    }
                });
            }
            Err(e) => self.error("Cannot List SSH Keys", &e),
        }
        match self.store.authorized() {
            Ok(entries) => {
                *self.auth_data.borrow_mut() = entries.clone();
                preserve_scroll(&self.authorized, || {
                    clear(&self.authorized.list);
                    if entries.is_empty() {
                        empty_row(
                            &self.authorized.list,
                            "No keys are authorized to sign in to this account.",
                        );
                    }
                    for e in entries {
                        self.authorized.list.append(&self.auth_row(e));
                    }
                });
            }
            Err(e) => {
                clear(&self.authorized.list);
                empty_row(&self.authorized.list, &e);
            }
        }
    }

    fn key_row(self: &U, k: KeyInfo) -> gtk::ListBoxRow {
        let kind = if !k.has_private {
            format!("{} · Public key only", k.key_type)
        } else if k.encrypted {
            format!("{} · Passphrase protected", k.key_type)
        } else {
            format!("{} · No passphrase", k.key_type)
        };
        let fp = if k.fingerprint.is_empty() {
            "Fingerprint unavailable".to_string()
        } else {
            k.fingerprint.clone()
        };
        let comment = if k.comment.is_empty() {
            "No comment".to_string()
        } else {
            format!("Comment: {}", k.comment)
        };
        let (row, outer) = detail_row(
            &k.name,
            &[format!("{kind} · {fp}"), comment],
            "dialog-password-symbolic",
        );

        let copy = icon_button("edit-copy-symbolic", "Copy Public Key");
        copy.set_sensitive(k.public_key.is_some());
        {
            let ui = self.clone();
            let public = k.public_key.clone();
            copy.connect_clicked(move |_| {
                if let Some(p) = &public {
                    ui.copy(p);
                }
            });
        }
        outer.append(&copy);

        let menu = gtk::MenuButton::new();
        menu.set_icon_name("view-more-symbolic");
        menu.set_tooltip_text(Some("Key Actions"));
        menu.add_css_class("flat");
        menu.set_valign(gtk::Align::Center);
        let pop = gtk::Popover::new();
        let items = gtk::Box::new(gtk::Orientation::Vertical, 0);

        let add_item = |label: &str, enabled: bool, destructive: bool, action: Box<dyn Fn(&U)>| {
            let b = gtk::Button::new();
            let l = gtk::Label::new(Some(label));
            l.set_xalign(0.0);
            b.set_child(Some(&l));
            b.add_css_class("flat");
            if destructive {
                b.add_css_class("error");
            }
            b.set_sensitive(enabled);
            let ui = self.clone();
            let pop2 = pop.clone();
            b.connect_clicked(move |_| {
                pop2.popdown();
                action(&ui);
            });
            items.append(&b);
        };

        {
            let k2 = k.clone();
            add_item(
                "Authorize on This Machine",
                k.public_key.is_some(),
                false,
                Box::new(move |ui| {
                    if let Some(p) = &k2.public_key {
                        match ui.store.add_authorized(p) {
                            Ok(()) => {
                                ui.refresh();
                                ui.toast("Key authorized on this machine");
                            }
                            Err(e) => ui.error("Cannot Authorize Key", &e),
                        }
                    }
                }),
            );
        }
        {
            let k2 = k.clone();
            add_item(
                "Rotate Key…",
                true,
                false,
                Box::new(move |ui| ui.rotate_dialog(k2.clone())),
            );
        }
        {
            let k2 = k.clone();
            add_item(
                "Remove Key…",
                true,
                true,
                Box::new(move |ui| {
                    let k3 = k2.clone();
                    ui.confirm(
                    &format!("Remove “{}”?", k2.name),
                    "The key will be moved to the ammonite-key-backups folder inside your SSH directory. Entries in authorized_keys and remote servers will not be changed.",
                    "Remove",
                    move |ui| match ui.store.remove(&k3, true) {
                        Ok(path) => {
                            ui.refresh();
                            ui.toast(&format!("Key removed. Backup saved in {}", path.display()));
                        }
                        Err(e) => ui.error("Cannot Remove Key", &e),
                    },
                );
                }),
            );
        }
        pop.set_child(Some(&items));
        menu.set_popover(Some(&pop));
        outer.append(&menu);
        row
    }

    fn auth_row(self: &U, e: AuthorizedEntry) -> gtk::ListBoxRow {
        let local = self
            .key_data
            .borrow()
            .iter()
            .find(|k| k.fingerprint == e.key.fingerprint)
            .map(|k| k.name.clone());
        let title = if !e.key.comment.is_empty() {
            e.key.comment.clone()
        } else if let Some(n) = &local {
            n.clone()
        } else {
            "Authorized key".to_string()
        };
        let mut lines = vec![format!("{} · {}", e.key.key_type, e.key.fingerprint)];
        if !e.key.options.is_empty() {
            lines.push(format!("Options: {}", e.key.options));
        }
        let (row, outer) = detail_row(&title, &lines, "channel-secure-symbolic");
        let copy = icon_button("edit-copy-symbolic", "Copy Public Key");
        {
            let ui = self.clone();
            let p = e.key.to_openssh();
            copy.connect_clicked(move |_| ui.copy(&p));
        }
        outer.append(&copy);
        let remove = icon_button("user-trash-symbolic", "Remove Authorized Key");
        {
            let ui = self.clone();
            remove.connect_clicked(move |_| {
                let entry = e.clone();
                ui.confirm(
                    "Remove Authorized Key?",
                    &format!("“{}” ({}) will no longer be allowed to sign in to this account with this entry. The local key itself will not be removed.", title, e.key.fingerprint),
                    "Remove",
                    move |ui| match ui.store.remove_authorized(&entry, true) {
                        Ok(()) => {
                            ui.refresh();
                            ui.toast("Authorized key removed");
                        }
                        Err(e) => ui.error("Cannot Remove Authorized Key", &e),
                    },
                );
            });
        }
        outer.append(&remove);
        row
    }

    /// Run a key operation off the main thread, then update the UI.
    fn submit<T: Send + 'static>(
        self: &U,
        form: &Rc<Form>,
        work: impl FnOnce(Store) -> ammonite_ssh_config::Result<T> + Send + 'static,
        done: impl FnOnce(&U, T) + 'static,
    ) {
        if self.busy.get() {
            return;
        }
        self.busy.set(true);
        form.set_busy(true);
        form.error.set_visible(false);
        let store = self.store.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work(store));
        });
        let ui = self.clone();
        let form = form.clone();
        let mut done = Some(done);
        glib::timeout_add_local(Duration::from_millis(40), move || {
            let result = match rx.try_recv() {
                Ok(r) => r,
                Err(std::sync::mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    Err("The key operation stopped unexpectedly.".into())
                }
            };
            ui.busy.set(false);
            form.set_busy(false);
            match result {
                Ok(v) => {
                    form.dialog.close();
                    ui.refresh();
                    if let Some(f) = done.take() {
                        f(&ui, v);
                    }
                }
                Err(e) => form.show_error(&e),
            }
            glib::ControlFlow::Break
        });
    }

    fn suggested_name(&self, base: &str) -> String {
        let keys = self.key_data.borrow();
        let taken = |n: &str| {
            keys.iter().any(|k| k.name == n)
                || std::fs::symlink_metadata(self.store.dir().join(n)).is_ok()
                || std::fs::symlink_metadata(self.store.dir().join(format!("{n}.pub"))).is_ok()
        };
        if !taken(base) {
            return base.to_string();
        }
        for i in 2.. {
            let n = format!("{base}_{i}");
            if !taken(&n) {
                return n;
            }
        }
        unreachable!()
    }

    fn create_dialog(self: &U) {
        let f = Form::new("Create SSH Key", "Create");
        let name = f.entry("Name", &self.suggested_name("id_ed25519"));
        let types = f.types();
        let comment = f.entry("Comment", &default_comment());
        let pass = f.password("Passphrase (optional)");
        let confirm = f.password("Confirm Passphrase");
        let ui = self.clone();
        let ff = f.clone();
        f.submit.connect_clicked(move |_| {
            let p = secret(&pass);
            if *p != *secret(&confirm) {
                ff.show_error("The passphrases do not match.");
                return;
            }
            let n = name.text().trim().to_string();
            let c = comment.text().to_string();
            let t = selected_type(&types);
            ui.submit(
                &ff,
                move |s| s.create(&n, t, &c, &p),
                |ui, k| {
                    ui.toast(&format!("Created {}", k.name));
                },
            );
        });
        f.dialog.present(Some(&self.window));
    }

    fn import_dialog(self: &U) {
        let f = Form::new("Import SSH Key", "Import");
        let name = f.entry("Name", &self.suggested_name("imported_key"));
        let chosen: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(None));
        let chooser = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let choose = gtk::Button::with_label("Choose File…");
        let clear_file = icon_button("edit-clear-symbolic", "Clear Selected File");
        let file_label = single_label("No file selected");
        file_label.set_hexpand(true);
        clear_file.set_sensitive(false);
        chooser.append(&choose);
        chooser.append(&file_label);
        chooser.append(&clear_file);
        f.field("Key File", &chooser);
        let pasted = f.textarea("Or Paste a Private or Public Key");
        let pass = f.password("Passphrase (if the private key is encrypted)");

        {
            let ui = self.clone();
            let chosen = chosen.clone();
            let file_label = file_label.clone();
            let clear_file = clear_file.clone();
            let name = name.clone();
            let pasted = pasted.clone();
            choose.connect_clicked(move |_| {
                let ui = ui.clone();
                let chosen = chosen.clone();
                let file_label = file_label.clone();
                let clear_file = clear_file.clone();
                let name = name.clone();
                let pasted = pasted.clone();
                glib::spawn_future_local(async move {
                    let d = gtk::FileDialog::builder().title("Import SSH Key").build();
                    if let Ok(file) = d.open_future(Some(&ui.window)).await {
                        if let Some(path) = file.path() {
                            let filename = path
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default();
                            let base = filename.strip_suffix(".pub").unwrap_or(&filename);
                            let clean: String = base
                                .chars()
                                .map(|c| {
                                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                                        c
                                    } else {
                                        '_'
                                    }
                                })
                                .take(90)
                                .collect();
                            let clean =
                                clean.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
                            if !clean.is_empty() {
                                name.set_text(&ui.suggested_name(clean));
                            }
                            file_label.set_text(&filename);
                            file_label.set_tooltip_text(Some(&path.display().to_string()));
                            *chosen.borrow_mut() = Some(path);
                            clear_file.set_sensitive(true);
                            pasted.set_sensitive(false);
                        }
                    }
                });
            });
        }
        {
            let chosen = chosen.clone();
            let pasted = pasted.clone();
            clear_file.connect_clicked(move |b| {
                *chosen.borrow_mut() = None;
                file_label.set_text("No file selected");
                file_label.set_tooltip_text(None);
                pasted.set_sensitive(true);
                b.set_sensitive(false);
            });
        }

        let ui = self.clone();
        let ff = f.clone();
        f.submit.connect_clicked(move |_| {
            let data = match chosen.borrow().as_ref() {
                Some(path) => match read_import_file(path) {
                    Ok(d) => d,
                    Err(e) => {
                        ff.show_error(&e);
                        return;
                    }
                },
                None => Zeroizing::new(buffer_text(&pasted).as_bytes().to_vec()),
            };
            if data.is_empty() {
                ff.show_error("Choose a key file or paste a key.");
                return;
            }
            let n = name.text().trim().to_string();
            let p = secret(&pass);
            ui.submit(
                &ff,
                move |s| s.import(&n, &data, &p),
                |ui, k| {
                    ui.toast(&format!("Imported {}", k.name));
                },
            );
        });
        f.dialog.present(Some(&self.window));
    }

    fn rotate_dialog(self: &U, k: KeyInfo) {
        let f = Form::new("Rotate SSH Key", "Rotate");
        let backup = self
            .store
            .dir()
            .join(ammonite_ssh_config::store::BACKUP_DIR);
        f.body.append(&text_label(&format!(
            "Create a replacement for “{}”. The replacement keeps the same name, and the current key is saved in {}. Remote servers are not changed; add the new public key to any server that should accept it.",
            k.name,
            backup.display()
        )));
        let types = f.types();
        let pass = f.password("New Passphrase (optional)");
        let confirm = f.password("Confirm New Passphrase");
        let authorized = match &k.public_key {
            Some(p) => match self.store.is_authorized(p) {
                Ok(v) => v,
                Err(e) => {
                    self.error("Cannot Read Authorized Keys", &e);
                    return;
                }
            },
            None => false,
        };
        let swap =
            gtk::CheckButton::with_label("Replace the old key in this machine’s authorized keys");
        swap.set_active(true);
        if authorized {
            f.body.append(&swap);
        }
        let ui = self.clone();
        let ff = f.clone();
        f.submit.connect_clicked(move |_| {
            let p = secret(&pass);
            if *p != *secret(&confirm) {
                ff.show_error("The passphrases do not match.");
                return;
            }
            let key = k.clone();
            let t = selected_type(&types);
            let do_swap = authorized && swap.is_active();
            ui.submit(
                &ff,
                move |s| s.rotate(&key, t, &p, do_swap),
                |ui, r| {
                    if let Some(w) = r.warning {
                        ui.error("Authorized Keys Not Updated", &w);
                    } else if r.authorized_updated {
                        ui.toast(
                            "Key rotated and authorized key replaced. Previous key backed up.",
                        );
                    } else {
                        ui.toast(&format!(
                            "Key rotated. Previous key saved in {}",
                            r.backup.display()
                        ));
                    }
                },
            );
        });
        f.dialog.present(Some(&self.window));
    }

    fn authorize_dialog(self: &U) {
        let f = Form::new("Add Authorized Key", "Authorize");
        let local: Vec<KeyInfo> = self
            .key_data
            .borrow()
            .iter()
            .filter(|k| k.public_key.is_some())
            .cloned()
            .collect();
        let mut labels = vec!["Paste a public key".to_string()];
        labels.extend(
            local
                .iter()
                .map(|k| format!("{} — {}", k.name, k.fingerprint)),
        );
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        let choice = gtk::DropDown::from_strings(&refs);
        f.field("Key Source", &choice);
        let pasted = f.textarea("Public Key");
        {
            let pasted = pasted.clone();
            choice.connect_selected_notify(move |d| {
                pasted.set_sensitive(d.selected() == 0);
            });
        }
        let ui = self.clone();
        let ff = f.clone();
        f.submit.connect_clicked(move |_| {
            let idx = choice.selected() as usize;
            let text = if idx == 0 {
                buffer_text(&pasted).to_string()
            } else {
                match local.get(idx - 1).and_then(|k| k.public_key.clone()) {
                    Some(p) => p,
                    None => {
                        ff.show_error("Choose a key.");
                        return;
                    }
                }
            };
            match ui.store.add_authorized(&text) {
                Ok(()) => {
                    ff.dialog.close();
                    ui.refresh();
                    ui.toast("Key authorized on this machine");
                }
                Err(e) => ff.show_error(&e),
            }
        });
        f.dialog.present(Some(&self.window));
    }
}

pub fn build(app: &adw::Application, store: Store, initial_page: Option<&str>, host: Option<&str>) {
    if let Some(w) = app.active_window() {
        w.present();
        return;
    }
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Ammonite Link")
        .default_width(860)
        .default_height(620)
        .width_request(360)
        .height_request(360)
        .icon_name(APP_ID)
        .build();

    let create = gtk::Button::with_label("Create Key…");
    create.add_css_class("suggested-action");
    let import = gtk::Button::with_label("Import…");
    let add = gtk::Button::with_label("Add Authorized Key…");
    add.add_css_class("suggested-action");

    let keys = make_page("Keys stored on this computer.", &[&import, &create]);
    let authorized = make_page(
        "Keys allowed to sign in to your account on this computer.",
        &[&add],
    );

    let (hosts_ui, hc) = ui_hosts::HostsUi::new();
    let link_ui = ui_link::LinkUi::new(&hosts_ui.page);
    if let Some(h) = host.and_then(|id| store.find_host(id).ok().flatten()) {
        window.set_title(Some(&format!("Ammonite Link — {}", h.name)));
        hosts_ui.selected.borrow_mut().push(h);
    }

    let stack = adw::ViewStack::new();
    stack.set_enable_transitions(false);
    // Additional pages for remote sync and ZeroTier can be registered here.
    stack.add_titled_with_icon(
        &hosts_ui.page.root,
        Some("hosts"),
        "Hosts",
        "network-server-symbolic",
    );
    stack.add_titled_with_icon(
        &keys.root,
        Some("keys"),
        "My Keys",
        "dialog-password-symbolic",
    );
    stack.add_titled_with_icon(
        &authorized.root,
        Some("authorized"),
        "Authorized Keys",
        "channel-secure-symbolic",
    );
    if let Some(p) = initial_page {
        if p == "keys" || p == "authorized" || p == "hosts" {
            stack.set_visible_child_name(p);
        }
    }

    let switcher = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&switcher));
    let refresh = icon_button("view-refresh-symbolic", "Refresh");
    header.pack_start(&refresh);

    let menu = gio::Menu::new();
    menu.append(Some("About Ammonite Link"), Some("app.about"));
    menu.append(Some("Quit"), Some("app.quit"));
    let menu_button = gtk::MenuButton::new();
    menu_button.set_icon_name("open-menu-symbolic");
    menu_button.set_tooltip_text(Some("Main Menu"));
    menu_button.set_menu_model(Some(&menu));
    header.pack_end(&menu_button);

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&stack));
    toolbar.set_content(Some(&toasts));
    window.set_content(Some(&toolbar));

    let ui = Rc::new(Ui {
        store,
        window: window.clone(),
        toasts,
        stack,
        keys,
        authorized,
        hosts_ui,
        link_ui,
        key_data: RefCell::new(Vec::new()),
        auth_data: RefCell::new(Vec::new()),
        busy: Cell::new(false),
    });

    {
        let u = ui.clone();
        create.connect_clicked(move |_| u.create_dialog());
    }
    {
        let u = ui.clone();
        import.connect_clicked(move |_| u.import_dialog());
    }
    {
        let u = ui.clone();
        add.connect_clicked(move |_| u.authorize_dialog());
    }
    {
        let u = ui.clone();
        refresh.connect_clicked(move |_| {
            u.refresh();
            u.refresh_hosts();
            u.sync_link();
            if u.stack.visible_child_name().as_deref() == Some("hosts") {
                u.discover_hosts(false);
            }
        });
    }
    {
        let u = ui.clone();
        hc.add.connect_clicked(move |_| u.add_host_dialog(None));
    }
    {
        let u = ui.clone();
        hc.discover
            .connect_clicked(move |_| u.discover_hosts(false));
    }
    {
        let u = ui.clone();
        hc.scan.connect_clicked(move |_| u.discover_hosts(true));
    }
    {
        let u = ui.clone();
        hc.distribute
            .connect_clicked(move |_| u.distribute_dialog(false));
    }
    {
        let u = ui.clone();
        hc.rotate
            .connect_clicked(move |_| u.distribute_dialog(true));
    }
    {
        let u = ui.clone();
        ui.stack.connect_visible_child_name_notify(move |s| {
            if s.visible_child_name().as_deref() == Some("hosts") && !u.hosts_ui.started.get() {
                u.discover_hosts(false);
            }
        });
    }
    ui.refresh_hosts();
    ui.start_link();
    if ui.stack.visible_child_name().as_deref() == Some("hosts") {
        ui.discover_hosts(false);
    }

    let about = gio::SimpleAction::new("about", None);
    {
        let w = window.clone();
        about.connect_activate(move |_, _| {
            let a = adw::AboutDialog::builder()
                .application_name("Ammonite Link")
                .application_icon(APP_ID)
                .version(env!("CARGO_PKG_VERSION"))
                .developer_name("Ammonite")
                .website("https://github.com/webaugur/ammonite-ssh-config")
                .license_type(gtk::License::Gpl30)
                .comments("Manage SSH keys and the keys authorized to sign in to this computer.")
                .build();
            a.present(Some(&w));
        });
    }
    app.add_action(&about);
    let quit = gio::SimpleAction::new("quit", None);
    {
        let w = window.clone();
        let u = ui.clone();
        quit.connect_activate(move |_, _| {
            if !u.busy.get() {
                w.close();
            }
        });
    }
    app.add_action(&quit);
    app.set_accels_for_action("app.quit", &["<Control>q"]);

    let new = gio::SimpleAction::new("new", None);
    {
        let u = ui.clone();
        new.connect_activate(move |_, _| {
            if u.window.visible_dialog().is_some() || u.busy.get() {
                return;
            }
            if u.stack.visible_child_name().as_deref() == Some("authorized") {
                u.authorize_dialog();
            } else if u.stack.visible_child_name().as_deref() == Some("hosts") {
                u.add_host_dialog(None);
            } else {
                u.create_dialog();
            }
        });
    }
    app.add_action(&new);
    app.set_accels_for_action("app.new", &["<Control>n"]);

    {
        let u = ui.clone();
        window.connect_close_request(move |_| {
            if u.busy.get() {
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
    }

    ui.refresh();
    window.present();
    if let Some(id) = host {
        ui.manage_dialog(id);
    }
}
