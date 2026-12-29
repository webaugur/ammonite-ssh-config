use adw::prelude::*;
use ammonite_ssh_config::store::{askpass_main, Store};

mod linkctl;
mod ui;

fn main() -> gtk::glib::ExitCode {
    if let Some(code) = ammonite_ssh_config::remote::askpass_main() {
        std::process::exit(code);
    }
    if let Some(code) = askpass_main() {
        std::process::exit(code);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ctl") {
        std::process::exit(linkctl::main(&args[1..]));
    }
    let mut dir: Option<String> = None;
    let mut page: Option<String> = None;
    let mut host: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ssh-dir" if i + 1 < args.len() => {
                i += 1;
                dir = Some(args[i].clone());
            }
            "--page" if i + 1 < args.len() => {
                i += 1;
                page = Some(args[i].clone());
            }
            "--host" if i + 1 < args.len() => {
                i += 1;
                host = Some(args[i].clone());
                page = Some("hosts".into());
            }
            "-h" | "--help" => {
                println!("Usage: ammonite-link [--ssh-dir DIRECTORY] [--page keys|authorized|hosts] [--host ID]\n\nManage hosts and SSH keys. The default directory is ~/.ssh.\n\n{}", linkctl::USAGE);
                return gtk::glib::ExitCode::SUCCESS;
            }
            "--version" => {
                println!("ammonite-link {}", env!("CARGO_PKG_VERSION"));
                return gtk::glib::ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown or incomplete argument: {other}");
                return gtk::glib::ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    let store = match dir {
        Some(d) => Store::new(d),
        None => match Store::default_store() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                return gtk::glib::ExitCode::FAILURE;
            }
        },
    };
    let app = adw::Application::builder()
        .application_id(ui::APP_ID)
        .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(move |app| ui::build(app, store.clone(), page.as_deref(), host.as_deref()));
    app.run_with_args(&["ammonite-link"])
}
