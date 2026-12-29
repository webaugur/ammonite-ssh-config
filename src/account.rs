//! The account that receives pairing requests when nobody is at a desktop.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// account=NAME in headless.conf overrides the default; account=none turns
/// headless pairing off. The default is uid 1000 (the first installed user or
/// the Live user), otherwise the lowest ordinary account with a login shell.
pub fn primary(conf: &str, passwd: &str) -> Option<Account> {
    let all: Vec<(Account, &str)> = passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            let a = Account { name: f[0].into(), uid: f[2].parse().ok()?, gid: f[3].parse().ok()?, home: f[5].into() };
            (a.uid != 0).then_some((a, f[6]))
        })
        .collect();
    let chosen = conf
        .lines()
        .filter_map(|l| l.trim().split_once('='))
        .find(|(k, _)| k.trim() == "account")
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty() && *v != "auto");
    match chosen {
        Some("none") => None,
        Some(n) => all.into_iter().map(|x| x.0).find(|a| a.name == n),
        None => all
            .into_iter()
            .filter(|(a, sh)| (1000..60000).contains(&a.uid) && !sh.ends_with("nologin") && !sh.ends_with("/false"))
            .map(|x| x.0)
            .min_by_key(|a| a.uid),
    }
}

pub fn system_primary() -> Option<Account> {
    let conf = std::fs::read_to_string("/etc/ammonite-link/headless.conf").unwrap_or_default();
    primary(&conf, &std::fs::read_to_string("/etc/passwd").ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: &str = "root:x:0:0::/root:/bin/bash\ngdm:x:120:120::/var/lib/gdm3:/bin/false\nbob:x:1001:1001::/home/bob:/bin/bash\nuser:x:1000:1000:Live session user:/home/user:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";

    #[test]
    fn defaults_and_overrides() {
        assert_eq!(primary("", P).unwrap().name, "user");
        assert_eq!(primary("# account=bob\naccount=auto", P).unwrap().uid, 1000);
        assert_eq!(primary("account=bob", P).unwrap().name, "bob");
        assert!(primary("account=none", P).is_none());
        assert!(primary("account=root", P).is_none());
        assert!(primary("", "root:x:0:0::/root:/bin/sh\n").is_none());
    }
}
