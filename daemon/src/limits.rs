//! Anti-spam limits for pairing prompts. Times are seconds.
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    Accepted,
    Declined,
    Expired,
}

#[derive(Default)]
pub struct Limiter {
    /// key -> (blocked until, strikes)
    peers: HashMap<String, (u64, u32)>,
    prompts: VecDeque<u64>,
    handshakes: VecDeque<(u64, String)>,
    streak: u32,
    paused_until: u64,
    pub dropped: u64,
}

fn keys(addr: &str, id: &str) -> [String; 2] {
    [format!("a:{addr}"), format!("i:{id}")]
}

impl Limiter {
    fn drop_(&mut self, why: &'static str) -> Result<(), &'static str> {
        self.dropped += 1;
        eprintln!(
            "Pairing request dropped ({why}); {} dropped so far.",
            self.dropped
        );
        Err(why)
    }

    /// Before any handshake work.
    pub fn handshake(&mut self, addr: &str, now: u64) -> Result<(), &'static str> {
        while self.handshakes.front().is_some_and(|(t, _)| now >= t + 60) {
            self.handshakes.pop_front();
        }
        if self.handshakes.len() >= 30 {
            return self.drop_("too many handshakes");
        }
        if self.handshakes.iter().filter(|(_, a)| a == addr).count() >= 6 {
            return self.drop_("too many handshakes from one address");
        }
        self.handshakes.push_back((now, addr.into()));
        self.global(now)?;
        self.peer(&keys(addr, "")[0], now)
    }

    fn global(&mut self, now: u64) -> Result<(), &'static str> {
        while self.prompts.front().is_some_and(|t| now >= t + 3600) {
            self.prompts.pop_front();
        }
        if now < self.paused_until {
            return self.drop_("paused after repeated failures");
        }
        if self.prompts.len() >= 10 || self.prompts.iter().filter(|t| now < **t + 600).count() >= 3
        {
            return self.drop_("global limit");
        }
        Ok(())
    }

    fn peer(&mut self, k: &str, now: u64) -> Result<(), &'static str> {
        if self.peers.get(k).is_some_and(|(until, _)| now < *until) {
            return self.drop_("cooldown");
        }
        Ok(())
    }

    /// Admit one prompt.
    pub fn admit(&mut self, addr: &str, id: &str, now: u64) -> Result<(), &'static str> {
        self.global(now)?;
        for k in keys(addr, id) {
            self.peer(&k, now)?;
        }
        self.prompts.push_back(now);
        Ok(())
    }

    pub fn record(&mut self, addr: &str, id: &str, o: Outcome, now: u64) {
        // Forget peers a day after their cooldown ended.
        self.peers.retain(|_, (until, _)| now < *until + 86400);
        let base = match o {
            Outcome::Accepted => {
                self.streak = 0;
                for k in keys(addr, id) {
                    self.peers.remove(&k);
                }
                return;
            }
            Outcome::Declined => 600u64,
            Outcome::Expired => 60,
        };
        for k in keys(addr, id) {
            let e = self.peers.entry(k).or_default();
            e.0 = now + (base << e.1.min(11)).min(86400);
            e.1 += 1;
        }
        self.streak += 1;
        if self.streak >= 3 {
            self.streak = 0;
            self.paused_until = now + 900;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_backs_off() {
        let mut l = Limiter::default();
        l.admit("1", "x", 0).unwrap();
        l.record("1", "x", Outcome::Expired, 0);
        assert!(l.admit("1", "y", 59).is_err());
        assert!(l.admit("2", "x", 59).is_err());
        l.admit("1", "x", 60).unwrap();
        l.record("1", "x", Outcome::Expired, 60);
        assert!(l.admit("1", "x", 179).is_err());
        l.admit("1", "x", 180).unwrap();
        assert_eq!(l.dropped, 3);
    }

    #[test]
    fn decline_and_cap() {
        let mut l = Limiter::default();
        l.record("1", "x", Outcome::Declined, 0);
        assert!(l.admit("1", "x", 599).is_err());
        let mut t = 0;
        for _ in 0..20 {
            t = l.peers["a:1"].0;
            l.record("1", "x", Outcome::Declined, t);
        }
        assert_eq!(l.peers["a:1"].0, t + 86400);
    }

    #[test]
    fn global_limits() {
        let mut l = Limiter::default();
        for i in 0..3 {
            l.admit(&i.to_string(), &i.to_string(), i).unwrap();
        }
        assert!(l.admit("9", "9", 10).is_err());
        for i in 3..10u64 {
            l.admit(&i.to_string(), &i.to_string(), 300 * i).unwrap();
        }
        assert!(l.admit("z", "z", 3400).is_err());
        l.admit("z", "z", 3600).unwrap();

        let mut l = Limiter::default();
        for i in 0..3 {
            l.record(&i.to_string(), &i.to_string(), Outcome::Expired, 0);
        }
        assert!(l.admit("q", "q", 899).is_err());
        l.admit("q", "q", 900).unwrap();
    }

    #[test]
    fn handshake_limit() {
        let mut l = Limiter::default();
        for _ in 0..6 {
            l.handshake("1", 0).unwrap();
        }
        assert!(l.handshake("1", 1).is_err());
        l.handshake("1", 60).unwrap();
    }
}
