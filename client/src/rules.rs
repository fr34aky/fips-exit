//! The client's policy-routing rules (`ip rule`), for the whole machine's
//! mode and a network's: added as they should be, kept so, and only the
//! client's own taken away.
//!
//! A rule is compared by what it says, not by how `ip rule show` happens to
//! print it (`to` before `iif`, a host's address without its length, an
//! interface that is not there yet marked `[detached]`). Every rule the
//! client adds is written down in the state file (`machine::remember`), so
//! that what a change of the config left behind, or `down`, takes away
//! exactly those, and never someone else's at the same priority.

use crate::up::ip;
use std::collections::BTreeMap;

/// One rule: its family, priority, selectors and table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rule {
    pub v6: bool,
    pub priority: u32,
    /// `from`, `to`, `iif`, `fwmark`: what the rule matches, `from all` left out.
    pub sel: BTreeMap<String, String>,
    pub table: String,
}

/// A host's address as `ip` prints it, without its length, with it.
fn prefix(value: &str, v6: bool) -> String {
    if value.contains('/') { value.to_string() } else { format!("{value}/{}", if v6 { 128 } else { 32 }) }
}

impl Rule {
    pub fn new(v6: bool, priority: u32, sel: &[(&str, &str)], table: &str) -> Rule {
        let sel = sel
            .iter()
            .map(|(k, v)| (k.to_string(), if matches!(*k, "from" | "to") { prefix(v, v6) } else { v.to_string() }))
            .collect();
        Rule { v6, priority, sel, table: table.into() }
    }

    fn family(&self) -> &'static str {
        if self.v6 { "-6" } else { "-4" }
    }

    /// `ip`'s arguments to add or delete it.
    pub fn args(&self, verb: &str) -> Vec<String> {
        let mut out = vec![self.family().into(), "rule".into(), verb.into(), "pref".into(), self.priority.to_string()];
        for (k, v) in &self.sel {
            out.push(k.clone());
            out.push(v.clone());
        }
        out.extend(["lookup".into(), self.table.clone()]);
        out
    }

    /// As one line of the state file: `rule -4 32701 iif=br0 to=10.0.0.0/8 lookup=main`.
    pub fn line(&self) -> String {
        let sel: Vec<String> = self.sel.iter().map(|(k, v)| format!("{k}={v}")).collect();
        format!("rule {} {} {} lookup={}", self.family(), self.priority, sel.join(" "), self.table).replace("  ", " ")
    }

    pub fn from_line(line: &str) -> Option<Rule> {
        let mut words = line.split_whitespace();
        if words.next()? != "rule" {
            return None;
        }
        let v6 = match words.next()? {
            "-4" => false,
            "-6" => true,
            _ => return None,
        };
        let priority = words.next()?.parse().ok()?;
        let mut sel = BTreeMap::new();
        let mut table = None;
        for word in words {
            let (k, v) = word.split_once('=')?;
            if k == "lookup" {
                table = Some(v.to_string());
            } else if matches!(k, "from" | "to" | "iif" | "fwmark") {
                sel.insert(k.to_string(), v.to_string());
            } else {
                return None;
            }
        }
        Some(Rule { v6, priority, sel, table: table? })
    }
}

/// The rules `ip rule show` printed for one family, those that look a table
/// up (no others are the client's).
pub fn shown(text: &str, v6: bool) -> Vec<Rule> {
    text.lines()
        .filter_map(|line| {
            let (priority, rest) = line.split_once(':')?;
            let priority: u32 = priority.trim().parse().ok()?;
            let mut words = rest.split_whitespace().filter(|w| !w.starts_with('['));
            let mut sel = BTreeMap::new();
            let mut table = None;
            while let Some(word) = words.next() {
                match word {
                    "from" | "to" | "iif" | "oif" | "fwmark" | "tos" | "uidrange" | "ipproto" | "sport" | "dport" => {
                        let value = words.next()?;
                        if !(word == "from" && value == "all") {
                            let value = if matches!(word, "from" | "to") { prefix(value, v6) } else { value.into() };
                            sel.insert(word.to_string(), value);
                        }
                    }
                    "lookup" => table = Some(words.next()?.to_string()),
                    // Anything else (an action other than a lookup, a flag we
                    // do not write): not a rule of the client's.
                    _ => return None,
                }
            }
            Some(Rule { v6, priority, sel, table: table? })
        })
        .collect()
}

/// The rules made what they should be: what is missing added first, in the
/// order of their priorities, and written down; then what of the client's
/// (written down, or in `also_ours`) is no longer wanted taken away, so that
/// no moment is without them.
pub fn sync(wanted: &[Rule], also_ours: &[Rule]) -> Result<(), String> {
    let recorded = recorded();
    for v6 in [false, true] {
        let family = if v6 { "-6" } else { "-4" };
        let have = shown(&ip(&[family, "rule", "show"])?, v6);
        let mut want: Vec<&Rule> = wanted.iter().filter(|r| r.v6 == v6).collect();
        want.sort_by_key(|r| r.priority);
        for rule in want.iter().filter(|r| !have.contains(r)) {
            crate::machine::remember(&rule.line())?;
            let args = rule.args("add");
            // There already: added meanwhile by the other of `up` and the
            // daemon, which both keep the rules.
            match ip(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
                Err(e) if !e.contains("File exists") => return Err(e),
                _ => {}
            }
        }
        for rule in have.iter().filter(|r| !wanted.contains(r) && (recorded.contains(r) || also_ours.contains(r))) {
            let args = rule.args("del");
            let _ = ip(&args.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
    Ok(())
}

/// The rules the state file says the client added.
fn recorded() -> Vec<Rule> {
    crate::machine::state_lines().iter().filter_map(|l| Rule::from_line(l)).collect()
}

/// Every rule of the client's taken away: those written down, and those
/// in `also_ours` (0.4's whole machine wrote its own down nowhere).
pub fn remove_all(also_ours: &[Rule]) {
    let ours: Vec<Rule> = recorded().into_iter().chain(also_ours.iter().cloned()).collect();
    for v6 in [false, true] {
        let family = if v6 { "-6" } else { "-4" };
        for rule in shown(&ip(&[family, "rule", "show"]).unwrap_or_default(), v6).iter().filter(|r| ours.contains(r)) {
            let args = rule.args("del");
            let _ = ip(&args.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_read_as_ip_prints_them() {
        let text = "0:\tfrom all lookup local\n32700:\tfrom 100.84.175.91 lookup 5171\n\
                    32701:\tfrom all to 192.168.1.0/24 iif br-guest [detached] lookup main\n\
                    32702:\tfrom all iif d0 lookup 5171\n32703:\tfrom all fwmark 0x10000000/0x10000000 lookup main\n\
                    32704:\tfrom all lookup 5171 proto static\n32705:\tfrom all unreachable\n32766:\tfrom all lookup main\n";
        let rules = shown(text, false);
        assert!(rules.contains(&Rule::new(false, 32700, &[("from", "100.84.175.91")], "5171")));
        assert!(rules.contains(&Rule::new(false, 32701, &[("iif", "br-guest"), ("to", "192.168.1.0/24")], "main")));
        assert!(rules.contains(&Rule::new(false, 32702, &[("iif", "d0")], "5171")));
        assert!(rules.contains(&Rule::new(false, 32703, &[("fwmark", "0x10000000/0x10000000")], "main")));
        assert!(rules.contains(&Rule::new(false, 0, &[], "local")));
        assert!(!rules.iter().any(|r| r.priority == 32705), "no lookup: not ours");
        assert!(!rules.iter().any(|r| r.priority == 32704), "a word we do not write: not ours");
        let six =
            shown("32700:\tfrom fd14::1 lookup 5171\n32701:\tfrom all to fd12::/64 iif br-guest lookup main\n", true);
        assert_eq!(six[0], Rule::new(true, 32700, &[("from", "fd14::1/128")], "5171"));
        assert_eq!(six[1], Rule::new(true, 32701, &[("to", "fd12::/64"), ("iif", "br-guest")], "main"));
    }

    #[test]
    fn a_rule_is_written_down_and_read_back() {
        let rule = Rule::new(false, 32701, &[("iif", "br-guest"), ("to", "10.0.0.0/8")], "main");
        assert_eq!(rule.line(), "rule -4 32701 iif=br-guest to=10.0.0.0/8 lookup=main");
        assert_eq!(Rule::from_line(&rule.line()), Some(rule.clone()));
        assert_eq!(
            rule.args("add"),
            ["-4", "rule", "add", "pref", "32701", "iif", "br-guest", "to", "10.0.0.0/8", "lookup", "main"]
        );
        let bare = Rule::new(true, 32702, &[], "5171");
        assert_eq!(bare.line(), "rule -6 32702 lookup=5171");
        assert_eq!(Rule::from_line(&bare.line()), Some(bare));
        assert_eq!(Rule::from_line("rp_filter wlo1 1"), None);
        assert_eq!(Rule::from_line("rule -4 1 iif=a;b lookup=main").map(|r| r.sel["iif"].clone()), Some("a;b".into()));
        assert_eq!(Rule::from_line("rule -4 1 oif=x lookup=main"), None, "only what the client writes");
    }
}
