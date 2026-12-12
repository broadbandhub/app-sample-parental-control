//! Turning a policy into rows of the gateway's own access control table,
//! `Device.Hosts.AccessControl.` in TR-181, and keeping the two in step.
//!
//! The app holds no state. What it has done is read back from the
//! gateway each time, from rows it marks as its own by their alias, so a
//! restart or a crash halfway picks up where the table actually is.
//! Rows it did not make are never touched.

use crate::policy::{Device, Rule};

pub const TABLE: &str = "Device.Hosts.AccessControl.";
/// Every row this app makes has an alias starting with this.
const OWN: &str = "cpec-pc-";

/// The gateway's table, as much of it as enforcement needs. The USP
/// client is one; the tests have another.
pub trait Table {
    /// Every row's path, alias and whether it is enabled.
    fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String>;
    /// Adds a row under `table` and returns its path.
    fn add(&mut self, table: &str, params: &[(&str, &str)]) -> Result<String, String>;
    fn set(&mut self, row: &str, params: &[(&str, &str)]) -> Result<(), String>;
    fn delete(&mut self, row: &str) -> Result<(), String>;
}

impl Table for usp::client::Client {
    fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String> {
        let found = self
            .get(&[&format!("{TABLE}*.Alias"), &format!("{TABLE}*.Enable")])
            .map_err(|e| e.to_string())?;
        if let Some((code, message)) = found.iter().find_map(|f| f.error.clone()) {
            return Err(format!("USP error {code}: {message}"));
        }
        let params: Vec<&(String, String)> = found.iter().flat_map(|f| &f.params).collect();
        Ok(params
            .iter()
            .filter_map(|(path, alias)| {
                Some((path.strip_suffix("Alias")?.to_string(), alias.clone()))
            })
            .map(|(row, alias)| {
                let enabled = params
                    .iter()
                    .any(|(p, v)| *p == format!("{row}Enable") && (v == "true" || v == "1"));
                (row, alias, enabled)
            })
            .collect())
    }

    fn add(&mut self, table: &str, params: &[(&str, &str)]) -> Result<String, String> {
        usp::client::Client::add(self, table, params).map_err(|e| e.to_string())
    }

    fn set(&mut self, row: &str, params: &[(&str, &str)]) -> Result<(), String> {
        usp::client::Client::set(self, row, params).map_err(|e| e.to_string())
    }

    fn delete(&mut self, row: &str) -> Result<(), String> {
        usp::client::Client::delete(self, &[row])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// The alias of the row for a device: its MAC and a hash of its rule, so
/// a changed rule is a different row and an unchanged one is left alone.
pub fn alias(device: &Device) -> String {
    let rule = match &device.rule {
        Rule::Always => "always".to_string(),
        Rule::During(windows) => windows
            .iter()
            .map(|w| format!("{}@{}+{};", w.day_names(), w.start, w.minutes))
            .collect(),
    };
    // FNV-1a. It only has to tell one rule from another.
    let hash = rule.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    format!(
        "{OWN}{}-{hash:08x}",
        device.mac.replace(':', "").to_ascii_lowercase()
    )
}

#[derive(Default, Debug, PartialEq)]
pub struct Outcome {
    /// Rows of this app in the table afterwards.
    pub rules: usize,
    pub added: usize,
    pub removed: usize,
    pub errors: Vec<String>,
}

/// A row is made disabled, given its windows, and only then enabled. A
/// row enabled before its windows were in would block the device at all
/// hours, which is the opposite of a mistake worth risking.
fn add(table: &mut impl Table, device: &Device) -> Result<(), String> {
    let alias = alias(device);
    let row = table.add(
        TABLE,
        &[
            ("Alias", &alias),
            ("PhysAddress", &device.mac),
            ("AccessPolicy", "Deny"),
            ("Enable", "false"),
        ],
    )?;
    let filled = (|| {
        if let Rule::During(windows) = &device.rule {
            for w in windows {
                let (days, start, seconds) = (
                    w.day_names(),
                    w.start_time(),
                    (u32::from(w.minutes) * 60).to_string(),
                );
                table.add(
                    &format!("{row}Schedule."),
                    &[
                        ("Day", &days),
                        ("StartTime", &start),
                        ("Duration", &seconds),
                        ("Enable", "true"),
                    ],
                )?;
            }
        }
        table.set(&row, &[("Enable", "true")])
    })();
    if filled.is_err() {
        let _ = table.delete(&row);
    }
    filled
}

/// Makes the table's own rows match `devices`: removes the ones no longer
/// wanted or left half made, adds the ones missing. With no devices it
/// removes everything this app put there.
pub fn reconcile(table: &mut impl Table, devices: &[Device]) -> Outcome {
    let mut out = Outcome::default();
    let rows = match table.rows() {
        Ok(rows) => rows,
        Err(e) => {
            out.errors.push(format!("reading {TABLE}: {e}"));
            return out;
        }
    };
    let wanted: Vec<String> = devices.iter().map(alias).collect();
    let mut present: Vec<String> = Vec::new();
    for (row, alias, enabled) in rows
        .into_iter()
        .filter(|(_, alias, _)| alias.starts_with(OWN))
    {
        if enabled && wanted.contains(&alias) && !present.contains(&alias) {
            present.push(alias);
        } else {
            match table.delete(&row) {
                Ok(()) => out.removed += 1,
                Err(e) => out.errors.push(format!("removing {row}: {e}")),
            }
        }
    }
    for device in devices.iter().filter(|d| !present.contains(&alias(d))) {
        match add(table, device) {
            Ok(()) => out.added += 1,
            Err(e) => out.errors.push(format!("{}: {e}", device.mac)),
        }
    }
    out.rules = present.len() + out.added;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Window;

    /// A table in memory. `fail` names a call to refuse.
    #[derive(Default)]
    struct Fake {
        rows: Vec<(String, Vec<(String, String)>)>,
        next: u32,
        fail: Option<&'static str>,
    }

    impl Fake {
        fn value(&self, row: &str, name: &str) -> String {
            let params = &self.rows.iter().find(|(p, _)| p == row).unwrap().1;
            params
                .iter()
                .rev()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        }
        fn own(&self) -> Vec<&str> {
            self.rows
                .iter()
                .map(|(p, _)| p.as_str())
                .filter(|p| p.matches('.').count() == 4)
                .collect()
        }
    }

    impl Table for Fake {
        fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String> {
            Ok(self
                .own()
                .into_iter()
                .map(|p| {
                    (
                        p.to_string(),
                        self.value(p, "Alias"),
                        self.value(p, "Enable") == "true",
                    )
                })
                .collect())
        }
        fn add(&mut self, table: &str, params: &[(&str, &str)]) -> Result<String, String> {
            if self.fail == Some("schedule") && table.ends_with("Schedule.") {
                return Err("refused".into());
            }
            self.next += 1;
            let path = format!("{table}{}.", self.next);
            self.rows.push((
                path.clone(),
                params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ));
            Ok(path)
        }
        fn set(&mut self, row: &str, params: &[(&str, &str)]) -> Result<(), String> {
            let at = self
                .rows
                .iter()
                .position(|(p, _)| p == row)
                .ok_or("no such row")?;
            self.rows[at]
                .1
                .extend(params.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            Ok(())
        }
        fn delete(&mut self, row: &str) -> Result<(), String> {
            self.rows.retain(|(p, _)| !p.starts_with(row));
            Ok(())
        }
    }

    fn always(mac: &str) -> Device {
        Device {
            mac: mac.into(),
            rule: Rule::Always,
        }
    }

    fn evenings(mac: &str, minutes: u16) -> Device {
        let window = Window {
            days: [true, true, false, false, false, false, false],
            start: 21 * 60,
            minutes,
        };
        Device {
            mac: mac.into(),
            rule: Rule::During(vec![window]),
        }
    }

    #[test]
    fn adds_rows_with_their_windows_and_enables_them_last() {
        let mut t = Fake::default();
        let out = reconcile(
            &mut t,
            &[
                always("02:00:00:00:00:0A"),
                evenings("02:00:00:00:00:0B", 60),
            ],
        );
        assert_eq!(
            (out.rules, out.added, out.removed, out.errors.len()),
            (2, 2, 0, 0)
        );
        let scheduled = t.own()[1].to_string();
        assert_eq!(t.value(&scheduled, "PhysAddress"), "02:00:00:00:00:0B");
        assert_eq!(
            (
                t.value(&scheduled, "AccessPolicy"),
                t.value(&scheduled, "Enable")
            ),
            ("Deny".to_string(), "true".to_string())
        );
        let window = format!("{scheduled}Schedule.3.");
        assert_eq!(
            (
                t.value(&window, "Day"),
                t.value(&window, "StartTime"),
                t.value(&window, "Duration")
            ),
            ("Monday,Tuesday".into(), "21:00".into(), "3600".into())
        );
    }

    #[test]
    fn an_unchanged_policy_changes_nothing() {
        let mut t = Fake::default();
        let devices = [
            always("02:00:00:00:00:0A"),
            evenings("02:00:00:00:00:0B", 60),
        ];
        reconcile(&mut t, &devices);
        let before = t.rows.len();
        let out = reconcile(&mut t, &devices);
        assert_eq!((out.rules, out.added, out.removed), (2, 0, 0));
        assert_eq!(t.rows.len(), before);
    }

    #[test]
    fn a_changed_rule_replaces_its_row_and_a_dropped_device_loses_its() {
        let mut t = Fake::default();
        reconcile(
            &mut t,
            &[
                always("02:00:00:00:00:0A"),
                evenings("02:00:00:00:00:0B", 60),
            ],
        );
        let out = reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 90)]);
        assert_eq!((out.rules, out.added, out.removed), (1, 1, 2));
        assert_eq!(t.own().len(), 1);
    }

    #[test]
    fn rows_it_did_not_make_are_never_touched() {
        let mut t = Fake::default();
        let theirs = t
            .add(TABLE, &[("Alias", "cpe-1"), ("Enable", "true")])
            .unwrap();
        reconcile(&mut t, &[always("02:00:00:00:00:0A")]);
        let out = reconcile(&mut t, &[]);
        assert_eq!((out.rules, out.removed), (0, 1));
        assert_eq!(t.own(), [theirs.as_str()]);
    }

    #[test]
    fn a_row_whose_windows_were_refused_is_removed_not_left_blocking() {
        let mut t = Fake {
            fail: Some("schedule"),
            ..Default::default()
        };
        let out = reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 60)]);
        assert_eq!((out.rules, out.added, out.errors.len()), (0, 0, 1));
        assert!(t.own().is_empty());
    }

    #[test]
    fn a_row_left_disabled_by_a_crash_is_made_again() {
        let mut t = Fake::default();
        let device = always("02:00:00:00:00:0A");
        t.add(TABLE, &[("Alias", &alias(&device)), ("Enable", "false")])
            .unwrap();
        let out = reconcile(&mut t, &[device]);
        assert_eq!((out.rules, out.added, out.removed), (1, 1, 1));
        let row = t.own()[0].to_string();
        assert_eq!(t.value(&row, "Enable"), "true");
    }
}
