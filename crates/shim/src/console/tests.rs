//! The console's replies against the recorded ones (testdata/stk/console.txt,
//! see testdata/README.md; [`crate::testing::run`]), and its parsers.
use super::*;
use alloc::vec;

#[test]
fn vectors_console() {
    assert!(crate::testing::run("stk", "console") > 80);
}

/// "version": the build's commits (unknown without git)
#[test]
fn version() {
    let _l = crate::testing::locks();
    crate::testing::erase_all();
    let mut e = crate::testing::boot(crate::StkMenu::PROFILES, true);
    let v = crate::board::BoardCard::console_command(&mut *e, "version", CONSOLE_MAX).unwrap();
    assert!(v.starts_with("version freeEUICC-HW ") && v.contains(", freeEUICC ") && v.ends_with('\n'), "{v}");
    assert_eq!(v.contains(", rjcvm "), crate::HAS_JAVACARD);
    crate::testing::erase_all();
}

#[test]
fn parsers() {
    assert_eq!(unhex(b"0aFF", 10), Some(vec![0x0A, 0xFF]));
    assert_eq!(unhex(b"0aFF tail", 10), Some(vec![0x0A, 0xFF]));
    assert_eq!(unhex(b"0aF", 10), None);
    assert_eq!(unhex(b"zz", 10), None);
    assert_eq!(unhex(b"0011", 1), None);
    assert_eq!(unhex(b"", 1), Some(vec![]));
    assert_eq!(parse_decimal(b"-12"), Some(-12));
    assert_eq!(parse_decimal(b" +9"), Some(9));
    assert_eq!(parse_decimal(b"3 "), None);
    assert_eq!(parse_decimal(b"x"), None);
    assert_eq!(parse_decimal(b"-"), None);
    assert_eq!(parse_decimal(b"99999999999999999999999"), Some(i64::MAX));
    assert_eq!(truncated(String::from("abcdef"), 4), "abc");
    // the reply buffer: max - 1 bytes
    let mut o = Reply::new(5);
    write!(o, "abc");
    write!(o, "def");
    write!(o, "g");
    assert_eq!(o.text, "abcd");
    // review: cut on a character boundary, nothing after the cut
    let mut o = Reply::new(3);
    write!(o, "a\u{e9}");
    write!(o, "b");
    assert_eq!(o.into_string(), "a");
    let mut o = Reply::new(2);
    write!(o, "\u{e9}");
    assert_eq!(o.into_string(), "");
    // review: the most negative number is one (strtol: LONG_MIN)
    assert_eq!(parse_decimal(b"-9223372036854775808"), Some(i64::MIN));
    assert_eq!(parse_decimal(b"-99999999999999999999999"), Some(i64::MIN));
}

#[test]
fn commands() {
    let parsed = |line| Command::parse(line).map(|(c, a)| (c.name, a));
    assert_eq!(parsed("id"), Some(("id", "")));
    assert_eq!(parsed("id x"), None);
    assert_eq!(parsed("prov"), None);
    assert_eq!(parsed("prov "), Some(("prov", "")));
    assert_eq!(parsed("ble"), Some(("ble", "")));
    assert_eq!(parsed("ble  on"), Some(("ble", " on")));
    assert_eq!(parsed("eid "), None);
    assert_eq!(parsed("status"), None);
    assert_eq!(Provisioning::parse("keygen 1 brp"), Ok(Provisioning::Keygen { set: 1, curve: Curve::BrpP256 }));
    assert_eq!(Provisioning::parse("keygen 10 brp"), Err("usage: prov begin|put|keygen|commit|abort|default".into()));
    assert_eq!(
        Provisioning::parse("put 0 sk 0102 x"),
        Ok(Provisioning::Put { set: 0, field: Field::PrivateKey, data: vec![1, 2] })
    );
    assert_eq!(BleCommand::parse("txpower 1000"), Ok(BleCommand::TxPower(TxPowerSetting::Default)));
    assert_eq!(BleCommand::parse("txpower 128"), Ok(BleCommand::TxPower(TxPowerSetting::Invalid)));
    assert_eq!(BleCommand::parse("txpower -"), Ok(BleCommand::TxPower(TxPowerSetting::Default)));
}
