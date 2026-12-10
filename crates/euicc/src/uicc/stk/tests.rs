//! Differential tests of the SIM Toolkit menu against the C core (the vectors
//! of testdata/stk, see testdata/README.md, replayed by the runner of ota/tests.rs on
//! the whole card), and unit tests of the commands and texts.
use super::*;
use crate::uicc::ota::tests::run;

#[test]
fn vectors_menu() {
    assert!(run("stk", "menu") > 150);
}

#[test]
fn vectors_ble() {
    assert!(run("stk", "ble") > 300);
}

#[test]
fn vectors_stkonoff() {
    assert!(run("stk", "stkonoff") > 20);
}

#[test]
fn text_helpers() {
    use super::text::*;
    // GSM-safe characters: the same in ASCII and the default alphabet
    assert!(gsm_safe(b'A') && gsm_safe(b'?') && gsm_safe(b' ') && gsm_safe(b'\n'));
    assert!(!gsm_safe(b'$') && !gsm_safe(b'@') && !gsm_safe(b'_') && !gsm_safe(0x80));
    // UTF-8 -> UCS-2: 1, 2, 3 byte sequences; 4 byte ones and stray bytes '?'
    assert_eq!(ucs2("aé✓😀".as_bytes()).take(10).collect::<Vec<u16>>(), [0x0061, 0x00E9, 0x2713, 0x003F]);
    assert_eq!(ucs2(b"\xC3").collect::<Vec<u16>>(), [0x003F]); // truncated: '?'
    assert_eq!(ucs2(b"abc").take(2).count(), 2);
    // alpha identifiers and text strings: GSM, or UCS-2 when needed and displayable
    assert_eq!(alpha("aé".as_bytes(), 40, false), b"a?");
    assert_eq!(alpha("aé".as_bytes(), 40, true), [0x80, 0x00, 0x61, 0x00, 0xE9]);
    assert_eq!(alpha(b"a\nb", 2, true), b"a?");
    assert_eq!(text_string(b"$1", false), b"\x04?1");
    assert_eq!(text_string("é".as_bytes(), true), [0x08, 0x00, 0xE9]);
    assert_eq!(until_nul(b"ab\0c"), b"ab");
    // GET INPUT answers
    assert_eq!(decode_text(b"\x04abc", 33).as_deref(), Some("abc"));
    assert_eq!(decode_text(b"\x04\x00\x02\x11\x1b\x14", 33).as_deref(), Some("@$_^"));
    assert_eq!(decode_text(b"\x04a b", 33), None);
    assert_eq!(decode_text(b"\x04\x1b", 33), None);
    assert_eq!(decode_text(b"\x08\x00a\x00b", 33).as_deref(), Some("ab"));
    assert_eq!(decode_text(b"\x08\x00a\x00", 33), None);
    assert_eq!(decode_text(b"", 33), None);
    assert_eq!(decode_text(b"\x04abc", 2), None); // longer than allowed
    assert_eq!(decode_text(b"\x04ab", 2).as_deref(), Some("ab"));
    // 8 septets packed into 7 bytes: "abcdefg" and the CR padding; "abcdef@" (a real '@')
    assert_eq!(decode_text(&[0x00, 0x61, 0xF1, 0x98, 0x5C, 0x36, 0x9F, 0x1B], 33).as_deref(), Some("abcdefg"));
    assert_eq!(decode_text(&[0x00, 0x61, 0xF1, 0x98, 0x5C, 0x36, 0x03, 0x1A], 33).as_deref(), Some("abcdef@"));
    assert_eq!(format!("{}", Dbm(-12)), "-12 dBm");
    assert_eq!(format!("{}", Dbm(0)), "0 dBm");
    assert_eq!(format!("{}", Dbm(9)), "+9 dBm");
    let mut s = String::from("aé");
    truncate(&mut s, 2); // 2 bytes: not inside the 'é'
    assert_eq!(s, "a");
    // review: shortened alpha identifiers stay valid ones
    assert_eq!(shorten_alpha(&[0x81, 5, 0x0C, 1, 2, 3, 4, 5], 6), [0x81, 3, 0x0C, 1, 2, 3]);
    assert_eq!(shorten_alpha(&[0x82, 4, 0x04, 0x10, 1, 2, 3, 4], 6), [0x82, 2, 0x04, 0x10, 1, 2]);
    assert_eq!(shorten_alpha(&[0x80, 0, 0x41, 0, 0x42], 4), [0x80, 0, 0x41]);
    assert_eq!(shorten_alpha(b"ab\x1b(", 3), b"ab");
    assert_eq!(shorten_alpha(b"abc", 3), b"abc");
}

#[test]
fn commands() {
    // SELECT ITEM to the terminal: command details, device identities, the items
    let mut c = ProactiveCommand::new(7, CommandType::SelectItem, Qualifier::HELP_AVAILABLE, Device::Terminal);
    c.put(Tag::ITEM, &[1, b'A']);
    c.put_optional(Tag::ITEMS_NEXT_ACTION_INDICATOR, &[0x24]);
    assert_eq!(
        c.encode().unwrap(),
        [0xD0, 0x10, 0x81, 3, 7, 0x24, 0x80, 0x82, 2, 0x81, 0x82, 0x8F, 2, 1, b'A', 0x18, 1, 0x24]
    );
    // a long data object: a two-byte length; beyond 252 bytes: too long
    c.put(Tag::TEXT_STRING, &[0x04; 200]);
    assert_eq!(c.encode().unwrap()[..3], [0xD0, 0x81, 0xDB]);
    c.put(Tag::TEXT_STRING, &[0x04; 32]);
    assert!(c.is_too_long() && c.encode().is_none());
    // the terminal profile's facilities
    let tp = TerminalProfile::new(&[0x08, 0x40, 0x01, 0x21]);
    assert!(
        tp.supports(Facility::MENU_SELECTION)
            && tp.supports(Facility::UCS2_DISPLAY)
            && tp.supports(Facility::SET_UP_MENU)
    );
    assert!(!tp.supports(Facility::GET_INPUT) && !tp.supports(Facility::SET_UP_EVENT_LIST));
    // a TERMINAL RESPONSE: details, device identities, result, item identifier
    let r = TerminalResponse::parse(&[0x81, 3, 7, 0x24, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x00, 0x90, 1, 2]).unwrap();
    assert_eq!((r.details, r.result, r.item), ([7, 0x24, 0], GeneralResult(0), Some(2)));
    assert!(r.result.is_performed() && GeneralResult::BACKWARD_MOVE.is_user_ending());
    assert!(!GeneralResult::HELP_REQUIRED.is_user_ending() && !GeneralResult(0x20).is_performed());
    assert!(TerminalResponse::parse(&[0x81, 2, 7, 0x24, 0x83, 1, 0]).is_none()); // short details
    assert!(TerminalResponse::parse(&[0x81, 3, 7, 0x24, 0, 0x83]).is_none()); // malformed

    // review: a two-byte tag is none of the one-byte tags ('9F0B' is not SMS TPDU)
    let tag = |b: &[u8]| Tag::of(&crate::tlv::Tlv::parse(b).unwrap());
    assert_eq!((tag(&[0x8B, 0x00]), tag(&[0x0B, 0x00])), (Tag::SMS_TPDU, Tag::SMS_TPDU));
    assert_ne!(tag(&[0x9F, 0x0B, 0x00]), Tag::SMS_TPDU);
    assert_eq!(MainMenu::from_id(3), Some(MainMenu::Toolkit));
    assert_eq!(BluetoothMenu::from_id(7), None);
}

#[test]
fn labels() {
    let mut p = Profile::installed_for_test([0x98, 0x88, 0x21, 0x10, 0x00, 0x00, 0x04, 0x68, 0x80, 0xF1]);
    assert_eq!(profile_label(&p, 64), b"8988120100004086081");
    assert_eq!(profile_label(&p, 5), b"8988");
    p.set_metadata_for_test(crate::tlv::tlv(
        crate::tlv::Tag(0xBF25),
        &[crate::tlv::tlv(crate::tlv::Tag(0x91), b"SPN"), crate::tlv::tlv(crate::tlv::Tag(0x92), b"Name")].concat(),
    ));
    assert_eq!(profile_label(&p, 64), b"Name");
    p.set_metadata_for_test(crate::tlv::tlv(crate::tlv::Tag(0xBF25), &crate::tlv::tlv(crate::tlv::Tag(0x91), b"SPN")));
    assert_eq!(profile_label(&p, 2), b"SP");
    // review: an empty profile name gives way to the service provider name
    p.set_metadata_for_test(crate::tlv::tlv(
        crate::tlv::Tag(0xBF25),
        &[crate::tlv::tlv(crate::tlv::Tag(0x91), b"SPN"), crate::tlv::tlv(crate::tlv::Tag(0x92), b"")].concat(),
    ));
    assert_eq!(profile_label(&p, 64), b"SPN");
    p.set_nickname_for_test(4, b"nick");
    assert_eq!(profile_label(&p, 64), b"nick");
    p.set_nickname_for_test(200, b"nick"); // a damaged record: the array, not the fields after it
    assert_eq!(profile_label(&p, 66).len(), 64);
}

/// review: "stk off" during a dialog (here SELECT ITEM of the Bluetooth menu,
/// fetched, its TERMINAL RESPONSE outstanding) does not replace it; the menu
/// is removed once the dialog ended
#[test]
fn menu_off_during_a_dialog() {
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::BLE, false);
    e.card_reset();
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let r = x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00"); // TERMINAL PROFILE: SET UP MENU pending
    assert_eq!(r.sw.sw1(), 0x91);
    // the command details of a fetched command (D0 L, or D0 81 L)
    let details = |command: &[u8]| {
        let at = if command[1] == 0x81 { 3 } else { 2 };
        command[at..at + 5].to_vec()
    };
    // the terminal response to a fetched command, with `result`
    let terminal_response =
        |command: &[u8], result: u8| format!("801400000C{}820282818301{result:02X}", hex::encode(details(command)));
    let menu = x(&mut e, "8012000000").data;
    assert_eq!(x(&mut e, &terminal_response(&menu, 0)).sw, Sw::OK);
    assert!(x(&mut e, "80C2000009D30782020181900102").sw.sw1() == 0x91, "the Bluetooth menu");
    let select_item = x(&mut e, "8012000000").data;
    assert_eq!(details(&select_item)[3], CommandType::SelectItem as u8);
    assert!(e.console_command("stk off", 4096).unwrap().ends_with("OK\n"));
    assert!(!e.proactive_pending(), "the dialog's command stays the one outstanding");
    let r = x(&mut e, &terminal_response(&select_item, 0x10)); // ended by the user
    assert_eq!(r.sw.sw1(), 0x91, "now the menu goes");
    assert_eq!(e.proactive_pending_type(), Some(CommandType::SetUpMenu as u8));
    erase_all();
}

/// review: "New random password" without random numbers sets none (it was
/// the bytes of a zeroed buffer)
#[test]
fn random_password_needs_random_numbers() {
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::BLE, false);
    e.card_reset();
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let details = |command: &[u8]| {
        let at = if command[1] == 0x81 { 3 } else { 2 };
        hex::encode(&command[at..at + 5])
    };
    x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
    let menu = x(&mut e, "8012000000").data;
    x(&mut e, &format!("801400000C{}82028281830100", details(&menu)));
    x(&mut e, "80C2000009D30782020181900102"); // the Bluetooth menu
    let select_item = x(&mut e, "8012000000").data;
    let protocol = e.blecfg.settings().protocols().iter().copied().find(|p| p.has_password()).unwrap();
    let before = String::from(e.blecfg.settings().protocol(protocol).password());
    {
        let _f = crate::platform::testing::fail_random();
        // item 4: a new random password
        x(&mut e, &format!("801400000F{}82028281830100900104", details(&select_item)));
    }
    assert_eq!(e.blecfg.settings().protocol(protocol).password(), before);
    let message = x(&mut e, "8012000000").data;
    assert!(hex::encode(&message).contains(&hex::encode(b"no random numbers")), "{}", hex::encode(&message));
    erase_all();
}

/// review: "stk off" that cannot be stored changes nothing (a restart would
/// have turned the menu on again) and says so
#[test]
fn menu_setting_stored_first() {
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::BLE, false);
    {
        let _f = crate::platform::testing::fail_storage();
        let reply = e.console_command("stk off", 4096).unwrap();
        assert_eq!(reply, "ERR stk: the setting could not be stored\n");
    }
    assert!(e.stk_enabled());
    assert!(e.console_command("stk off", 4096).unwrap().ends_with("OK\n"));
    assert!(!e.stk_enabled());
    erase_all();
}

/// review: BLE settings that cannot be stored say so: the transmit power
/// chosen in the menu (before, the unchanged power was shown as set), and
/// on the console the power (before, "txpower: one of ...") and the resets
/// of the protocols and the name (before, in effect until the next start)
#[test]
fn ble_settings_not_stored() {
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::BLE, false);
    e.card_reset();
    e.blecfg.set_tx_levels(&[0, 9], 0);
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let details = |command: &[u8]| {
        let at = if command[1] == 0x81 { 3 } else { 2 };
        hex::encode(&command[at..at + 5])
    };
    x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
    let menu = x(&mut e, "8012000000").data;
    x(&mut e, &format!("801400000C{}82028281830100", details(&menu)));
    let before = e.blecfg.settings().clone();
    {
        let _f = crate::platform::testing::fail_storage();
        e.tx_power_chosen(TX_FIRST_LEVEL_ITEM + 1); // +9 dBm
        let message = x(&mut e, "8012000000").data;
        let want = b"Not changed: the settings could not be stored";
        assert!(hex::encode(&message).contains(&hex::encode(want)), "{}", hex::encode(&message));
        for command in ["ble txpower 9", "ble protocol -", "ble name -"] {
            let reply = e.console_command(command, 4096).unwrap();
            assert_eq!(reply, "ERR the settings could not be stored\n", "{command}");
        }
    }
    assert_eq!(e.blecfg.settings(), &before);
    erase_all();
}
