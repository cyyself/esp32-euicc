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
    assert_eq!(decode_text(b"\x04abc", 33, false).as_deref(), Some("abc"));
    assert_eq!(decode_text(b"\x04\x00\x02\x11\x1b\x14", 33, false).as_deref(), Some("@$_^"));
    assert_eq!(decode_text(b"\x04a b", 33, false), None);
    assert_eq!(decode_text(b"\x04\x1b", 33, false), None);
    assert_eq!(decode_text(b"\x08\x00a\x00b", 33, false).as_deref(), Some("ab"));
    assert_eq!(decode_text(b"\x08\x00a\x00", 33, false), None);
    assert_eq!(decode_text(b"", 33, false), None);
    assert_eq!(decode_text(b"\x04abc", 2, false), None); // longer than allowed
    assert_eq!(decode_text(b"\x04ab", 2, false).as_deref(), Some("ab"));
    // with spaces (a Wi-Fi network's name and password); control characters never
    assert_eq!(decode_text(b"\x04a b", 33, true).as_deref(), Some("a b"));
    assert_eq!(decode_text(b"\x08\x00a\x00 ", 33, true).as_deref(), Some("a "));
    assert_eq!(decode_text(b"\x08\x00a\x00 ", 33, false), None);
    assert_eq!(decode_text(b"\x04a\nb", 33, true), None);
    assert_eq!(decode_text(b"\x08\x00\x0a", 33, true), None);
    // a GET INPUT answer: nothing entered (a null text string), or a text
    assert_eq!(input_text(Some(b""), 21, false).as_deref(), Some(""));
    assert_eq!(input_text(Some(b"\x04"), 21, false).as_deref(), Some(""));
    assert_eq!(input_text(Some(b"\x041.2.3.4"), 21, false).as_deref(), Some("1.2.3.4"));
    assert_eq!(input_text(None, 21, false), None);
    // 8 septets packed into 7 bytes: "abcdefg" and the CR padding; "abcdef@" (a real '@')
    assert_eq!(decode_text(&[0x00, 0x61, 0xF1, 0x98, 0x5C, 0x36, 0x9F, 0x1B], 33, false).as_deref(), Some("abcdefg"));
    assert_eq!(decode_text(&[0x00, 0x61, 0xF1, 0x98, 0x5C, 0x36, 0x03, 0x1A], 33, false).as_deref(), Some("abcdef@"));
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
    assert_eq!(MainMenu::from_id(4), Some(MainMenu::Debug));
    assert_eq!((TraceMenu::from_id(7), TraceMenu::from_id(8)), (Some(TraceMenu::Relay), None));
    assert_eq!((WifiMenu::from_id(5), WifiMenu::from_id(6)), (Some(WifiMenu::Forget), None));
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

/// "Debug" (StkMenu::DEBUG): only on a platform with an APDU trace or Wi-Fi; the
/// trace's toggles and UDP address, Wi-Fi on/off, a network chosen from a scan (open,
/// or with its password) or entered, and forgotten
#[test]
fn debug_menu() {
    use crate::platform::testing::{trace, wifi, with_trace, with_wifi};
    use crate::platform::{TraceState, WifiNetwork, WifiState};
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let details = |command: &[u8]| {
        let at = if command[1] == 0x81 { 3 } else { 2 };
        hex::encode(&command[at..at + 5])
    };
    // the command holds `text`, in the GSM alphabet or in UCS-2
    let has = |command: &[u8], text: &str| {
        let ucs2: Vec<u8> = text.bytes().flat_map(|c| [0, c]).collect();
        hex::encode(command).contains(&hex::encode(text)) || hex::encode(command).contains(&hex::encode(ucs2))
    };
    // the TERMINAL RESPONSE to `command` (with a text string `text`, hex: GET INPUT),
    // then the card's next command (empty: none)
    let answer = |e: &mut Euicc, command: &[u8], text: Option<&str>| {
        let t = text.map(|t| format!("8D{:02X}{t}", t.len() / 2)).unwrap_or_default();
        let body = format!("{}82028281830100{t}", details(command));
        let r = x(e, &format!("80140000{:02X}{body}", body.len() / 2));
        if r.sw.sw1() == 0x91 {
            x(e, "8012000000").data
        } else {
            Vec::new()
        }
    };
    let text = |t: &str| format!("04{}", hex::encode(t)); // 8-bit default alphabet
                                                          // a terminal (with GET INPUT) starts: the main menu
    let main_menu = |e: &mut Euicc| {
        e.card_reset();
        x(e, "801000000AFFFFFFFF7F9F00DFFF00");
        let menu = x(e, "8012000000").data;
        answer(e, &menu, None);
        menu
    };
    // without a trace or Wi-Fi on the platform no "Debug", nor with them but without StkMenu::DEBUG
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::DEBUG, false);
    assert!(!has(&main_menu(&mut e), "Debug"));
    let _t = with_trace(TraceState::default());
    let found = alloc::vec![
        WifiNetwork { ssid: "Home".into(), rssi: -50, open: false },
        WifiNetwork { ssid: "Cafe".into(), rssi: -70, open: true },
    ];
    let wifi_state = WifiState {
        link: "off".into(),
        mac: Some([0xc8, 0xda, 0x29, 0x0b, 0x91, 0xf8]),
        ap: Some(([0xb8, 0x60, 0x61, 0x74, 0xd3, 0xd2], -51)),
        ..Default::default()
    };
    let _w = with_wifi(wifi_state, found);
    let mut e = boot(crate::StkMenu::PROFILES, false);
    assert!(!has(&main_menu(&mut e), "Debug"));
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::DEBUG, false);
    assert!(has(&main_menu(&mut e), "Debug"));
    // "Debug", then the items of `path` chosen in the menus that follow: the card's next command
    let open = |e: &mut Euicc, path: &[u8]| {
        assert_eq!(x(e, "80C2000009D30782020181900104").sw.sw1(), 0x91, "the debug menu");
        let mut command = x(e, "8012000000").data;
        assert!(has(&command, "Trace") && has(&command, "Wi-Fi"), "{}", hex::encode(&command));
        for &item in path {
            let r = x(e, &format!("801400000F{}820282818301009001{item:02X}", details(&command)));
            assert_eq!(r.sw.sw1(), 0x91, "item {item}");
            command = x(e, "8012000000").data;
        }
        command
    };
    // the trace: USB on, TCP on (Wi-Fi is off), the UDP address
    let shown = open(&mut e, &[1, 2]);
    assert!(has(&shown, "USB trace: on") && trace().unwrap().usb, "{}", hex::encode(&shown));
    answer(&mut e, &shown, None);
    let shown = open(&mut e, &[1, 3]);
    assert!(has(&shown, "TCP trace: on") && has(&shown, "(Wi-Fi is off)") && trace().unwrap().tcp);
    answer(&mut e, &shown, None);
    let input = open(&mut e, &[1, 4]);
    assert!(has(&input, "Send the trace to"));
    let shown = answer(&mut e, &input, Some(&text("192.168.1.10")));
    assert!(has(&shown, "UDP trace: 192.168.1.10"), "{}", hex::encode(&shown));
    answer(&mut e, &shown, None);
    let input = open(&mut e, &[1, 4]);
    let shown = answer(&mut e, &input, Some(&text("nowhere")));
    assert!(has(&shown, "Not changed: 'nowhere'"), "{}", hex::encode(&shown));
    assert_eq!(trace().unwrap().udp.as_deref(), Some("192.168.1.10"));
    answer(&mut e, &shown, None);
    let input = open(&mut e, &[1, 4]);
    let shown = answer(&mut e, &input, Some("")); // a null text string: nothing entered
    assert!(has(&shown, "UDP trace: off") && trace().unwrap().udp.is_none());
    answer(&mut e, &shown, None);
    // the TCP clients allowed: a list, then nothing entered (any)
    let input = open(&mut e, &[1, 6]);
    assert!(has(&input, "TCP clients allowed"), "{}", hex::encode(&input));
    let shown = answer(&mut e, &input, Some(&text("192.168.1.0/24, 10.0.0.5")));
    assert!(has(&shown, "TCP clients: 192.168.1.0/24, 10.0.0.5"), "{}", hex::encode(&shown));
    assert_eq!(trace().unwrap().allow.as_deref(), Some("192.168.1.0/24, 10.0.0.5"));
    answer(&mut e, &shown, None);
    let input = open(&mut e, &[1, 6]);
    let shown = answer(&mut e, &input, Some(""));
    assert!(has(&shown, "TCP clients: any") && trace().unwrap().allow.is_none());
    answer(&mut e, &shown, None);
    let shown = open(&mut e, &[1, 5]); // all off
    let s = trace().unwrap();
    assert!(!s.usb && !s.tcp && s.udp.is_none() && has(&shown, "USB trace: off"));
    answer(&mut e, &shown, None);
    // Wi-Fi on; a scan: the open network is joined at once, the other one asks for its password
    let shown = open(&mut e, &[2, 2]);
    assert!(has(&shown, "Wi-Fi: on") && wifi().unwrap().on);
    assert!(has(&shown, "AP: b8:60:61:74:d3:d2, -51 dBm"), "{}", hex::encode(&shown));
    assert!(has(&shown, "This board: c8:da:29:0b:91:f8"), "{}", hex::encode(&shown));
    answer(&mut e, &shown, None);
    let networks = open(&mut e, &[2, 3]);
    assert!(has(&networks, "Home -50 dBm") && has(&networks, "Cafe -70 dBm open"), "{}", hex::encode(&networks));
    let r = x(&mut e, &format!("801400000F{}820282818301009001{:02X}", details(&networks), 2));
    assert_eq!(r.sw.sw1(), 0x91);
    let shown = x(&mut e, "8012000000").data;
    assert!(has(&shown, "Network set") && has(&shown, "Network: Cafe"), "{}", hex::encode(&shown));
    answer(&mut e, &shown, None);
    let networks = open(&mut e, &[2, 3]);
    x(&mut e, &format!("801400000F{}820282818301009001{:02X}", details(&networks), 1));
    let input = x(&mut e, "8012000000").data;
    assert!(has(&input, "Wi-Fi password"), "{}", hex::encode(&input));
    let shown = answer(&mut e, &input, Some(&text("short")));
    assert!(has(&shown, "8 to 63 characters") && wifi().unwrap().network.as_deref() == Some("Cafe"));
    answer(&mut e, &shown, None);
    let networks = open(&mut e, &[2, 3]);
    x(&mut e, &format!("801400000F{}820282818301009001{:02X}", details(&networks), 1));
    let input = x(&mut e, "8012000000").data;
    let shown = answer(&mut e, &input, Some(&text("secret 123")));
    assert!(has(&shown, "Network: Home"), "{}", hex::encode(&shown));
    answer(&mut e, &shown, None);
    // a network entered (an open one: no password), then forgotten; Wi-Fi off
    let input = open(&mut e, &[2, 4]);
    let input = answer(&mut e, &input, Some(&text("My Net")));
    assert!(has(&input, "Wi-Fi password"), "{}", hex::encode(&input));
    let shown = answer(&mut e, &input, Some(""));
    assert!(has(&shown, "Network: My Net") && wifi().unwrap().network.as_deref() == Some("My Net"));
    answer(&mut e, &shown, None);
    let shown = open(&mut e, &[2, 5]);
    assert!(has(&shown, "Network: none") && wifi().unwrap().network.is_none());
    answer(&mut e, &shown, None);
    let shown = open(&mut e, &[2, 2]);
    assert!(has(&shown, "Wi-Fi: off") && !wifi().unwrap().on);
    answer(&mut e, &shown, None);
    // a phone without GET INPUT: a secured network found cannot be chosen (no password)
    e.card_reset();
    x(&mut e, "801000000AFFFFFBFF7F9F00DFFF00");
    let menu = x(&mut e, "8012000000").data;
    answer(&mut e, &menu, None);
    let networks = open(&mut e, &[2, 3]);
    x(&mut e, &format!("801400000F{}820282818301009001{:02X}", details(&networks), 1));
    let shown = x(&mut e, "8012000000").data;
    assert!(has(&shown, "No password entry"), "{}", hex::encode(&shown));
    assert!(wifi().unwrap().network.is_none());
    answer(&mut e, &shown, None);
    erase_all();
}

/// Debug -> Trace -> Relay: turned on with no address it asks for one, which turns it on;
/// then off and on again with the address kept.
#[test]
fn relay_menu() {
    use crate::platform::testing::{relay, with_relay, with_trace};
    use crate::platform::{RelayState, TraceState};
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let details = |command: &[u8]| {
        let at = if command[1] == 0x81 { 3 } else { 2 };
        hex::encode(&command[at..at + 5])
    };
    let has = |command: &[u8], text: &str| {
        let ucs2: Vec<u8> = text.bytes().flat_map(|c| [0, c]).collect();
        hex::encode(command).contains(&hex::encode(text)) || hex::encode(command).contains(&hex::encode(ucs2))
    };
    // the TERMINAL RESPONSE to `command` with `rest` (an item, a text): the next command
    let answer = |e: &mut Euicc, command: &[u8], rest: &str| {
        let body = format!("{}82028281830100{rest}", details(command));
        let r = x(e, &format!("80140000{:02X}{body}", body.len() / 2));
        if r.sw.sw1() == 0x91 {
            x(e, "8012000000").data
        } else {
            Vec::new()
        }
    };
    let start = |e: &mut Euicc, profile: &str| {
        e.card_reset();
        x(e, &format!("801000000A{profile}"));
        let menu = x(e, "8012000000").data;
        answer(e, &menu, "");
        menu
    };
    let open = |e: &mut Euicc| {
        assert_eq!(x(e, "80C2000009D30782020181900104").sw.sw1(), 0x91, "the debug menu");
        let debug = x(e, "8012000000").data;
        let trace = answer(e, &debug, "900101");
        let on = relay().unwrap().on;
        assert!(has(&trace, if on { "Relay: on" } else { "Relay: off" }), "{}", hex::encode(&trace));
        answer(e, &trace, "900107")
    };
    let _t = with_trace(TraceState::default());
    let _r = with_relay(RelayState::default());
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::DEBUG, false);
    assert!(has(&start(&mut e, "FFFFFFFF7F9F00DFFF00"), "Debug"));
    let menu = open(&mut e);
    assert!(has(&menu, "Turn relay on") && has(&menu, "Address: none"), "{}", hex::encode(&menu));
    let input = answer(&mut e, &menu, "900102");
    assert!(has(&input, "Computer with the SIM"), "{}", hex::encode(&input));
    let address = format!("8D{:02X}04{}", "10.0.0.5".len() + 1, hex::encode("10.0.0.5"));
    let shown = answer(&mut e, &input, &address);
    assert!(has(&shown, "Relay: on") && has(&shown, "Address: 10.0.0.5"), "{}", hex::encode(&shown));
    assert!(relay().unwrap().on);
    answer(&mut e, &shown, "");
    for on in [false, true] {
        let menu = open(&mut e);
        let shown = answer(&mut e, &menu, "900102");
        assert!(has(&shown, if on { "Relay: on" } else { "Relay: off" }), "{}", hex::encode(&shown));
        assert_eq!((relay().unwrap().on, relay().unwrap().address.as_deref()), (on, Some("10.0.0.5")));
        answer(&mut e, &shown, "");
    }
    // lent to a board, then to none
    let menu = open(&mut e);
    assert!(has(&menu, "Lend this card: off"), "{}", hex::encode(&menu));
    let input = answer(&mut e, &menu, "900104");
    assert!(has(&input, "Lend this card to"), "{}", hex::encode(&input));
    let boards = format!("8D{:02X}04{}", "10.0.0.9".len() + 1, hex::encode("10.0.0.9"));
    let shown = answer(&mut e, &input, &boards);
    assert!(has(&shown, "This card lent to: 10.0.0.9"), "{}", hex::encode(&shown));
    answer(&mut e, &shown, "");
    let menu = open(&mut e);
    let input = answer(&mut e, &menu, "900104");
    let shown = answer(&mut e, &input, "8D00");
    assert!(!has(&shown, "lent to") && relay().unwrap().lent_to.is_none(), "{}", hex::encode(&shown));
    answer(&mut e, &shown, "");
    // no GET INPUT: no address to enter, turning it on without one says why not
    let _r = with_relay(RelayState::default());
    start(&mut e, "FFFFFBFF7F9F00DFFF00");
    let menu = open(&mut e);
    assert!(!has(&menu, "Address"), "{}", hex::encode(&menu));
    let shown = answer(&mut e, &menu, "900102");
    assert!(has(&shown, "Not changed: no address set"), "{}", hex::encode(&shown));
}

/// A phone that goes on after a card reset without TERMINAL PROFILE (an iPhone after the
/// board restarted): its menu selection is answered with its last profile.
#[test]
fn menu_without_terminal_profile() {
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let select_profiles = "80C2000009D30782020181900101";
    // no profile ever: nothing to answer with
    let mut e = boot(crate::StkMenu::PROFILES, false);
    e.card_reset();
    assert_eq!(x(&mut e, select_profiles).sw, Sw::OK);
    // a session with one, then a reset (the board restarted: a new core) without one
    e.card_reset();
    assert_eq!(x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00").sw.sw1(), 0x91);
    let mut e = boot(crate::StkMenu::PROFILES, false);
    e.card_reset();
    let r = x(&mut e, select_profiles);
    assert_eq!(r.sw.sw1(), 0x91, "the profiles menu is announced");
    let menu = x(&mut e, "8012000000").data;
    // after D0 and its length
    let details = if menu[1] == 0x81 { 3 } else { 2 };
    // the profiles (SELECT ITEM), or that there are none (DISPLAY TEXT): not the menu again
    assert!([0x24, 0x21].contains(&menu[details + 3]), "{}", hex::encode(&menu));
}

/// Debug shows the SIM contacts' speed, and the fastest the card offers.
#[test]
fn speed_in_debug_menu() {
    use crate::platform::testing::set_speed;
    use crate::platform::ContactsSpeed;
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    let _l = locks();
    erase_all();
    let x = |e: &mut Euicc, c: &str| e.process_command(&hex::decode(c).unwrap(), 300);
    let has = |command: &[u8], text: &str| {
        let ucs2: Vec<u8> = text.bytes().flat_map(|c| [0, c]).collect();
        hex::encode(command).contains(&hex::encode(text)) || hex::encode(command).contains(&hex::encode(ucs2))
    };
    set_speed(Some(ContactsSpeed { clk_hz: 4_800_000, f: 372, d: 1, t1: false }));
    let mut e = boot(crate::StkMenu::PROFILES | crate::StkMenu::DEBUG, false);
    e.card_reset();
    x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
    let menu = x(&mut e, "8012000000").data;
    assert!(has(&menu, "Debug"), "{}", hex::encode(&menu));
    x(&mut e, "801400000C810301250082028281830100");
    assert_eq!(x(&mut e, "80C2000009D30782020181900104").sw.sw1(), 0x91);
    let debug = x(&mut e, "8012000000").data;
    assert!(has(&debug, "Card speed: 12.9 kbit/s, T=0"), "{}", hex::encode(&debug));
    let at = if debug[1] == 0x81 { 3 } else { 2 };
    let details = hex::encode(&debug[at..at + 5]);
    let r = x(&mut e, &format!("801400000F{details}82028281830100900103"));
    assert_eq!(r.sw.sw1(), 0x91);
    let shown = x(&mut e, "8012000000").data;
    assert!(has(&shown, "Card speed: 12.9 kbit/s, T=0\nF=372 D=1, clock 4.80 MHz"), "{}", hex::encode(&shown));
    assert!(has(&shown, "The card offers up to F=512 D=32 (300.0 kbit/s)"), "{}", hex::encode(&shown));
    set_speed(None);
}
