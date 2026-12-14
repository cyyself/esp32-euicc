//! The way back from the relay (`transport::relay`) on the phone: while the
//! phone's session is relayed it shows the other SIM's toolkit menu, not the
//! eUICC's, so [`RelayedMenu`] adds an item to it, "Use the board's eUICC"
//! ([`RelayedMenu::chosen`]: the firmware then turns the relay off), and asks the
//! phone to reset the card (REFRESH).  A SIM without a menu gets one with that item.
//!
//! Only a build with the debug menu puts it between the phone and the other card
//! (a relay without it changes nothing).  To add the item it has to see a SET UP
//! MENU before the phone is told its length ('91xx'): it fetches the other card's
//! proactive commands as soon as they are announced and hands them to the phone's
//! FETCH.  TERMINAL RESPONSEs go to the other card, but for the commands made here.

use alloc::vec::Vec;

use freeeuicc::apdu::{Ins, Response, Sw};
use freeeuicc::tlv;
use freeeuicc::toolkit::{
    CommandType, Device, GeneralResult, ProactiveCommand, Qualifier, Tag, Template, TerminalProfile,
};

/// REFRESH (TS 102 223 6.6.13) of mode UICC reset: command details (number 1,
/// REFRESH, UICC reset), device identities (the UICC to the terminal).
const REFRESH_UICC_RESET: [u8; 11] = [0xD0, 0x09, 0x81, 0x03, 0x01, 0x01, 0x04, 0x82, 0x02, 0x81, 0x82];

/// The item, and the title of the menu of a SIM that has none.
const ITEM_TEXT: &[u8] = b"Use the board's eUICC";
const TITLE: &[u8] = b"vpcd client";

/// SW1 of '91xx': a proactive command of xx bytes is waiting.
const SW1_PROACTIVE: u8 = 0x91;
const SW1_WRONG_LE: u8 = 0x6C;
/// The classes of the toolkit commands: the UICC's and the GSM SIM's.
const CLASSES: [u8; 2] = [0x80, 0xA0];
/// The longest proactive command ('9100'), and the longest value of one the item is
/// added to.
const COMMAND_MAX: usize = 256;
const VALUE_MAX: usize = 252;
/// The lists with an entry per item (TS 102 223 8.32, 8.73) that only decorate a
/// menu: left out, as the added item has no icon or attribute.
const ITEM_ICONS: u8 = 0x1F;
const ITEM_TEXT_ATTRIBUTES: u8 = 0x51;

/// Whose a proactive command is: who gets its TERMINAL RESPONSE.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Owner {
    /// the other card
    Card,
    /// this module
    Board,
}

/// A proactive command for the phone.
struct Command {
    owner: Owner,
    bytes: Vec<u8>,
    /// a SET UP MENU: the identifier of the added item in it, if it has the item
    menu: Option<Option<u8>>,
}

impl Command {
    fn refresh() -> Command {
        Command { owner: Owner::Board, bytes: REFRESH_UICC_RESET.to_vec(), menu: None }
    }
}

/// The toolkit session of a relayed session of the phone's.
#[derive(Default)]
pub struct RelayedMenu {
    /// the phone has menus (its TERMINAL PROFILE); until then nothing is changed
    menus: bool,
    /// the class of its toolkit commands
    class: u8,
    /// the command announced to the phone, not fetched yet
    held: Option<Command>,
    /// the command the phone fetched, until its TERMINAL RESPONSE: whose, and its menu
    fetched: Option<(Owner, Option<Option<u8>>)>,
    /// the other card's command kept back during one of this module's: its length
    kept_back: Option<u8>,
    /// a menu was made for the phone
    menu_made: bool,
    /// the identifier of the added item in the menu the phone has
    item: Option<u8>,
    /// the item was chosen
    chosen: bool,
    /// the phone is to be asked to reset the card
    leaving: Leaving,
}

/// Where [`RelayedMenu::leave`] is, once per TERMINAL PROFILE.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Leaving {
    #[default]
    No,
    /// the REFRESH follows the proactive command outstanding, if one is
    Asked,
    /// the REFRESH was announced
    Announced,
}

/// A COMPREHENSION-TLV object (TS 102 223 7.1): its tag without the flag, its value,
/// and the whole of it.
struct Object<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

/// The objects of a template's value; None if they are malformed.
fn objects(mut rest: &[u8]) -> Option<Vec<Object<'_>>> {
    let mut found = Vec::new();
    while let Some(&tag) = rest.first() {
        let tag_len = if tag & 0x7F == 0x7F { 3 } else { 1 }; // '7F' / 'FF': a three-byte tag
        let (header, len) = match *rest.get(tag_len)? {
            0x81 => (tag_len + 2, *rest.get(tag_len + 1)?),
            len if len < 0x80 => (tag_len + 1, len),
            _ => return None,
        };
        let raw = rest.get(..header + usize::from(len))?;
        found.push(Object { tag: tag & 0x7F, value: &raw[header..], raw });
        rest = &rest[raw.len()..];
    }
    Some(found)
}

/// The value of a template (`D0`, `D3`): tag, length ('81' before one over 127).
fn template(command: &[u8], template: Template) -> Option<&[u8]> {
    let rest = command.strip_prefix(&[template as u8])?;
    let (len, value) = match *rest {
        [0x81, len, ref value @ ..] | [len @ 0..=0x7F, ref value @ ..] => (len, value),
        _ => return None,
    };
    value.get(..usize::from(len))
}

impl RelayedMenu {
    /// The added item was chosen since the last call: the relay is to be turned off.
    pub fn chosen(&mut self) -> bool {
        core::mem::take(&mut self.chosen)
    }

    /// The relay was turned off: ask the phone to reset the card (a REFRESH, once the
    /// phone has menus and no other proactive command is outstanding; only once, if
    /// the phone does not do it).
    pub fn leave(&mut self) {
        if self.leaving == Leaving::No {
            self.leaving = Leaving::Asked;
        }
    }

    /// A command TPDU of the phone's: the answer.  `card` sends a TPDU to the other
    /// card.
    pub fn command(&mut self, tpdu: &[u8], card: &mut dyn FnMut(&[u8]) -> Response) -> Response {
        let (class, ins, data) = match *tpdu {
            [class, ins, _, _, _, ref data @ ..] if CLASSES.contains(&class) => (class, Ins(ins), data),
            _ => (0, Ins(0), &[][..]), // not a toolkit command
        };
        match ins {
            Ins::TERMINAL_PROFILE => {
                let menus = TerminalProfile::new(data).has_menus();
                *self = RelayedMenu { menus, class, ..RelayedMenu::default() };
            }
            Ins::FETCH => {
                if let Some(command) = self.held.take() {
                    self.fetched = Some((command.owner, command.menu));
                    return Response { data: command.bytes, sw: Sw::OK };
                }
            }
            Ins::TERMINAL_RESPONSE => {
                let fetched = self.fetched.take();
                if let Some((_, Some(item))) = fetched {
                    if performed(data) {
                        self.item = item; // the phone has this menu now
                    }
                }
                if matches!(fetched, Some((Owner::Board, _))) {
                    let sw = match self.kept_back.take() {
                        Some(len) => Sw::new(SW1_PROACTIVE, len),
                        None => Sw::OK,
                    };
                    return self.announce(Response::status(sw), card);
                }
            }
            Ins::ENVELOPE if self.selects_item(data) => {
                let help = template(data, Template::MenuSelection)
                    .and_then(objects)
                    .is_some_and(|o| o.iter().any(|o| Tag::HELP_REQUEST.is(o.tag)));
                if !help {
                    self.chosen = true;
                    self.leaving = Leaving::Asked;
                }
                return self.announce(Response::status(Sw::OK), card);
            }
            _ => {}
        }
        let answer = card(tpdu);
        self.announce(answer, card)
    }

    /// The menu selection of the added item.
    fn selects_item(&self, envelope: &[u8]) -> bool {
        self.item.is_some()
            && template(envelope, Template::MenuSelection)
                .and_then(objects)
                .and_then(|o| o.iter().find(|o| Tag::ITEM_IDENTIFIER.is(o.tag)).and_then(|o| o.value.first().copied()))
                == self.item
    }

    /// The other card's answer as the phone gets it: '91xx' with the length of the
    /// command held for it.
    fn announce(&mut self, mut answer: Response, card: &mut dyn FnMut(&[u8]) -> Response) -> Response {
        if !self.menus {
            return answer;
        }
        let ours = matches!(self.fetched, Some((Owner::Board, _)))
            || self.held.as_ref().is_some_and(|c| c.owner == Owner::Board);
        if answer.sw.sw1() == SW1_PROACTIVE {
            if ours {
                // one command at a time: the other card's after this one
                self.kept_back = Some(answer.sw.sw2());
                answer.sw = Sw::OK;
            } else if !self.fetch(answer.sw.sw2(), card) {
                return answer; // the phone's FETCH will get the other card's answer
            } else {
                answer.sw = Sw::OK;
            }
        }
        if answer.sw == Sw::OK {
            if self.held.is_none() && self.fetched.is_none() {
                if self.leaving == Leaving::Asked {
                    self.leaving = Leaving::Announced;
                    self.held = Some(Command::refresh());
                } else if !self.menu_made {
                    self.hold_own_menu(); // the other card has none (so far)
                }
            }
            if let Some(command) = &self.held {
                answer.sw = Sw::new(SW1_PROACTIVE, command.bytes.len() as u8); // ('9100': 256)
            }
        }
        answer
    }

    /// Fetch the other card's proactive command of `len` bytes and hold it for the
    /// phone, the item added to a SET UP MENU.  False if the card gave none.
    fn fetch(&mut self, len: u8, card: &mut dyn FnMut(&[u8]) -> Response) -> bool {
        let fetch = |le: u8| [self.class, Ins::FETCH.0, 0, 0, le];
        let mut answer = card(&fetch(len));
        if answer.sw.sw1() == SW1_WRONG_LE {
            answer = card(&fetch(answer.sw.sw2()));
        }
        if answer.sw != Sw::OK || !(1..=COMMAND_MAX).contains(&answer.data.len()) {
            return false;
        }
        self.held = Some(self.with_item(answer.data));
        true
    }

    /// The menu of a SIM without one: the item alone.
    fn hold_own_menu(&mut self) {
        const ITEM: u8 = 1;
        let mut c = ProactiveCommand::new(1, CommandType::SetUpMenu, Qualifier::NONE, Device::Terminal);
        c.put(Tag::ALPHA_IDENTIFIER, TITLE);
        c.put(Tag::ITEM, &[&[ITEM], ITEM_TEXT].concat());
        self.held = c.encode().map(|bytes| Command { owner: Owner::Board, bytes, menu: Some(Some(ITEM)) });
        self.menu_made = true;
    }

    /// The other card's command for the phone: a SET UP MENU with the item added, if
    /// it fits; any other as it is.
    fn with_item(&mut self, bytes: Vec<u8>) -> Command {
        if !is_menu(&bytes) {
            return Command { owner: Owner::Card, bytes, menu: None };
        }
        self.menu_made = true; // the phone's menu will be the other card's
        match add_item(&bytes) {
            Some((bytes, item)) => Command { owner: Owner::Card, bytes, menu: Some(Some(item)) },
            None => Command { owner: Owner::Card, bytes, menu: Some(None) },
        }
    }
}

/// The proactive command is a SET UP MENU.
fn is_menu(command: &[u8]) -> bool {
    template(command, Template::ProactiveCommand).and_then(objects).is_some_and(|objects| {
        let details = objects.iter().find(|o| Tag::COMMAND_DETAILS.is(o.tag));
        details.is_some_and(|d| d.value.get(1) == Some(&(CommandType::SetUpMenu as u8)))
    })
}

/// The general result of a TERMINAL RESPONSE: the command was performed.
fn performed(response: &[u8]) -> bool {
    objects(response).is_some_and(|objects| {
        let result = objects.iter().find(|o| Tag::RESULT.is(o.tag)).and_then(|o| o.value.first().copied());
        result.is_some_and(|r| GeneralResult(r).is_performed())
    })
}

/// The SET UP MENU `command` with the item added, and the item's identifier; None if it
/// does not fit.
fn add_item(command: &[u8]) -> Option<(Vec<u8>, u8)> {
    let objects = objects(template(command, Template::ProactiveCommand)?)?;
    let is_item = |o: &Object<'_>| Tag::ITEM.is(o.tag);
    let last = objects.iter().rposition(is_item)?;
    let taken = |id: &u8| objects.iter().any(|o| is_item(o) && o.value.first() == Some(id));
    let id = (1..=0xFE).rev().find(|id| !taken(id))?;
    let mut value = Vec::new();
    let object = |value: &mut Vec<u8>, tag: u8, parts: &[&[u8]]| {
        let body = parts.concat();
        value.push(tag);
        tlv::encode_len(value, body.len());
        value.extend_from_slice(&body);
    };
    for (k, o) in objects.iter().enumerate() {
        if Tag::ITEMS_NEXT_ACTION_INDICATOR.is(o.tag) {
            object(&mut value, o.raw[0], &[o.value, &[CommandType::Refresh as u8]]);
        } else if !(matches!(o.tag, ITEM_ICONS | ITEM_TEXT_ATTRIBUTES) || (is_item(o) && o.value.is_empty())) {
            value.extend_from_slice(o.raw); // (a null item removes the menu: ours replaces it)
        }
        if k == last {
            object(&mut value, objects[last].raw[0], &[&[id], ITEM_TEXT]);
        }
    }
    if value.len() > VALUE_MAX {
        return None;
    }
    Some((tlv::tlv(Template::ProactiveCommand.tag(), &value), id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::string::String;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    /// The phone and the other card: `card` lists the TPDUs the card gets, with its
    /// answers.
    struct Phone {
        menu: RelayedMenu,
        card: VecDeque<(Vec<u8>, Vec<u8>)>,
    }

    impl Phone {
        fn new() -> Phone {
            Phone { menu: RelayedMenu::default(), card: VecDeque::new() }
        }
        /// The card will get `tpdu` and answer `answer`.
        fn card(&mut self, tpdu: &str, answer: &str) {
            self.card.push_back((unhex(tpdu), unhex(answer)));
        }
        /// The phone sends `tpdu`: the answer (hex); the card got all it was to get.
        fn send(&mut self, tpdu: &str) -> String {
            let script = &mut self.card;
            let answer = self.menu.command(&unhex(tpdu), &mut |t| {
                let (want, answer) = script.pop_front().unwrap_or_else(|| panic!("the card got {}", hex::encode(t)));
                assert_eq!(hex::encode(t), hex::encode(want));
                Response::from_bytes(&answer).unwrap()
            });
            assert!(self.card.is_empty(), "{tpdu}: the card got too little");
            hex::encode(answer.to_bytes())
        }
    }

    const PROFILE: &str = "8010000004 FFFFFFFF";
    /// SET UP MENU "Card" with the items 1 "A" and 2 "B"
    const MENU: &str = "D0 17 8103012500 82028182 850443617264 8F020141 8F020242";
    /// "Use the board's eUICC"
    const TEXT: &str = "5573652074686520626f6172642773206555494343";

    fn with_len(value: &str) -> String {
        let v = unhex(value);
        format!("d0{:02x}{}", v.len(), hex::encode(v))
    }

    /// The other card's menu gets the item; the card's items go to the card, the item
    /// asks for a reset.
    #[test]
    fn adds_the_item() {
        let mut p = Phone::new();
        // before the TERMINAL PROFILE nothing changes
        p.card("00A4000402 3F00", "612E");
        assert_eq!(p.send("00A4000402 3F00"), "612e");
        p.card(PROFILE, "9119");
        p.card("8012000019", &format!("{MENU} 9000"));
        let menu = with_len(&format!("8103012500 82028182 850443617264 8F020141 8F020242 8F16 FE {TEXT}"));
        let len = menu.len() / 2;
        assert_eq!(p.send(PROFILE), format!("91{len:02x}"));
        // still announced after another command (the card has nothing more to say)
        p.card("00B0000002", "12349000");
        assert_eq!(p.send("00B0000002"), format!("123491{len:02x}"));
        assert_eq!(p.send(&format!("80120000{len:02x}")), format!("{menu}9000"));
        let response = "801400000C 810301250082028281830100";
        p.card(response, "9000");
        assert_eq!(p.send(response), "9000");
        // an item of the card's
        let select = "80C2000009 D307 82020181 900101";
        p.card(select, "9000");
        assert_eq!(p.send(select), "9000");
        assert!(!p.menu.chosen());
        // help for ours: nothing; ours: the REFRESH, its response not the card's
        assert_eq!(p.send("80C200000B D309 82020181 9001FE 1500"), "9000");
        assert!(!p.menu.chosen());
        assert_eq!(p.send("80C2000009 D307 82020181 9001FE"), "910b");
        assert!(p.menu.chosen() && !p.menu.chosen());
        assert_eq!(p.send("801200000B"), format!("{}9000", hex::encode(REFRESH_UICC_RESET)));
        assert_eq!(p.send("801400000C 810301010482028281830100"), "9000");
    }

    /// The lists with an entry per item, a menu that is removed, one without room.
    #[test]
    fn menus_changed() {
        let menu = with_len("8103012580 82028182 850143 8F020141 8F02FE42");
        let got = add_item(&unhex(&menu)).unwrap().0; // 'FE' is taken
        assert_eq!(hex::encode(got), with_len(&format!("8103012580 82028182 850143 8F020141 8F02FE42 8F16 FD {TEXT}")));
        let menu = with_len("8103012500 82028182 850143 8F020141 180124 9F020101 D104 00000000");
        let got = add_item(&unhex(&menu)).unwrap().0;
        assert_eq!(hex::encode(got), with_len(&format!("8103012500 82028182 850143 8F020141 8F16 FE {TEXT} 18022401")));
        let got = add_item(&unhex(&with_len("8103012500 82028182 8500 8F00"))).unwrap().0;
        assert_eq!(hex::encode(got), with_len(&format!("8103012500 82028182 8500 8F16 FE {TEXT}")));
        // no room: the menu as it is, without the item
        let long = format!("8103012500 82028182 8F7401{} 8F7402{}", "41".repeat(0x73), "42".repeat(0x73));
        let long = unhex(&long);
        let long = [&[0xD0, 0x81, long.len() as u8], &long[..]].concat();
        assert!(is_menu(&long) && add_item(&long).is_none());
        // not a menu, not a command
        assert!(!is_menu(&REFRESH_UICC_RESET));
        assert!(!is_menu(&[0xD0, 0x05, 0x81]));
    }

    /// A SIM without a menu gets one with the item, after the commands it sends; a
    /// command of the card's during it waits for its end.
    #[test]
    fn a_menu_for_a_sim_without_one() {
        let mut p = Phone::new();
        let poll = with_len("8103010300 82028182 8402011E");
        let n = poll.len() / 2;
        p.card(PROFILE, &format!("91{n:02x}"));
        p.card(&format!("80120000{n:02x}"), &format!("{poll}9000"));
        assert_eq!(p.send(PROFILE), format!("91{n:02x}"));
        assert_eq!(p.send(&format!("80120000{n:02x}")), format!("{poll}9000"));
        // none while the phone has not answered
        p.card("80F2000C00", "9000");
        assert_eq!(p.send("80F2000C00"), "9000");
        let own = with_len(&format!("8103012500 82028182 850B7670636420636C69656E74 8F16 01 {TEXT}"));
        let len = own.len() / 2;
        let response = "801400000C 810301030082028281830100";
        p.card(response, "9000");
        assert_eq!(p.send(response), format!("91{len:02x}"));
        assert_eq!(p.send(&format!("80120000{len:02x}")), format!("{own}9000"));
        p.card("80F2000C00", &format!("91{n:02x}"));
        assert_eq!(p.send("80F2000C00"), "9000"); // the card's waits ...
        p.card(&format!("80120000{n:02x}"), &format!("{poll}9000"));
        assert_eq!(p.send("801400000C 810301250082028281830100"), format!("91{n:02x}")); // ... for this
        assert_eq!(p.send(&format!("80120000{n:02x}")), format!("{poll}9000"));
        // chosen during the card's command: the REFRESH after its TERMINAL RESPONSE
        assert_eq!(p.send("80C2000009 D307 82020181 900101"), "9000");
        assert!(p.menu.chosen());
        p.card(response, "9000");
        assert_eq!(p.send(response), "910b");
    }

    /// Until the phone has the new menu the item is the old one's; a menu it refuses
    /// does not change it.  A command of 256 bytes ('9100') is handed on whole.
    #[test]
    fn menus_replaced() {
        let mut p = Phone::new();
        p.card(PROFILE, "9119");
        p.card("8012000019", &format!("{MENU} 9000"));
        let announced = p.send(PROFILE);
        p.send(&format!("80120000{}", &announced[2..]));
        let performed = "801400000C 810301250082028281830100";
        p.card(performed, "9000");
        p.send(performed); // the item is 'FE'
        let select = "80C2000009 D307 82020181 9001FE";
        for (result, chosen) in [("32", true), ("00", false)] {
            let menu = with_len("8103012500 82028182 850143 8F02FE41");
            let n = menu.len() / 2;
            p.card("80F2000C00", &format!("91{n:02x}"));
            p.card(&format!("80120000{n:02x}"), &format!("{menu}9000")); // 'FE' is the card's here
            let announced = p.send("80F2000C00");
            p.send(&format!("80120000{}", &announced[2..]));
            let response = format!("801400000C 8103012500820282818301{result}");
            p.card(&response, "9000");
            p.send(&response);
            if chosen {
                assert_eq!(p.send("80C200000B D309 82020181 9001FE 1500"), "9000");
            // (help: ours still)
            } else {
                p.card(select, "9000");
                assert_eq!(p.send(select), "9000"); // the card's now
                assert!(!p.menu.chosen());
            }
        }
        let text = format!("D081FD 8103012180 82028102 8D81F1 04{}", "41".repeat(0xF0));
        assert_eq!(unhex(&text).len(), 256);
        p.card("80F2000C00", "9100");
        p.card("8012000000", &format!("{text}9000"));
        assert_eq!(p.send("80F2000C00"), "9100");
        assert_eq!(p.send("8012000000"), format!("{}9000", hex::encode(unhex(&text))));
    }

    /// The relay turned off elsewhere: one REFRESH, after the command outstanding.
    #[test]
    fn leaves() {
        let mut p = Phone::new();
        p.card(PROFILE, "9119");
        p.card("8012000019", &format!("{MENU} 9000"));
        let announced = p.send(PROFILE);
        p.menu.leave();
        p.send(&format!("80120000{}", &announced[2..]));
        p.card("80F2000C00", "9000");
        assert_eq!(p.send("80F2000C00"), "9000"); // the menu has no answer yet
        let response = "801400000C 810301250082028281830100";
        p.card(response, "9000");
        assert_eq!(p.send(response), "910b");
        assert_eq!(p.send("801200000B"), format!("{}9000", hex::encode(REFRESH_UICC_RESET)));
        assert_eq!(p.send("801400000C 810301010482028281830100"), "9000");
        p.menu.leave();
        p.card("80F2000C00", "9000");
        assert_eq!(p.send("80F2000C00"), "9000");
        assert!(!p.menu.chosen());
    }

    /// A phone without menus, or a card whose FETCH fails: nothing is changed.
    #[test]
    fn nothing_to_add() {
        let mut p = Phone::new();
        p.card("8010000004 FFFFFF00", "9119");
        assert_eq!(p.send("8010000004 FFFFFF00"), "9119");
        p.card("8012000019", &format!("{MENU} 9000"));
        assert_eq!(p.send("8012000019"), format!("{}9000", hex::encode(unhex(MENU))));
        let mut p = Phone::new();
        p.card(PROFILE, "9119");
        p.card("8012000019", "6F00");
        assert_eq!(p.send(PROFILE), "9119");
    }
}
