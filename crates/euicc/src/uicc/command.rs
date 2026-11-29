//! A command APDU as the dispatcher sees it: short lengths, case 1 to 4
//! (ISO/IEC 7816-4 5.1), with the class byte of ETSI TS 102 221 10.1.1.

use crate::apdu::{Ins, Sw};

/// The largest Ne of a short Le: '00' asks for 256 bytes (ISO/IEC 7816-4 5.1).
pub(super) const LE_MAX: usize = 256;

/// The class byte (ETSI TS 102 221 10.1.1, ISO/IEC 7816-4 5.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cla(pub(super) u8);

impl Cla {
    /// 'FF': no class (reserved for PPS, ISO/IEC 7816-3 9).
    pub(super) const INVALID: Cla = Cla(0xFF);
    /// b8: the proprietary classes ('8X', 'AX', 'CX', 'EX'); clear: interindustry.
    const PROPRIETARY: u8 = 0x80;
    /// b8 to b6 '101': the GSM SIM class 'AX' (3GPP TS 51.011).
    const SIM_MASK: u8 = 0xE0;
    const SIM: u8 = 0xA0;
    /// b8 to b5 of the UICC's own proprietary classes.
    const CLASS_MASK: u8 = 0xF0;
    /// '8X', 'CX', 'EX': the classes of the UICC's proprietary commands
    /// (TS 102 221 10.1.1, Table 10.3).
    const UICC_PROPRIETARY: [u8; 3] = [0x80, 0xC0, 0xE0];
    /// b7: the further interindustry coding, logical channels 4 to 19 in b4 to b1.
    const FURTHER: u8 = 0x40;
    const FURTHER_CHANNEL: u8 = 0x0F;
    const FIRST_FURTHER_CHANNEL: usize = 4;
    /// b2 b1: logical channels 0 to 3 (the first interindustry coding).
    const CHANNEL: u8 = 0x03;

    /// A proprietary class: the UICC's commands of TS 102 221 Table 10.5
    /// ('8X', 'CX', 'EX') or an applet's.
    pub(super) fn is_proprietary(self) -> bool {
        self.0 & Cla::PROPRIETARY != 0
    }

    /// An interindustry class ('0X', '4X' to '7X'): the ISO commands.
    pub(super) fn is_interindustry(self) -> bool {
        !self.is_proprietary()
    }

    /// The GSM SIM class 'AX'.
    pub(super) fn is_sim(self) -> bool {
        self.0 & Cla::SIM_MASK == Cla::SIM
    }

    /// '8X', 'CX', 'EX': the class of the UICC's own proprietary commands.
    pub(super) fn is_uicc_proprietary(self) -> bool {
        Cla::UICC_PROPRIETARY.contains(&(self.0 & Cla::CLASS_MASK))
    }

    /// The logical channel the class names (0 to 19).
    pub(super) fn channel(self) -> usize {
        if self.0 & Cla::FURTHER != 0 {
            Cla::FIRST_FURTHER_CHANNEL + usize::from(self.0 & Cla::FURTHER_CHANNEL)
        } else {
            usize::from(self.0 & Cla::CHANNEL)
        }
    }
}

/// A command APDU: the header, the command data and Ne.
#[derive(Clone, Copy, Debug)]
pub(super) struct Command<'a> {
    pub(super) cla: Cla,
    pub(super) ins: Ins,
    pub(super) p1: u8,
    pub(super) p2: u8,
    /// the command data (Lc bytes)
    pub(super) data: &'a [u8],
    /// Ne: the most response bytes expected (Le '00': 256); None without Le
    pub(super) le: Option<usize>,
    /// the whole APDU, as an applet receives it
    pub(super) apdu: &'a [u8],
}

impl<'a> Command<'a> {
    /// The command of a short APDU (case 1 to 4); '6700' if its length is
    /// not that of its header, Lc and Le.
    pub(super) fn parse(apdu: &'a [u8]) -> Result<Command<'a>, Sw> {
        let Some((&[cla, ins, p1, p2], body)) = apdu.split_first_chunk::<4>() else {
            return Err(Sw::WRONG_LENGTH);
        };
        let (data, le): (&[u8], _) = match body {
            [] => (&[], None),
            &[le] => (&[], Some(ne(le))),
            [lc, rest @ ..] => {
                let (data, tail) = rest.split_at_checked(usize::from(*lc)).ok_or(Sw::WRONG_LENGTH)?;
                match *tail {
                    [] => (data, None),
                    [le] => (data, Some(ne(le))),
                    _ => return Err(Sw::WRONG_LENGTH),
                }
            }
        };
        Ok(Command { cla: Cla(cla), ins: Ins(ins), p1, p2, data, le, apdu })
    }
}

/// Ne of a short Le byte.
fn ne(le: u8) -> usize {
    match le {
        0 => LE_MAX,
        n => usize::from(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cases() {
        let c = Command::parse(&[0x00, 0xA4, 0x00, 0x04]).unwrap();
        assert_eq!((c.data.len(), c.le), (0, None));
        assert_eq!(Command::parse(&[0x00, 0xB0, 0x00, 0x00, 0x00]).unwrap().le, Some(256));
        let c = Command::parse(&[0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00]).unwrap();
        assert_eq!((c.data, c.le), (&[0x3F, 0x00][..], None));
        let c = Command::parse(&[0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x10]).unwrap();
        assert_eq!((c.data, c.le), (&[0x3F, 0x00][..], Some(0x10)));
        assert_eq!(Command::parse(&[0x00, 0xA4, 0x00, 0x04, 0x00, 0x05]).unwrap().le, Some(5));
        for bad in [
            &[0x00, 0xA4, 0x00][..],
            &[0x00, 0xA4, 0x00, 0x04, 0x03, 0x3F, 0x00],
            &[0x00, 0xA4, 0x00, 0x04, 0x01, 0x3F, 0x00, 0x00],
        ] {
            assert_eq!(Command::parse(bad).unwrap_err(), Sw::WRONG_LENGTH);
        }
        assert_eq!((Cla(0x01).channel(), Cla(0x4F).channel(), Cla(0xC3).channel(), Cla(0x83).channel()), (1, 19, 7, 3));
        assert!(Cla(0xA0).is_sim() && Cla(0xE1).is_uicc_proprietary() && !Cla(0xA0).is_uicc_proprietary());
    }
}
