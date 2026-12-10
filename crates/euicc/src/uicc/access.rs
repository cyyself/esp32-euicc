//! Access condition evaluation (ETSI TS 102 221 9.2.7, ISO/IEC 7816-4 9.3):
//! security attributes in the referenced (EF.ARR) expanded format.
//!
//! A rule (one EF.ARR record) is a list of AM_DOs, each followed by SC_DOs:
//!   80 01 <AM byte>      access mode (EFs: b1 read, b2 update, b3 write,
//!                        b4 deactivate, b5 activate, b6 terminate, b7 delete)
//!   84 01 <INS>          command header (e.g. 32 = INCREASE)
//!   90 00                always
//!   97 00                never
//!   A4 { 83 01 ref, 95 01 08 }   user verification with key reference ref
//!   A0 { ... }           OR of SC_DOs,  AF { ... } AND of SC_DOs

use crate::apdu::{Ins, Sw};
use crate::tlv::{Tlv, TlvIter};
use crate::uicc::fs::{FileType, NodeId};
use crate::{logd, logw, Euicc};

/// Tags of the access rules (ISO/IEC 7816-4 9.3.3 and Table 18).
mod tag {
    use crate::tlv::Tag;
    /// AM_DO: the access mode byte
    pub(super) const ACCESS_MODE: Tag = Tag(0x80);
    /// AM_DO: a command description by its INS
    pub(super) const COMMAND_INS: Tag = Tag(0x84);
    /// AM_DOs: '80' to '8F' (the command descriptions by CLA / INS / P1 / P2)
    pub(super) const AM_DO: core::ops::RangeInclusive<Tag> = Tag(0x80)..=Tag(0x8F);
    /// SC_DO: always
    pub(super) const ALWAYS: Tag = Tag(0x90);
    /// SC_DO: never
    pub(super) const NEVER: Tag = Tag(0x97);
    /// SC_DO: user verification (a control reference template)
    pub(super) const USER_VERIFICATION: Tag = Tag(0xA4);
    /// in a control reference template: the key reference
    pub(super) const KEY_REFERENCE: Tag = Tag(0x83);
    /// SC_DO: one of the SC_DOs inside
    pub(super) const ANY_OF: Tag = Tag(0xA0);
    /// SC_DO: all the SC_DOs inside
    pub(super) const ALL_OF: Tag = Tag(0xAF);
}

/// Bytes of EF.ARR records past the rule.
const PADDING: u8 = 0xFF;
/// The most nested OR / AND templates evaluated: deeper conditions are not
/// fulfilled (each level costs stack; real rules nest one or two).
const TEMPLATE_DEPTH_MAX: usize = 8;

/// What a command does to a file, as the access rules name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    Read,
    Update,
    Deactivate,
    Activate,
    /// the command with this INS (a command header rule: INCREASE)
    Command(Ins),
}

impl Access {
    /// Its bit in the access mode byte (ISO/IEC 7816-4 Table 17, EFs).
    fn mode_bit(self) -> Option<u8> {
        match self {
            Access::Read => Some(0x01),
            Access::Update => Some(0x02),
            Access::Deactivate => Some(0x08),
            Access::Activate => Some(0x10),
            Access::Command(_) => None,
        }
    }

    /// AM_DO `am` names this access.
    fn named_by(self, am: &Tlv<'_>) -> bool {
        match (am.tag, self) {
            (tag::ACCESS_MODE, _) => am.val.last().zip(self.mode_bit()).is_some_and(|(&b, bit)| b & bit != 0),
            (tag::COMMAND_INS, Access::Command(ins)) => am.val.first() == Some(&ins.0),
            _ => false,
        }
    }
}

/// A security condition data object (SC_DO).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Condition<'a> {
    Always,
    Never,
    /// user verification with this key reference (none: an unusable template)
    KeyReference(Option<u8>),
    /// one of the SC_DOs of the template
    AnyOf(&'a [u8]),
    /// all the SC_DOs of the template
    AllOf(&'a [u8]),
    /// another form, never fulfilled
    Unsupported,
}

impl<'a> Condition<'a> {
    fn parse(sc: &Tlv<'a>) -> Condition<'a> {
        match sc.tag {
            tag::ALWAYS => Condition::Always,
            tag::NEVER => Condition::Never,
            tag::USER_VERIFICATION => {
                Condition::KeyReference(sc.find(tag::KEY_REFERENCE).filter(|k| k.len() == 1).map(|k| k.val[0]))
            }
            tag::ANY_OF => Condition::AnyOf(sc.val),
            tag::ALL_OF => Condition::AllOf(sc.val),
            _ => Condition::Unsupported,
        }
    }
}

/// The access domain of an RFM script (TS 102 226 8.2.1.3.2.5), independent
/// of the terminal's PIN states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RfmDomain {
    /// no RFM script: the PIN states decide
    #[default]
    Off,
    /// every key reference granted (NEVER still denies)
    Full,
    /// the key references of the Access Domain Data bitmap of ADP '02'
    Data([u8; 3]),
    /// no file access
    Denied,
}

/// Access Domain Parameter (TS 102 226 8.2.1.3.2.5): full access.
const ADP_FULL: u8 = 0x00;
/// Access Domain Parameter: the Access Domain Data bitmap (3 bytes).
const ADP_DATA: u8 = 0x02;

impl RfmDomain {
    fn new(adp: u8, add: &[u8; 3]) -> RfmDomain {
        match adp {
            ADP_FULL => RfmDomain::Full,
            ADP_DATA => RfmDomain::Data(*add),
            _ => RfmDomain::Denied,
        }
    }

    /// Key reference `kr` is granted by the Access Domain Data bitmap.
    fn data_grants(add: &[u8; 3], kr: u8) -> bool {
        let bit = match kr {
            0x01..=0x08 => (add[0] >> (kr - 1)) & 1,        // application PIN 1..8
            0x0A..=0x0E => (add[1] >> (kr - 0x0A)) & 1,     // ADM1..ADM5
            0x8A..=0x8C => (add[1] >> (kr - 0x8A + 5)) & 1, // ADM6..ADM8
            0x8D | 0x8E => (add[2] >> (kr - 0x8D)) & 1,     // ADM9, ADM10
            0x81..=0x88 => (add[2] >> 3) & 1,               // a local PIN (ADF)
            _ => 0,
        };
        bit != 0
    }

    /// The Access Domain Data bit of ALWAYS.
    fn data_always(add: &[u8; 3]) -> bool {
        (add[2] >> 2) & 1 != 0
    }
}

/// Depth of the saved RFM access domains.
const RFM_STACK: usize = 4;

/// The access domain of the running RFM script.  The DF/ADF context of the
/// file being accessed is a parameter of the evaluation.
#[derive(Default)]
pub(crate) struct State {
    domain: RfmDomain,
    /// nested: an RFM script's command can run applet code (GET IDENTITY with a
    /// SUCI calculator) whose FileView commands have their own access domain
    saved: [RfmDomain; RFM_STACK],
    depth: usize,
}

impl State {
    /// An RFM script with access domain parameter `adp` (and the Access Domain
    /// Data `add` of ADP '02') starts.
    pub(crate) fn begin_rfm(&mut self, adp: u8, add: &[u8; 3]) {
        if let Some(s) = self.saved.get_mut(self.depth) {
            *s = self.domain;
        }
        self.depth += 1;
        self.domain = RfmDomain::new(adp, add);
    }

    /// The RFM script ends: the access domain before it again.
    pub(crate) fn end_rfm(&mut self) {
        let restored = match self.depth.checked_sub(1) {
            Some(d) => {
                self.depth = d;
                self.saved.get(d).copied()
            }
            None => None,
        };
        // deeper than kept: no access rather than more
        self.domain = restored.unwrap_or(RfmDomain::Denied);
        if self.depth == 0 {
            self.domain = RfmDomain::Off;
        }
    }
}

impl Euicc {
    /// All (`and`) or one of the SC_DOs in `d`, a template at nesting level
    /// `depth`; none: not fulfilled.
    fn conditions_met(&self, app: Option<NodeId>, d: &[u8], all: bool, depth: usize) -> bool {
        if depth >= TEMPLATE_DEPTH_MAX {
            return false;
        }
        let (mut any, mut every, mut n) = (false, true, 0);
        for t in TlvIter::new(d) {
            let r = self.condition_met(app, &t, depth + 1);
            any |= r;
            every &= r;
            n += 1;
        }
        n != 0 && if all { every } else { any }
    }

    /// The SC_DO `sc` (at nesting level `depth`) is fulfilled.
    fn condition_met(&self, app: Option<NodeId>, sc: &Tlv<'_>, depth: usize) -> bool {
        let domain = self.access.domain;
        match Condition::parse(sc) {
            Condition::Always => match domain {
                RfmDomain::Data(add) => RfmDomain::data_always(&add),
                _ => true,
            },
            Condition::Never | Condition::Unsupported | Condition::KeyReference(None) => false,
            Condition::KeyReference(Some(kr)) => match domain {
                RfmDomain::Full => true,
                RfmDomain::Data(add) => RfmDomain::data_grants(&add, kr),
                _ => self.key_reference_satisfied(app, kr),
            },
            Condition::AnyOf(d) => self.conditions_met(app, d, false, depth),
            Condition::AllOf(d) => self.conditions_met(app, d, true, depth),
        }
    }

    /// The rule grants the access.
    fn rule_allows(&self, app: Option<NodeId>, rule: &[u8], access: Access) -> bool {
        let (mut matched, mut result) = (false, false);
        for t in TlvIter::new(rule) {
            // AM_DOs (ISO 7816-4 9.3.3): 80 = access mode byte, 81..8F = command
            // description (CLA / INS / P1 / P2 by bits 4..1); only 84 (INS) is
            // matched, the other forms end the previous group without matching
            if tag::AM_DO.contains(&t.tag) {
                // a new access mode starts; the previous one is finished
                if matched {
                    return result;
                }
                matched = !t.is_empty() && access.named_by(&t);
                result = false;
            } else if matched {
                // several SC_DOs after one AM_DO are alternatives (OR)
                result |= self.condition_met(app, &t, 0);
            }
        }
        matched && result
    }

    /// The node EF.ARR is looked for from, towards the MF: for an ADF and
    /// the MF the MF (node 0 in an image without one).
    fn arr_root(&self) -> NodeId {
        self.fs.mf().unwrap_or(NodeId::from_index(0u16))
    }

    /// EF.ARR `fid`, looked for from DF `df` towards the MF.
    fn find_arr(&self, df: Option<NodeId>, fid: u16) -> Option<NodeId> {
        let mut df = df;
        let mut hops = 0;
        // the hop limit matters only for an image without an MF
        while let Some(d) = df.filter(|_| hops <= self.fs.len() + 1) {
            let arr = self.fs.find_child(d, fid);
            if let Some(a) = arr.filter(|&a| self.fs[a].typ == FileType::LinearFixed) {
                return Some(a);
            }
            let n = self.fs.node(d)?;
            df = match n.typ {
                FileType::Mf => return None,
                FileType::Adf => Some(self.arr_root()),
                _ => n.parent,
            };
            hops += 1;
        }
        None
    }

    /// Check the security attributes of a node of the enabled file system for
    /// `access`: '6982' (security status not satisfied) if they deny it.
    pub(crate) fn check_access(&self, node: NodeId, access: Access) -> Result<(), Sw> {
        const DENIED: Sw = Sw::SECURITY_NOT_SATISFIED;
        if self.access.domain == RfmDomain::Denied {
            return Err(DENIED); // an RFM instance without file access
        }
        let Some(&n) = self.fs.node(node) else { return Err(DENIED) };
        if n.arr.is_empty() {
            return Ok(()); // no security attributes: unrestricted
        }
        let Some((fid, record)) = n.arr.record() else { return Err(DENIED) }; // an unsupported form grants nothing
        let start = match n.typ {
            FileType::Adf | FileType::Mf => Some(self.arr_root()),
            _ if n.is_df() => Some(node),
            _ => n.parent,
        };
        let arr = self.find_arr(start, fid).filter(|&a| record != 0 && u16::from(record) <= self.fs[a].record_count);
        let Some(arr) = arr else {
            logw!("access: EF.ARR {:04X} record {} not found for {:04X}", fid, record, n.fid);
            return Err(DENIED); // an unresolvable rule grants nothing
        };
        let app = self.fs.app_of(node);
        let len = self.fs[arr].record_len as usize;
        let o = (record as usize - 1) * len;
        let Some(r) = self.fs.content(arr).get(o..o + len) else { return Err(DENIED) };
        let rule = &r[..r.iter().rposition(|&b| b != PADDING).map_or(0, |i| i + 1)];
        if self.rule_allows(app, rule, access) {
            return Ok(());
        }
        logd!("access denied: {:04X} mode {:02X}", n.fid, access.mode_bit().unwrap_or(0));
        Err(DENIED)
    }
}
