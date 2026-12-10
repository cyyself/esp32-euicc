//! The FCP template of a file (TS 102 221 11.1.1.3), the answer to SELECT
//! and STATUS.

use alloc::vec::Vec;

use super::{FileType, FsError, Image, NodeId};
use crate::tlv::TlvBuilder;
use crate::Euicc;

/// Tags of the FCP template and its data objects (TS 102 221 11.1.1.3,
/// TS 102 222 6.3; a profile package gives a file's FCP with them, SAIP 8.3.2).
pub(crate) mod tag {
    use crate::tlv::Tag;
    /// the FCP template
    pub(crate) const FCP: Tag = Tag(0x62);
    /// file size: the length of an EF's content
    pub(crate) const FILE_SIZE: Tag = Tag(0x80);
    /// file descriptor: type and structure (record length, number of records)
    pub(crate) const FILE_DESCRIPTOR: Tag = Tag(0x82);
    /// file identifier
    pub(crate) const FILE_ID: Tag = Tag(0x83);
    /// DF name: the AID of an ADF
    pub(crate) const DF_NAME: Tag = Tag(0x84);
    /// short file identifier
    pub(crate) const SFI: Tag = Tag(0x88);
    /// life cycle status integer
    pub(crate) const LIFE_CYCLE: Tag = Tag(0x8A);
    /// security attributes, referenced to the expanded format of EF.ARR
    pub(crate) const SECURITY_ATTRIBUTES: Tag = Tag(0x8B);
    /// proprietary information
    pub(crate) const PROPRIETARY: Tag = Tag(0xA5);
    /// PIN status template DO
    pub(crate) const PIN_STATUS: Tag = Tag(0xC6);
    /// the MF's proprietary information: UICC characteristics (TS 102 221 11.1.1.4.6.1)
    pub(crate) const UICC_CHARACTERISTICS: Tag = Tag(0x80);
    /// the MF's proprietary information: supported system commands (11.1.1.4.6.8)
    pub(crate) const SYSTEM_COMMANDS: Tag = Tag(0x87);
    /// an EF's proprietary information in a package: special file information
    pub(crate) const SPECIAL_FILE_INFO: Tag = Tag(0xC0);
    /// an EF's proprietary information in a package: the fill pattern of its content
    pub(crate) const FILL_PATTERN: Tag = Tag(0xC1);
    /// an EF's proprietary information in a package: the repeat pattern of its content
    pub(crate) const REPEAT_PATTERN: Tag = Tag(0xC2);
    /// SAIP linkPath: the file is a link (an EF to an EF, a DF to a DF)
    pub(crate) const LINK_PATH: Tag = Tag(0xC7);
}

/// The file descriptor byte (TS 102 221 11.1.1.4.3, Table 11.5).
pub(crate) mod descriptor {
    /// b7: a shareable file
    pub(crate) const SHAREABLE: u8 = 0x40;
    /// b6 to b4 = 111: a DF / ADF (b3 to b1 = 000), or a BER-TLV EF (001)
    pub(crate) const DF_OR_BER_TLV: u8 = 0x38;
    /// a shareable DF or ADF
    pub(crate) const DF: u8 = 0x78;
    /// b3 to b1: the structure of a working EF
    pub(crate) const STRUCTURE: u8 = 0x07;
    pub(crate) const TRANSPARENT: u8 = 0x01;
    pub(crate) const LINEAR_FIXED: u8 = 0x02;
    pub(crate) const CYCLIC: u8 = 0x06;
    /// a BER-TLV EF (without b7)
    pub(crate) const BER_TLV: u8 = 0x39;
    /// the data coding byte that follows
    pub(crate) const DATA_CODING: u8 = 0x21;
}

/// The tag of a TS 102 221 PS_DO (a PIN status template's first data object).
const PS_DO: u8 = 0x90;
/// Supported system commands, b1: TERMINAL CAPABILITY.
const TERMINAL_CAPABILITY: u8 = 0x01;
/// The room for the PS_DO built from a package's key reference list.
const PIN_STATUS_MAX: usize = 64;

impl FileType {
    /// The type a file descriptor byte gives (DFs: [`FileType::Df`]).
    pub(crate) fn from_descriptor(fdb: u8) -> Option<FileType> {
        use descriptor::*;
        if fdb & DF_OR_BER_TLV == DF_OR_BER_TLV {
            return Some(if fdb & !SHAREABLE == BER_TLV { FileType::BerTlv } else { FileType::Df });
        }
        match fdb & STRUCTURE {
            TRANSPARENT => Some(FileType::Transparent),
            LINEAR_FIXED => Some(FileType::LinearFixed),
            CYCLIC => Some(FileType::Cyclic),
            _ => None,
        }
    }
}

impl Image {
    /// The FCP template of node `id`; `uicc_char` the UICC characteristics
    /// (MF), `pin_status` builds the PS_DO of a DF from the key reference
    /// list of a package.  Empty if it exceeds `max` bytes (or `id` names no
    /// node).
    pub(crate) fn fcp(
        &self,
        id: NodeId,
        uicc_char: u8,
        pin_status: impl FnOnce(&[u8]) -> Vec<u8>,
        max: usize,
    ) -> Vec<u8> {
        use descriptor::*;
        let Some(n) = self.node(id) else { return Vec::new() };
        let mut b = TlvBuilder::new(max);
        let m = b.open(tag::FCP);
        let sh = if n.shareable { SHAREABLE } else { 0 };
        match n.typ {
            FileType::Mf | FileType::Df | FileType::Adf => b.put(tag::FILE_DESCRIPTOR, &[DF, DATA_CODING]),
            FileType::Transparent => b.put(tag::FILE_DESCRIPTOR, &[sh | TRANSPARENT, DATA_CODING]),
            FileType::LinearFixed | FileType::Cyclic => {
                let s = if n.typ == FileType::LinearFixed { LINEAR_FIXED } else { CYCLIC };
                let [len_hi, len_lo] = n.record_len.to_be_bytes();
                b.put(tag::FILE_DESCRIPTOR, &[sh | s, DATA_CODING, len_hi, len_lo, n.record_count as u8]);
            }
            FileType::BerTlv => b.put(tag::FILE_DESCRIPTOR, &[sh | BER_TLV, DATA_CODING]),
            FileType::None | FileType::Internal => {}
        }
        if n.typ != FileType::Adf || n.fid != 0 {
            // ADFs: their FID too, as commercial UICCs
            b.put(tag::FILE_ID, &n.fid.to_be_bytes());
        }
        if n.typ == FileType::Adf {
            b.put(tag::DF_NAME, n.aid());
        }
        if n.typ == FileType::Mf {
            let a = b.open(tag::PROPRIETARY);
            b.put(tag::UICC_CHARACTERISTICS, &[uicc_char]);
            b.put(tag::SYSTEM_COMMANDS, &[TERMINAL_CAPABILITY]);
            b.close(a);
        }
        b.put(tag::LIFE_CYCLE, &[n.life_cycle.0]);
        if !n.arr.is_empty() {
            b.put(tag::SECURITY_ATTRIBUTES, n.arr.as_bytes());
        }
        if n.is_df() {
            let ps = self.content(id);
            if n.size != 0 && ps.first() == Some(&PS_DO) {
                b.put(tag::PIN_STATUS, ps); // already a TS 102 221 PS_DO
            } else if n.size != 0 {
                // a package's list of key references: the PS_DO with the current PIN states
                b.put(tag::PIN_STATUS, &pin_status(ps));
            }
        } else {
            let size = n.size.to_be_bytes();
            b.put(tag::FILE_SIZE, if n.size > 0xFFFF { &size[1..] } else { &size[2..] });
            match n.sfi {
                0 => b.put(tag::SFI, &[]),
                sfi => b.put(tag::SFI, &[sfi << 3]),
            }
        }
        b.close(m);
        b.finish().unwrap_or_default()
    }
}

impl Euicc {
    /// The FCP template of a node of the enabled file system; empty if it
    /// does not fit in `max` bytes.
    pub(crate) fn fcp(&self, node: NodeId, max: usize) -> Vec<u8> {
        self.fs.fcp(node, self.cfg.uicc_char, |refs| self.pin_status_template(node, refs, PIN_STATUS_MAX), max)
    }

    /// The minimal file system presented when no profile is enabled.
    pub(crate) fn empty_file_system(&self) -> Result<Image, FsError> {
        Image::empty(&self.identity.eid())
    }
}
