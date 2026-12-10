//! SCP80 secured packets (ETSI TS 102 225, 3GPP TS 31.115): the security
//! parameter indicator, the key indicators, the command packet and the
//! response packet (PoR).
//!
//! ```text
//! Command packet (after the UDH with IEI 70):
//!   CPL(2) CHL(1) SPI(2) KIc(1) KID(1) TAR(3) | CNTR(5) PCNTR(1) CC(8) data
//!                                              \_____ ciphered if SPI.b3 ____/
//! CC  = MAC over CPL..TAR || CNTR || PCNTR || data (incl. padding)
//! Response packet (returned in the ENVELOPE response = RP-ACK user data):
//!   UDH 02 71 00 | RPL(2) RHL(1) TAR(3) | CNTR(5) PCNTR(1) STATUS(1) CC(8) data
//! ```

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use super::config::{Algorithm, Key, KeyUsage, StoredConfig, CC_LEN};

/// SPI octet 1, b2b1, and octet 2, b4b3: the integrity protection (TS 102 225 5.1.1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Integrity {
    None = 0,
    RedundancyCheck = 1,
    CryptographicChecksum = 2,
    DigitalSignature = 3,
}

impl Integrity {
    fn from_bits(bits: u8) -> Integrity {
        match bits & 0x03 {
            0 => Integrity::None,
            1 => Integrity::RedundancyCheck,
            2 => Integrity::CryptographicChecksum,
            _ => Integrity::DigitalSignature,
        }
    }
}

/// SPI octet 1, b5b4: the counter (TS 102 225 5.1.1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum CounterMode {
    /// no counter
    None = 0,
    /// a counter, no replay or sequence checking
    Unchecked = 1,
    /// the counter must be higher than the stored one
    Higher = 2,
    /// the counter must be one higher than the stored one
    OneHigher = 3,
}

impl CounterMode {
    fn from_bits(bits: u8) -> CounterMode {
        match bits & 0x03 {
            0 => CounterMode::None,
            1 => CounterMode::Unchecked,
            2 => CounterMode::Higher,
            _ => CounterMode::OneHigher,
        }
    }

    /// The counter is checked against the stored one.
    pub(super) fn is_checked(self) -> bool {
        self >= CounterMode::Higher
    }
}

/// SPI octet 1 (TS 102 225 5.1.1): the security of a command packet; also the
/// coding of a minimum security level (TS 102 226 8.2.1.3.2.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct CommandSecurity(pub(super) u8);

impl CommandSecurity {
    const INTEGRITY: u8 = 0x03;
    const CIPHERED: u8 = 0x04;
    const COUNTER_SHIFT: u32 = 3;
    /// The minimum security level of RAM (the MNO-SD): a cryptographic
    /// checksum and a higher counter.
    pub(super) const RAM_MINIMUM: CommandSecurity = CommandSecurity(0x12);

    pub(super) fn integrity(self) -> Integrity {
        Integrity::from_bits(self.0 & Self::INTEGRITY)
    }

    pub(super) fn is_ciphered(self) -> bool {
        self.0 & Self::CIPHERED != 0
    }

    pub(super) fn counter(self) -> CounterMode {
        CounterMode::from_bits(self.0 >> Self::COUNTER_SHIFT)
    }

    /// At least as secure as `minimum` in integrity, ciphering and counter.
    pub(super) fn meets(self, minimum: CommandSecurity) -> bool {
        self.integrity() >= minimum.integrity()
            && (self.is_ciphered() || !minimum.is_ciphered())
            && self.counter() >= minimum.counter()
    }
}

/// SPI octet 2, b2b1: when a PoR is wanted (TS 102 225 5.1.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum PorMode {
    Never = 0,
    Always = 1,
    OnError = 2,
    Reserved = 3,
}

/// SPI octet 2 (TS 102 225 5.1.1): the PoR wanted and its security.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct PorSecurity(pub(super) u8);

impl PorSecurity {
    const MODE: u8 = 0x03;
    const INTEGRITY_SHIFT: u32 = 2;
    const CIPHERED: u8 = 0x10;
    const SMS_SUBMIT: u8 = 0x20;

    pub(super) fn mode(self) -> PorMode {
        match self.0 & Self::MODE {
            0 => PorMode::Never,
            1 => PorMode::Always,
            2 => PorMode::OnError,
            _ => PorMode::Reserved,
        }
    }

    pub(super) fn integrity(self) -> Integrity {
        Integrity::from_bits(self.0 >> Self::INTEGRITY_SHIFT)
    }

    pub(super) fn is_ciphered(self) -> bool {
        self.0 & Self::CIPHERED != 0
    }

    /// b6: the PoR goes back in an SMS-SUBMIT (else in the SMS-DELIVER-REPORT).
    pub(super) fn by_sms_submit(self) -> bool {
        self.0 & Self::SMS_SUBMIT != 0
    }

    /// The same without integrity protection and ciphering (the PoR of a
    /// refused packet).
    pub(super) fn unsecured(self) -> PorSecurity {
        PorSecurity(self.0 & !(CommandSecurity::INTEGRITY << Self::INTEGRITY_SHIFT | Self::CIPHERED))
    }

    /// A PoR is wanted for a packet with this status.
    pub(super) fn wanted(self, status: PorStatus) -> bool {
        match self.mode() {
            PorMode::Always => true,
            PorMode::OnError => status != PorStatus::Ok,
            PorMode::Never | PorMode::Reserved => false,
        }
    }
}

/// The security parameter indicator (TS 102 225 5.1.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Spi {
    pub(super) command: CommandSecurity,
    pub(super) por: PorSecurity,
}

/// KIc / KID b2b1: the algorithm family (TS 102 225 5.1.2, 5.1.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum AlgorithmFamily {
    /// known implicitly: the key's type
    Implicit = 0,
    Des = 1,
    Aes = 2,
    Proprietary = 3,
}

/// KIc or KID (TS 102 225 5.1.2, 5.1.3): b8..b5 the key set (the key version
/// number), b4b3 the mode and b2b1 the family of the algorithm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct KeyIndicator(pub(super) u8);

impl KeyIndicator {
    const FAMILY: u8 = 0x03;
    const MODE_SHIFT: u32 = 2;
    const MODE: u8 = 0x03;
    const KEY_SET_SHIFT: u32 = 4;
    /// The DES mode '11': DES in ECB mode (not for secured packets).
    pub(super) const DES_ECB: u8 = 0x03;
    /// The AES mode '00': CBC (KIc), CMAC (KID); the others are reserved.
    pub(super) const AES_STANDARD: u8 = 0x00;

    pub(super) fn key_set(self) -> u8 {
        self.0 >> Self::KEY_SET_SHIFT
    }

    pub(super) fn family(self) -> AlgorithmFamily {
        match self.0 & Self::FAMILY {
            0 => AlgorithmFamily::Implicit,
            1 => AlgorithmFamily::Des,
            2 => AlgorithmFamily::Aes,
            _ => AlgorithmFamily::Proprietary,
        }
    }

    pub(super) fn mode(self) -> u8 {
        (self.0 >> Self::MODE_SHIFT) & Self::MODE
    }
}

/// A Toolkit Application Reference (ETSI TS 101 220 6): the application a
/// packet is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Tar(pub(super) [u8; 3]);

impl Tar {
    /// '000000': the Issuer Security Domain (TS 101 220 annex D): card content
    /// management (RAM)
    pub(super) const ISSUER_SECURITY_DOMAIN: Tar = Tar([0; 3]);
}

impl fmt::Display for Tar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a:02X}{b:02X}{c:02X}")
    }
}

/// CNTR (TS 102 225 5.1.1): a 5-byte big-endian counter.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(super) struct Counter(pub(super) [u8; 5]);

impl Counter {
    pub(super) fn value(self) -> u64 {
        self.0.iter().fold(0, |v, &x| v << 8 | u64::from(x))
    }
}

/// The status of a response packet (TS 102 225 5.1.2, Table 6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(super) enum PorStatus {
    Ok = 0x00,
    /// RC / CC / DS failed
    CheckFailed = 0x01,
    CounterLow = 0x02,
    CounterHigh = 0x03,
    CipheringError = 0x05,
    /// unidentified security error
    SecurityError = 0x06,
    /// insufficient memory to process the incoming message
    InsufficientMemory = 0x07,
    TarUnknown = 0x09,
    InsufficientSecurity = 0x0A,
}

/// The command header of a command packet (TS 102 225 5.1.1): CPL to TAR in
/// the clear, CNTR and PCNTR ciphered with the data when the SPI says so.
#[derive(Clone, Copy, Debug)]
pub(super) struct CommandHeader {
    pub(super) spi: Spi,
    pub(super) kic: KeyIndicator,
    pub(super) kid: KeyIndicator,
    pub(super) tar: Tar,
    /// CNTR, once the packet is opened (zero before)
    pub(super) counter: Counter,
    /// PCNTR: the padding bytes at the end of the secured data
    padding: usize,
}

/// A command packet (TS 102 225 5.1.1, TS 31.115 4.2) after the UDH.
pub(super) struct CommandPacket {
    header: CommandHeader,
    bytes: Vec<u8>,
}

impl CommandPacket {
    /// CPL .. TAR: sent in the clear.
    const CLEAR_LEN: usize = 10;
    /// CPL .. PCNTR: the shortest packet; the checksum covers this header.
    pub(super) const MIN_LEN: usize = Self::CLEAR_LEN + 6;
    /// CHL: at least SPI .. PCNTR.
    const MIN_HEADER_LEN: usize = 13;

    /// None: shorter than a command header.
    pub(super) fn new(bytes: Vec<u8>) -> Option<CommandPacket> {
        let clear: &[u8; Self::MIN_LEN] = bytes.first_chunk()?;
        let header = CommandHeader {
            spi: Spi { command: CommandSecurity(clear[3]), por: PorSecurity(clear[4]) },
            kic: KeyIndicator(clear[5]),
            kid: KeyIndicator(clear[6]),
            tar: Tar([clear[7], clear[8], clear[9]]),
            counter: Counter::default(),
            padding: 0,
        };
        Some(CommandPacket { header, bytes })
    }

    pub(super) fn header(&self) -> &CommandHeader {
        &self.header
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// CPL is the packet's length, CHL at least the header's and within the
    /// packet; the integrity is none or a cryptographic checksum (a
    /// redundancy check or a digital signature is not supported, never taken
    /// as "no integrity").
    pub(super) fn is_supported(&self) -> bool {
        let b = &self.bytes;
        let cpl = usize::from(b[0]) << 8 | usize::from(b[1]);
        let chl = usize::from(b[2]);
        cpl + 2 == b.len()
            && chl >= Self::MIN_HEADER_LEN
            && 3 + chl <= b.len()
            && matches!(self.header.spi.command.integrity(), Integrity::None | Integrity::CryptographicChecksum)
    }

    fn checksum_len(&self) -> usize {
        match self.header.spi.command.integrity() {
            Integrity::CryptographicChecksum => CC_LEN,
            _ => 0,
        }
    }

    /// Deciphers CNTR onwards if the SPI says so, and reads CNTR and PCNTR.
    pub(super) fn open(&mut self, cipher_key: Option<&Key>) -> Result<(), PorStatus> {
        if self.header.spi.command.is_ciphered() {
            let key = cipher_key.ok_or(PorStatus::CipheringError)?;
            key.decipher(self.header.kic, &mut self.bytes[Self::CLEAR_LEN..]).map_err(|_| PorStatus::CipheringError)?;
        }
        if self.bytes.len() < Self::MIN_LEN + self.checksum_len() {
            return Err(PorStatus::SecurityError);
        }
        self.header.counter.0.copy_from_slice(&self.bytes[Self::CLEAR_LEN..Self::CLEAR_LEN + 5]);
        self.header.padding = usize::from(self.bytes[Self::MIN_LEN - 1]);
        Ok(())
    }

    /// Verifies the cryptographic checksum of an opened packet: over CPL ..
    /// PCNTR and the data (with the padding).
    pub(super) fn verify_checksum(&self, key: Option<&Key>) -> Result<(), PorStatus> {
        let (header, rest) = self.bytes.split_at(Self::MIN_LEN);
        let Some((cc, data)) = rest.split_at_checked(CC_LEN) else { return Err(PorStatus::CheckFailed) };
        match key.map(|k| k.checksum(self.header.kid, header, data)) {
            Some(Ok(computed)) if computed[..] == *cc => Ok(()),
            _ => Err(PorStatus::CheckFailed),
        }
    }

    /// Where the secured data of an opened packet is: after the checksum,
    /// without the padding.
    pub(super) fn secured_data(&self) -> Result<Range<usize>, PorStatus> {
        let start = Self::MIN_LEN + self.checksum_len();
        let len =
            self.bytes.len().saturating_sub(start).checked_sub(self.header.padding).ok_or(PorStatus::SecurityError)?;
        Ok(start..start + len)
    }
}

/// A response packet (TS 102 225 5.1.2, TS 31.115 4.4) with its UDH:
///
/// ```text
/// UDHL IEI '71' IEIDL | RPL(2) RHL TAR(3) | CNTR(5) PCNTR STATUS CC data padding
///                                           \______ ciphered if asked ______/
/// ```
pub(super) struct ResponsePacket<'a> {
    /// of the command packet: TAR, CNTR and the key sets
    pub(super) command: &'a CommandHeader,
    pub(super) security: PorSecurity,
    pub(super) status: PorStatus,
    pub(super) data: &'a [u8],
}

impl ResponsePacket<'_> {
    /// UDHL, the response packet's IEI (TS 31.115 4.4), its length.
    const UDH: [u8; 3] = [0x02, 0x71, 0x00];
    /// RHL without a checksum: TAR, CNTR, PCNTR, STATUS.
    const HEADER_LEN: usize = 10;
    /// UDH, RPL, RHL, TAR: in the clear.
    const CLEAR_LEN: usize = Self::UDH.len() + 2 + 1 + 3;

    /// The packet, secured with the keys of the command's key sets as asked;
    /// None if it does not fit `omax` or cannot be secured so (a key set the
    /// profile lacks: the response data never goes in the clear instead).
    pub(super) fn encode(&self, config: &StoredConfig<'_>, omax: usize) -> Option<Vec<u8>> {
        let (kic, kid) = (self.command.kic, self.command.kid);
        let cipher_key =
            if self.security.is_ciphered() { Some(config.key(kic.key_set(), KeyUsage::Kic)?) } else { None };
        let checksum_key = match self.security.integrity() {
            Integrity::CryptographicChecksum => Some(config.key(kid.key_set(), KeyUsage::Kid)?),
            _ => None,
        };
        let cc_len = if checksum_key.is_some() { CC_LEN } else { 0 };
        let block = cipher_key.map_or(1, |k| k.algorithm(kic).unwrap_or(Algorithm::Des).block_size());
        // the ciphered part: CNTR PCNTR STATUS CC data
        let ciphered = 5 + 1 + 1 + cc_len + self.data.len();
        let padding = (block - ciphered % block) % block;
        let total = Self::CLEAR_LEN + ciphered + padding;
        if total > omax {
            return None;
        }
        let rpl = total - Self::UDH.len() - 2;
        let mut p = Vec::with_capacity(total);
        p.extend_from_slice(&Self::UDH);
        let header_len = u8::try_from(Self::HEADER_LEN + cc_len).ok()?;
        p.extend_from_slice(&u16::try_from(rpl).ok()?.to_be_bytes());
        p.push(header_len);
        p.extend_from_slice(&self.command.tar.0);
        p.extend_from_slice(&self.command.counter.0);
        p.extend_from_slice(&[padding as u8, self.status as u8]);
        let cc_at = p.len();
        p.resize(cc_at + cc_len, 0);
        p.extend_from_slice(self.data);
        p.resize(total, 0); // the padding
        if let Some(key) = checksum_key {
            // over the UDH, RPL .. STATUS and the data (with the padding)
            let cc = key.checksum(kid, &p[..cc_at], &p[cc_at + cc_len..]).ok()?;
            p[cc_at..cc_at + CC_LEN].copy_from_slice(&cc);
        }
        if let Some(key) = cipher_key {
            key.encipher(kic, &mut p[Self::CLEAR_LEN..]).ok()?;
        }
        Some(p)
    }
}
