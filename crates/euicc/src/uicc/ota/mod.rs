//! Remote management over SMS-PP (ETSI TS 102 225 / TS 102 226, 3GPP TS
//! 31.115 / 31.116).
//!
//! An SMS-PP data download (3GPP TS 31.111 7.1) carries an SCP80 secured
//! command packet (`packet`), alone or in several concatenated SMS.  The
//! packet is for an RFM instance of the profile (Remote File Management,
//! TS 102 226: a script of file system commands), for the card content
//! management (RAM, TAR '000000': a script to the Java Card runtime), or for
//! a toolkit applet registered to its TAR (TS 102 241 / 31.130:
//! EVENT_FORMATTED_SMS_PP_ENV).  An SMS without a command packet goes to the
//! toolkit applets as it is (EVENT_UNFORMATTED_SMS_PP_ENV).
//!
//! The keys, the RFM instances and the counters are the profile's OTA
//! configuration (`config`).  The response packet (PoR) goes back in the
//! ENVELOPE response (the RP-ACK), or in an SMS-SUBMIT if the packet asks for
//! that and the terminal can send one now.

mod config;
mod packet;
mod script;

use alloc::vec::Vec;

use crate::apdu::{CmdResult, Response, Sw};
use crate::tlv::Tlv;
use crate::transport::Interface;
use crate::uicc::fs::NodeId;
use crate::uicc::stk::{CommandType, Device, ProactiveCommand, Qualifier, Tag, Template};
use crate::{logi, logw, Euicc};

use config::{PacketConfig, StoredConfig};
pub(crate) use config::{OTA_CFG_V1_SIZE, OTA_MAX_KEYS, OTA_MAX_RFM};
use packet::{CommandHeader, CommandPacket, CommandSecurity, Counter, CounterMode, Integrity, PorStatus};
use packet::{ResponsePacket, Tar};
use script::{ScriptTarget, MAX_POR_DATA};

/// The segments of one concatenated secured packet at most.
const SEGMENTS_MAX: usize = 8;
/// Concatenated messages being assembled at the same time, each keyed by
/// interface, sender, reference (and its width) and segment count; the
/// oldest gives way to a new one.
const MESSAGES_MAX: usize = 2;
/// The user data of one SMS at most (3GPP TS 23.040 9.2.3.24).
const SMS_USER_DATA_MAX: usize = 140;
/// The originating address (TP-OA) kept per message at most.
const ADDRESS_MAX: usize = 12;

/// An SMS-DELIVER TPDU of data download at least: first octet, TP-OA, TP-PID,
/// TP-DCS, TP-SCTS, TP-UDL and a user data header.
const SMS_DELIVER_MIN: usize = 14;

// 3GPP TS 23.040 9.2.3
/// TP-MTI (b2b1 of the first octet): '00' SMS-DELIVER (from the network)
const TP_MTI: u8 = 0x03;
const TP_MTI_DELIVER: u8 = 0x00;
/// TP-UDHI: the user data starts with a header
const TP_UDHI: u8 = 0x40;
/// TP-PID '7F': (U)SIM data download
const TP_PID_DATA_DOWNLOAD: u8 = 0x7F;
/// TP-DCS: the alphabet bits, 8-bit data
const TP_DCS_ALPHABET: u8 = 0x0C;
const TP_DCS_8BIT: u8 = 0x04;
/// TP-DCS of the PoR: 8-bit data, class 2 ((U)SIM specific)
const TP_DCS_8BIT_CLASS_2: u8 = 0xF6;
/// The first octet of the PoR's SMS-SUBMIT: TP-MTI '01', no validity period, TP-UDHI.
const SMS_SUBMIT_WITH_UDH: u8 = 0x41;
/// TP-SCTS: 7 octets
const TP_SCTS_LEN: usize = 7;

// information element identifiers of the user data header (TS 23.040 9.2.3.24)
/// a concatenated short message, 8-bit reference
const IEI_CONCATENATED_8: u8 = 0x00;
/// a concatenated short message, 16-bit reference
const IEI_CONCATENATED_16: u8 = 0x08;
/// the command packet identifier (TS 31.115 4.2)
const IEI_COMMAND_PACKET: u8 = 0x70;

/// What the user data header of an SMS says.
#[derive(Clone, Copy, Default)]
struct UserDataHeader {
    /// a command packet follows (CPI)
    command_packet: bool,
    concatenation: Option<Concatenation>,
}

/// A segment of a concatenated short message (TS 23.040 9.2.3.24.1, .8).
#[derive(Clone, Copy)]
struct Concatenation {
    reference: u16,
    /// the reference is 16 bits wide (a 16-bit element anywhere in the
    /// header marks the segment)
    wide: bool,
    count: u8,
    /// 1..count
    sequence: u8,
}

impl UserDataHeader {
    /// The header (its length octet first) of the user data `ud`; None:
    /// malformed.
    fn parse(ud: &[u8]) -> Option<(UserDataHeader, usize)> {
        let header_len = usize::from(*ud.first()?);
        let mut elements = ud.get(1..1 + header_len)?;
        let mut h = UserDataHeader::default();
        let mut wide = false;
        while let [iei, len, rest @ ..] = elements {
            let value = rest.get(..usize::from(*len))?;
            match (*iei, value) {
                (IEI_COMMAND_PACKET, _) => h.command_packet = true,
                (IEI_CONCATENATED_8, &[reference, count, sequence]) => {
                    h.concatenation = Some(Concatenation { reference: reference.into(), wide: false, count, sequence })
                }
                (IEI_CONCATENATED_16, &[high, low, count, sequence]) => {
                    wide = true;
                    let reference = u16::from_be_bytes([high, low]);
                    h.concatenation = Some(Concatenation { reference, wide, count, sequence })
                }
                _ => {}
            }
            elements = &rest[value.len()..];
        }
        if let Some(c) = h.concatenation.as_mut() {
            c.wide = wide;
        }
        Some((h, 1 + header_len))
    }
}

/// An SMS-DELIVER of (U)SIM data download with a user data header (TS 23.040
/// 9.2.2.1, TS 31.111 7.1).
struct SmsDeliver<'a> {
    /// TP-OA as coded (length, type of address, digits): the sender
    originator: &'a [u8],
    header: UserDataHeader,
    /// the user data after the header
    payload: &'a [u8],
    /// where the payload is in the TPDU
    payload_offset: usize,
}

/// Why an SMS is not one with a command packet.
enum SmsError {
    /// not an SMS-DELIVER of 8-bit data for the (U)SIM: acknowledged
    NotDataDownload,
    /// no user data header: an SMS for the toolkit applets
    NoHeader,
    /// the user data header is malformed
    MalformedHeader,
}

impl<'a> SmsDeliver<'a> {
    fn parse(tpdu: &'a [u8]) -> Result<SmsDeliver<'a>, SmsError> {
        let first = *tpdu.first().ok_or(SmsError::NotDataDownload)?;
        if first & TP_MTI != TP_MTI_DELIVER {
            return Err(SmsError::NotDataDownload);
        }
        if first & TP_UDHI == 0 {
            return Err(SmsError::NoHeader);
        }
        // TP-OA: the number of digits, the type of address, the digits (BCD)
        let digits = usize::from(*tpdu.get(1).ok_or(SmsError::NotDataDownload)?);
        let pid_at = 3 + digits.div_ceil(2);
        let udl_at = pid_at + 2 + TP_SCTS_LEN; // TP-PID, TP-DCS, TP-SCTS
        let (Some(originator), Some(&udl)) = (tpdu.get(1..pid_at), tpdu.get(udl_at)) else {
            return Err(SmsError::NotDataDownload);
        };
        let (pid, dcs) = (tpdu[pid_at], tpdu[pid_at + 1]);
        let ud_at = udl_at + 1;
        let ud = match tpdu.get(ud_at..ud_at + usize::from(udl)) {
            Some(ud) if pid == TP_PID_DATA_DOWNLOAD && dcs & TP_DCS_ALPHABET == TP_DCS_8BIT && udl >= 3 => ud,
            _ => return Err(SmsError::NotDataDownload),
        };
        let (header, header_len) = UserDataHeader::parse(ud).ok_or(SmsError::MalformedHeader)?;
        Ok(SmsDeliver { originator, header, payload: &ud[header_len..], payload_offset: ud_at + header_len })
    }
}

/// A concatenated message being assembled (TS 31.115 4.2).
struct Message {
    interface: Interface,
    wide: bool,
    reference: u16,
    count: u8,
    /// the sender: one sender's message
    originator: Vec<u8>,
    /// when it started (the oldest gives way)
    age: u32,
    /// segment 1 arrived: with the command packet identifier or not
    first: Option<bool>,
    /// the segments arrived (bit k: segment k + 1)
    received: u8,
    segments: [Vec<u8>; SEGMENTS_MAX],
}

impl Message {
    fn is(&self, interface: Interface, c: &Concatenation, originator: &[u8]) -> bool {
        self.interface == interface
            && self.wide == c.wide
            && self.reference == c.reference
            && self.count == c.count
            && self.originator == originator
    }

    fn is_complete(&self) -> bool {
        u32::from(self.received) == (1u32 << self.count) - 1
    }
}

/// The OTA state of the card: the concatenated messages being assembled.
#[derive(Default)]
pub(crate) struct State {
    /// at most `MESSAGES_MAX`
    messages: Vec<Message>,
    /// the age of the latest message
    age: u32,
}

/// A segment of a concatenated message added.
enum Assembly {
    /// more segments to come, or the segment was not accepted
    Incomplete,
    /// a text for the toolkit applets (no command packet): this segment as it is
    Unformatted,
    /// the secured packet
    Complete(Vec<u8>),
}

/// Why a command packet was not run.
enum Refusal {
    /// the PoR tells why
    Por(PorStatus),
    /// the toolkit is busy (another applet waits for its TERMINAL RESPONSE):
    /// '9300', no PoR; the network retries
    ToolkitBusy,
}

impl From<PorStatus> for Refusal {
    fn from(status: PorStatus) -> Refusal {
        Refusal::Por(status)
    }
}

/// The application a command packet is for (by its TAR).
enum Recipient<'a> {
    Rfm(config::Rfm),
    Ram,
    ToolkitApplet { applet: crate::javacard::AppletId, minimum_security: CommandSecurity, delivery: &'a Delivery<'a> },
}

impl Recipient<'_> {
    fn minimum_security(&self) -> CommandSecurity {
        match self {
            Recipient::Rfm(rfm) => rfm.instance.minimum_security,
            Recipient::Ram => CommandSecurity::RAM_MINIMUM,
            Recipient::ToolkitApplet { minimum_security, .. } => *minimum_security,
        }
    }
}

/// Where the command packet of a single SMS is in its ENVELOPE (for the
/// toolkit applet that gets the envelope with the packet deciphered).
struct Delivery<'a> {
    /// the value of the SMS-PP DOWNLOAD template
    envelope: &'a [u8],
    /// where the SMS TPDU's value is in it
    tpdu_offset: usize,
    /// where the payload (the command packet) is in the TPDU
    payload_offset: usize,
}

fn acknowledged() -> CmdResult {
    Ok(Response::ok(Vec::new()))
}

impl Euicc {
    /// The OTA configuration of the presented profile.
    fn ota_config(&self) -> Option<StoredConfig<'_>> {
        StoredConfig::find(&self.fs)
    }

    /// The file system changed or the card session ended: the concatenated
    /// segments are dropped (they belong to the profile and the card
    /// session), and a RAM load sequence.
    pub(crate) fn ota_reset(&mut self) {
        self.ram_reset();
        self.ota.messages.clear();
    }

    /// The message a segment belongs to (a new one replaces the oldest).
    fn concatenated_message(&mut self, c: &Concatenation, originator: &[u8]) -> usize {
        let interface = self.command_interface();
        let state = &mut self.ota;
        if let Some(k) = state.messages.iter().position(|m| m.is(interface, c, originator)) {
            return k;
        }
        state.age = state.age.wrapping_add(1);
        let message = Message {
            interface,
            wide: c.wide,
            reference: c.reference,
            count: c.count,
            originator: originator.to_vec(),
            age: state.age,
            first: None,
            received: 0,
            segments: Default::default(),
        };
        if state.messages.len() < MESSAGES_MAX {
            state.messages.push(message);
            return state.messages.len() - 1;
        }
        let oldest = state.messages.iter().enumerate().min_by_key(|(_, m)| m.age).map_or(0, |(k, _)| k);
        logw!("OTA: incomplete concatenated message (ref {}) dropped for a new one", state.messages[oldest].reference);
        state.messages[oldest] = message;
        oldest
    }

    /// A segment of a concatenated secured packet (TS 31.115 4.2): kept until
    /// all arrived.
    fn add_sms_segment(&mut self, c: Concatenation, sms: &SmsDeliver<'_>) -> Result<Assembly, Sw> {
        let count = usize::from(c.count);
        if count > SEGMENTS_MAX
            || !(1..=c.count).contains(&c.sequence)
            || sms.payload.len() > SMS_USER_DATA_MAX
            || sms.originator.len() > ADDRESS_MAX
        {
            logw!("OTA: concatenated SMS {}/{} not accepted", c.sequence, c.count);
            return Ok(Assembly::Incomplete);
        }
        let k = self.concatenated_message(&c, sms.originator);
        let index = usize::from(c.sequence - 1);
        let message = &mut self.ota.messages[k];
        if c.sequence == 1 {
            message.first = Some(sms.header.command_packet);
        }
        message.received |= 1 << index;
        if message.first == Some(false) {
            // no command packet: a concatenated text for the toolkit applets, each segment as
            // it comes (TS 31.130: the USATEnvelopeHandler has one SMS)
            if message.is_complete() {
                self.ota.messages.remove(k);
            }
            return Ok(Assembly::Unformatted);
        }
        message.segments[index] = sms.payload.to_vec();
        if !message.is_complete() {
            return Ok(Assembly::Incomplete);
        }
        let message = self.ota.messages.remove(k);
        let segments = &message.segments[..count];
        let len = segments.iter().map(Vec::len).sum();
        let mut packet = Vec::new();
        packet.try_reserve_exact(len).map_err(|_| Sw::MEMORY_PROBLEM)?;
        segments.iter().for_each(|s| packet.extend_from_slice(s));
        logi!("OTA: secured packet from {} concatenated SMS ({} bytes)", c.count, len);
        Ok(Assembly::Complete(packet))
    }

    /// ENVELOPE (SMS-PP DOWNLOAD, TS 31.111 7.1): a secured packet (RFM,
    /// RAM, a toolkit applet's), its PoR in the response (at most `omax`
    /// bytes); an SMS without one for the toolkit applets.  Other envelopes
    /// (event download, ...) are just acknowledged.
    pub(crate) fn sms_pp_download(&mut self, envelope: &[u8], omax: usize) -> CmdResult {
        let Some(env) = Tlv::parse(envelope).filter(|t| t.tag == Template::SmsPpDownload.tag()) else {
            return acknowledged();
        };
        let tpdu = env.children().filter(|t| Tag::of(t) == Tag::SMS_TPDU).last();
        let Some(tpdu) = tpdu.filter(|t| t.len() >= SMS_DELIVER_MIN) else { return acknowledged() };
        let sms = match SmsDeliver::parse(tpdu.val) {
            Ok(sms) => sms,
            Err(SmsError::NoHeader) => return self.deliver_unformatted_sms(env.val, omax), // no command packet
            Err(SmsError::NotDataDownload) => return acknowledged(),
            Err(SmsError::MalformedHeader) => return Err(Sw::WRONG_DATA),
        };
        let (bytes, single) = match sms.header.concatenation.filter(|c| c.count > 1) {
            Some(c) => match self.add_sms_segment(c, &sms)? {
                Assembly::Incomplete => return acknowledged(),
                Assembly::Unformatted => return self.deliver_unformatted_sms(env.val, omax),
                Assembly::Complete(bytes) => (bytes, false),
            },
            // a UDH, but no command packet: unformatted
            None if !sms.header.command_packet => return self.deliver_unformatted_sms(env.val, omax),
            None => {
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(sms.payload.len().max(1)).map_err(|_| Sw::MEMORY_PROBLEM)?;
                bytes.extend_from_slice(sms.payload);
                (bytes, true)
            }
        };
        let Some(config) = self.ota_config() else { return acknowledged() };
        let Some(mut packet) = CommandPacket::new(bytes) else { return acknowledged() };
        let h = packet.header();
        let config = config.packet_config(h.tar, h.kic, h.kid);
        // one SMS: a toolkit applet may get it (TS 31.130), with the envelope
        let tpdu_offset = tpdu.val.as_ptr() as usize - env.val.as_ptr() as usize;
        let delivery =
            single.then_some(Delivery { envelope: env.val, tpdu_offset, payload_offset: sms.payload_offset });

        let (status, data, sw) = match self.run_command_packet(&mut packet, &config, delivery.as_ref()) {
            Ok(Response { data, sw }) => (PorStatus::Ok, data, sw),
            Err(Refusal::Por(status)) => (status, Vec::new(), Sw::OK),
            Err(Refusal::ToolkitBusy) => return Err(Sw::TOOLKIT_BUSY), // retried
        };
        if status != PorStatus::Ok {
            logw!("OTA: command packet rejected, PoR status {:02X}", status as u8);
        }
        let header = packet.header();
        if !header.spi.por.wanted(status) {
            return Ok(Response { data: Vec::new(), sw });
        }
        // the configuration again: a script may have changed the file system
        let security = if status == PorStatus::Ok { header.spi.por } else { header.spi.por.unsecured() };
        let response = ResponsePacket { command: header, security, status, data: &data };
        let Some(por) = self.ota_config().and_then(|config| response.encode(&config, omax)) else {
            return Ok(Response { data: Vec::new(), sw });
        };
        if !security.by_sms_submit() {
            return Ok(Response { data: por, sw });
        }
        // the PoR by SMS-SUBMIT; if that cannot be sent now, in the RP-ACK
        match self.submit_por(sms.originator, por) {
            Ok(()) => {
                logi!("OTA: PoR sent by SMS-SUBMIT");
                Ok(Response { data: Vec::new(), sw })
            }
            Err(por) => Ok(Response { data: por, sw }),
        }
    }

    /// Checks and runs a command packet: the response data for its PoR (and
    /// the envelope's status word).
    fn run_command_packet(
        &mut self,
        packet: &mut CommandPacket,
        config: &PacketConfig,
        delivery: Option<&Delivery<'_>>,
    ) -> Result<Response, Refusal> {
        let header = *packet.header();
        if !packet.is_supported() {
            return Err(PorStatus::SecurityError.into());
        }
        let recipient = match config.rfm {
            Some(rfm) => Recipient::Rfm(rfm),
            None if header.tar == Tar::ISSUER_SECURITY_DOMAIN => Recipient::Ram,
            None => match delivery.and_then(|d| Some((d, self.sms_applet_for_tar(header.tar)?))) {
                Some((delivery, (applet, minimum_security))) => {
                    Recipient::ToolkitApplet { applet, minimum_security, delivery }
                }
                None => return Err(PorStatus::TarUnknown.into()),
            },
        };
        if matches!(recipient, Recipient::ToolkitApplet { .. }) && self.jc_tk_session() {
            return Err(Refusal::ToolkitBusy);
        }
        let security = header.spi.command;
        if !security.meets(recipient.minimum_security()) {
            return Err(PorStatus::InsufficientSecurity.into());
        }
        packet.open(config.cipher_key.as_ref())?;
        let checksum = security.integrity() == Integrity::CryptographicChecksum;
        if checksum {
            packet.verify_checksum(config.checksum_key.as_ref())?;
        }
        if self.check_ota_counter(packet.header(), checksum, config)? {
            self.store_ota_counter(config.node, header.kid.key_set(), packet.header().counter)?;
        }
        let data = packet.secured_data()?;
        match recipient {
            Recipient::ToolkitApplet { applet, delivery, .. } => {
                self.deliver_formatted_sms(applet, packet, data, delivery)
            }
            Recipient::Rfm(rfm) => Ok(self.run_remote_script(ScriptTarget::Rfm(&rfm), &header, &packet.bytes()[data])),
            Recipient::Ram => Ok(self.run_remote_script(ScriptTarget::Ram, &header, &packet.bytes()[data])),
        }
    }

    /// The counter (SPI b5b4) against the stored one, which only moves
    /// forward: Ok(true) if the packet advances it.  Only a packet whose
    /// cryptographic checksum was verified does (TS 102 225 5.1.4: after the
    /// security checks), in the checked modes with every packet they accept
    /// (else the next one, N+1 again or N+2 in mode '11', would be refused or
    /// replayable), with "no checking" when it is higher.  An unprotected
    /// packet is checked but cannot raise it: anyone could send one with the
    /// highest counter and block the key set.  Stored before the command runs
    /// ([`store_ota_counter`](Self::store_ota_counter)).
    fn check_ota_counter(
        &self,
        header: &CommandHeader,
        checksum: bool,
        config: &PacketConfig,
    ) -> Result<bool, PorStatus> {
        let mode = header.spi.command.counter();
        let (rx, last) = (header.counter.value(), config.counter.value());
        if mode.is_checked() {
            if rx <= last {
                return Err(PorStatus::CounterLow);
            }
            if mode == CounterMode::OneHigher && rx != last + 1 {
                return Err(PorStatus::CounterHigh);
            }
        }
        let advance = checksum && mode != CounterMode::None;
        Ok(advance && rx > last)
    }

    /// Stores the counter of a key set, durable at once (replay protection):
    /// a counter that could not be stored runs no command (a reset would let
    /// it run again), and is not kept in RAM either (the packet's retry would
    /// be CounterLow, a later flush would store it).
    fn store_ota_counter(&mut self, node: NodeId, set: u8, counter: Counter) -> Result<(), PorStatus> {
        let range = config::counter_range(set);
        let stored = self.fs.content_mut(node).get_mut(range.clone()).ok_or(PorStatus::InsufficientMemory)?;
        let before = Counter(stored.try_into().map_err(|_| PorStatus::InsufficientMemory)?);
        stored.copy_from_slice(&counter.0);
        self.fs.mark_dirty();
        self.flush();
        if self.fs.dirty && self.fs.slot.is_some() {
            // the file system stays dirty: other changes are still to be stored
            self.fs.content_mut(node)[range].copy_from_slice(&before.0);
            return Err(PorStatus::InsufficientMemory);
        }
        Ok(())
    }

    fn run_remote_script(&mut self, target: ScriptTarget<'_>, header: &CommandHeader, script: &[u8]) -> Response {
        logi!("OTA: {} script for TAR {} ({} bytes)", target.name(), header.tar, script.len());
        Response::ok(self.run_script(target, script, MAX_POR_DATA))
    }

    /// Sends the PoR in an SMS-SUBMIT to the command's sender (SPI2 b6, TS
    /// 102 225 5.1.2): a SEND SHORT MESSAGE proactive command; gives the PoR
    /// back if that cannot be done now.
    fn submit_por(&mut self, destination: &[u8], por: Vec<u8>) -> Result<(), Vec<u8>> {
        if self.command_interface() != Interface::Terminal
            || !self.terminal_profile_received()
            || self.proactive_pending()
            || self.stk_session()
            || self.jc_tk_session()
            || por.len() > SMS_USER_DATA_MAX
            || destination.len() > ADDRESS_MAX
        {
            return Err(por);
        }
        let mut tpdu: Vec<u8> = Vec::with_capacity(2 + ADDRESS_MAX + 3 + SMS_USER_DATA_MAX);
        tpdu.extend_from_slice(&[SMS_SUBMIT_WITH_UDH, 0]); // TP-MR: set by the terminal
        tpdu.extend_from_slice(destination); // TP-DA: the originating address
        tpdu.extend_from_slice(&[TP_PID_DATA_DOWNLOAD, TP_DCS_8BIT_CLASS_2, por.len() as u8]);
        tpdu.extend_from_slice(&por); // UDH (response packet identifier) + the response packet
        let number = self.stk_command_number();
        let mut c = ProactiveCommand::new(number, CommandType::SendShortMessage, Qualifier::NONE, Device::Network);
        c.put(Tag::SMS_TPDU, &tpdu);
        match c.encode() {
            Some(command) if self.set_proactive_command(&command).is_ok() => Ok(()),
            _ => Err(por),
        }
    }

    // ------------------------------------------- the toolkit applets' side

    /// The toolkit applet registered to formatted SMS-PP with this TAR, and
    /// its minimum security level.
    fn sms_applet_for_tar(&mut self, tar: Tar) -> Option<(crate::javacard::AppletId, CommandSecurity)> {
        self.jc_tk_sms_tar(&tar.0).map(|(applet, minimum)| (applet, CommandSecurity(minimum)))
    }

    /// EVENT_FORMATTED_SMS_PP_ENV (TS 102 241 6.5.1): the envelope with the
    /// deciphered packet; the applet's posted response goes into the PoR,
    /// post(false) sends it back in an RP-ERROR (TS 31.111 7.1.1.2).
    fn deliver_formatted_sms(
        &mut self,
        applet: crate::javacard::AppletId,
        packet: &CommandPacket,
        data: core::ops::Range<usize>,
        delivery: &Delivery<'_>,
    ) -> Result<Response, Refusal> {
        let mut envelope: Vec<u8> = Vec::new();
        envelope.try_reserve_exact(delivery.envelope.len()).map_err(|_| PorStatus::InsufficientMemory)?;
        envelope.extend_from_slice(delivery.envelope);
        let at = delivery.tpdu_offset + delivery.payload_offset;
        if let Some(payload) = envelope.get_mut(at..at + packet.bytes().len()) {
            payload.copy_from_slice(packet.bytes());
        }
        let tar = packet.header().tar;
        logi!("OTA: secured SMS for the toolkit applet of TAR {} ({} bytes)", tar, data.len());
        // the secured data's place in the TPDU
        let offset = delivery.payload_offset + data.start;
        // the posted data, '6200' for post(false)
        Ok(self.jc_tk_formatted_sms(applet, &envelope, offset, data.len(), MAX_POR_DATA))
    }

    /// EVENT_UNFORMATTED_SMS_PP_ENV (TS 102 241 6.5.2): an SMS without a
    /// command packet for the toolkit applets, with their posted response
    /// (at most `omax` bytes); acknowledged when no applet takes it.
    fn deliver_unformatted_sms(&mut self, envelope: &[u8], omax: usize) -> CmdResult {
        let Some(posted) = self.jc_tk_unformatted_sms(envelope, omax.min(crate::javacard::TK_BUF)) else {
            return acknowledged(); // no applet
        };
        // data with '9000' or the warning of post(false); an error ('9300': busy) alone
        if posted.sw.is_ok() || posted.sw.sw1() == Sw::WARNING.sw1() {
            Ok(posted)
        } else {
            Err(posted.sw)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
