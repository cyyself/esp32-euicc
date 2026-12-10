//! The remote command scripts of secured packets (ETSI TS 102 226 5): the
//! RFM commands on the card's RFM channel, the RAM commands to the card
//! content management of the Java Card runtime; compact or expanded format.

use alloc::vec::Vec;

use super::config::Rfm;
use crate::apdu::{Ins, Response, Sw};
use crate::tlv::{self, Tag, Tlv, TlvBuilder};
use crate::transport::t0::{CommandData, Header};
use crate::Euicc;

/// The response data of a script at most: the PoR fits one RP-ACK.
pub(super) const MAX_POR_DATA: usize = 96;
const _: () = assert!(MAX_POR_DATA <= 127, "expanded answers use one-byte BER lengths");
/// A script command's response APDU at most.
const RAPDU_MAX: usize = 300;
/// The length of a status word.
const SW_LEN: usize = 2;
/// The shortest R-APDU TLV: '23' L SW1 SW2.
const R_APDU_MIN: usize = 4;
/// The most commands of a compact script: their number is one byte (TS 102
/// 226 5.1.2).
const COMPACT_COMMANDS_MAX: usize = u8::MAX as usize;

/// The expanded format (TS 102 226 5.2): the command scripting template and
/// its C-APDUs, the response scripting template, the number of executed
/// commands and the R-APDUs.
const COMMAND_SCRIPTING_TEMPLATE: u8 = 0xAA;
const C_APDU: Tag = Tag(0x22);
const RESPONSE_SCRIPTING_TEMPLATE: Tag = Tag(0xAB);
const EXECUTED_COMMANDS: Tag = Tag(0x80);
const R_APDU: u8 = 0x23;

/// '62F1': the response data was cut (TS 102 226 5.1.1, 5.2.2).
const SW_TRUNCATED: Sw = Sw(0x62F1);

/// The length of the response scripting template without its R-APDUs: AB L
/// 80 L and the number of executed commands, an ISO/IEC 8825-1 INTEGER ('00
/// 80' from 128 on, 5.2.2).
fn expanded_overhead(executed: usize) -> usize {
    let significant_bits = usize::BITS - executed.leading_zeros();
    4 + significant_bits as usize / 8 + 1
}

/// Where a script's commands go.
#[derive(Clone, Copy)]
pub(super) enum ScriptTarget<'a> {
    /// the file system, through an RFM instance
    Rfm(&'a Rfm),
    /// the card content management (TAR '000000')
    Ram,
}

impl ScriptTarget<'_> {
    pub(super) fn name(&self) -> &'static str {
        match self {
            ScriptTarget::Rfm(_) => "RFM",
            ScriptTarget::Ram => "RAM",
        }
    }
}

/// SW1 of the statuses that do not end a script: a proactive command pending
/// ('91xx'), response data ('61xx', '9Fxx'), warnings ('62xx', '63xx').
const CONTINUING_SW1: [u8; 5] = [0x91, 0x61, 0x62, 0x63, 0x9F];

/// An error halts the command list; warnings and procedure bytes do not (TS 102 226 4).
pub(super) fn ends_script(sw: Sw) -> bool {
    !(sw.is_ok() || CONTINUING_SW1.contains(&sw.sw1()))
}

/// The C-APDU has an Le (case 2 or 4): its response data is wanted.
fn expects_data(capdu: &[u8]) -> bool {
    capdu.len() == 5 || (capdu.len() > 5 && capdu.len() == 6 + usize::from(capdu[4]))
}

/// A response APDU as a script command's is at most: [`RAPDU_MAX`] bytes, the
/// data cut, its own status word kept.
pub(super) fn script_response(mut r: Response) -> Response {
    r.data.truncate(RAPDU_MAX - SW_LEN);
    r
}

/// The data of a case 4 command (T=0 style: the script fetches it with GET RESPONSE).
struct PendingData {
    data: Vec<u8>,
    sent: usize,
    sw: Sw,
}

impl Euicc {
    /// Runs a remote command script, compact or expanded: its response
    /// data (at most `omax` bytes).  An RFM script runs on the RFM channel
    /// with the instance's default ADF and access rights.
    pub(super) fn run_script(&mut self, target: ScriptTarget<'_>, script: &[u8], omax: usize) -> Vec<u8> {
        if let ScriptTarget::Rfm(rfm) = target {
            self.rfm_begin(rfm.instance.adf_aid());
            self.access.begin_rfm(rfm.instance.access_domain, &rfm.access_domain_data);
        }
        let answer = if script.first() == Some(&COMMAND_SCRIPTING_TEMPLATE) {
            self.run_expanded_script(target, script, omax)
        } else {
            self.run_compact_script(target, script, omax)
        };
        if let ScriptTarget::Rfm(_) = target {
            self.access.end_rfm();
            self.rfm_end();
        }
        answer
    }

    /// One command of a script: its response APDU (at most [`RAPDU_MAX`] bytes).
    fn run_script_command(&mut self, target: ScriptTarget<'_>, capdu: &[u8]) -> Response {
        match target {
            ScriptTarget::Rfm(_) => self.process_command(capdu, RAPDU_MAX),
            ScriptTarget::Ram => script_response(self.ram_exec(capdu)),
        }
    }

    /// The command has data (P3 is Lc).
    fn script_command_has_data(&self, target: ScriptTarget<'_>, header: &[u8]) -> bool {
        match target {
            ScriptTarget::Rfm(_) => {
                let header =
                    Header { cla: header[0], ins: Ins(header[1]), p1: header[2], p2: header[3], p3: header[4] };
                self.command_case(&header) != CommandData::None
            }
            ScriptTarget::Ram => crate::javacard::ram_has_data(header),
        }
    }

    /// The expanded format (TS 102 226 5.2): AA { 22 C-APDU ... } -> AB { 80
    /// n, 23 R-APDU ... }: an R-APDU for each C-APDU with Le, and for the last
    /// one executed; a truncated one is '62F1' and ends the list, as does a
    /// full response.
    fn run_expanded_script(&mut self, target: ScriptTarget<'_>, script: &[u8], omax: usize) -> Vec<u8> {
        // the room for the R-APDUs beside the number of executed commands
        let capacity_for = |executed: usize| omax.saturating_sub(expanded_overhead(executed)).min(MAX_POR_DATA);
        let mut responses: Vec<u8> = Vec::with_capacity(MAX_POR_DATA);
        let mut executed = 0usize;
        // the status of the last command executed, if it had no Le (reported at the end)
        let mut unreported: Option<Sw> = None;
        if let Some(list) = Tlv::parse(script) {
            for command in list.children().filter(|c| c.tag == C_APDU) {
                if command.len() < 4 {
                    break;
                }
                // the number grows a byte at 128: the command runs only if its
                // R-APDU still fits beside it (5.2.1.1)
                let capacity = capacity_for(executed + 1);
                if capacity < responses.len() + R_APDU_MIN {
                    break;
                }
                let response = self.run_script_command(target, command.val);
                executed += 1;
                let mut sw = response.sw;
                let wanted = expects_data(command.val);
                unreported = (!wanted).then_some(sw);
                let mut full = false;
                if wanted {
                    let room = capacity.saturating_sub(responses.len() + 2);
                    if room < 2 {
                        full = true;
                    } else {
                        let mut data = &response.data[..];
                        if data.len() + 2 > room {
                            data = &data[..room - 2]; // truncated: the list ends
                            sw = SW_TRUNCATED;
                            full = true;
                        }
                        responses.extend_from_slice(&[R_APDU, (data.len() + 2) as u8]);
                        responses.extend_from_slice(data);
                        responses.extend_from_slice(&sw.to_bytes());
                        // no room for another R-APDU: the list ends (5.2.1.1)
                        full |= capacity < responses.len() + R_APDU_MIN;
                    }
                }
                if full || ends_script(sw) {
                    break;
                }
            }
        }
        if let Some(sw) = unreported.filter(|_| capacity_for(executed) >= responses.len() + R_APDU_MIN) {
            responses.extend_from_slice(&[R_APDU, 2]);
            responses.extend_from_slice(&sw.to_bytes());
        }
        // the number of executed commands: an INTEGER (see `expanded_overhead`)
        let mut value = TlvBuilder::new(usize::MAX);
        value.put_uint(EXECUTED_COMMANDS, u32::try_from(executed).unwrap_or(u32::MAX));
        value.put_raw(&responses);
        let answer = tlv::tlv(RESPONSE_SCRIPTING_TEMPLATE, value.as_bytes());
        if answer.len() <= omax {
            answer
        } else {
            Vec::new()
        }
    }

    /// The compact format (TS 102 226 5.1): the number of commands executed,
    /// the status of the last one ('61xx' after a case 4 one, whose data a
    /// GET RESPONSE in the script returns) and the data of a last case 2
    /// command or GET RESPONSE; truncated data: '62F1'.
    fn run_compact_script(&mut self, target: ScriptTarget<'_>, script: &[u8], omax: usize) -> Vec<u8> {
        let mut executed = 0usize;
        let mut last_sw = Sw::OK;
        let mut last_data: Vec<u8> = Vec::new();
        let mut pending: Option<PendingData> = None;
        let mut rest = script;
        while let Some(header) = rest.first_chunk::<5>() {
            if executed == COMPACT_COMMANDS_MAX {
                break; // the number of commands executed would not fit its byte
            }
            let has_data = self.script_command_has_data(target, header);
            let len = 5 + if has_data { usize::from(header[4]) } else { 0 };
            let Some(capdu) = rest.get(..len) else { break };
            rest = &rest[len..];
            executed += 1;
            let sw = if Ins(capdu[1]) == Ins::GET_RESPONSE && !has_data {
                // the previous command's data: Le bytes of it, what is left: '61xx' again
                match pending.as_mut() {
                    None => {
                        last_data.clear();
                        Sw::CONDITIONS_NOT_SATISFIED
                    }
                    Some(p) => {
                        let available = p.data.len() - p.sent;
                        let want = if capdu[4] != 0 { usize::from(capdu[4]) } else { available };
                        let n = want.min(available);
                        last_data = p.data[p.sent..p.sent + n].to_vec();
                        p.sent += n;
                        if p.sent < p.data.len() {
                            Sw::bytes_available(u8::try_from(p.data.len() - p.sent).unwrap_or(0))
                        } else {
                            let sw = p.sw;
                            pending = None;
                            sw
                        }
                    }
                }
            } else {
                let response = self.run_script_command(target, capdu);
                pending = None;
                if has_data && !response.data.is_empty() {
                    // case 4 (T=0 TPDUs): '61xx', the data for GET RESPONSE
                    let sw = Sw::bytes_available(u8::try_from(response.data.len()).unwrap_or(0));
                    pending = Some(PendingData { data: response.data, sent: 0, sw: response.sw });
                    last_data.clear();
                    sw
                } else {
                    last_data = response.data;
                    response.sw
                }
            };
            last_sw = sw;
            if ends_script(sw) {
                break;
            }
        }
        let Some(room) = omax.checked_sub(3) else { return Vec::new() };
        if last_data.len() > room {
            last_data.truncate(room); // the rest is lost (5.1.1)
            last_sw = SW_TRUNCATED;
        }
        let mut answer = Vec::with_capacity(3 + last_data.len());
        answer.push(u8::try_from(executed).unwrap_or(u8::MAX)); // at most COMPACT_COMMANDS_MAX
        answer.extend_from_slice(&last_sw.to_bytes());
        answer.extend_from_slice(&last_data);
        answer
    }
}
