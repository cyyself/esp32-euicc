//! The command dispatcher: a command APDU from its parsing to its response.
//! The class and the channel decide where it goes ([`Route`]): to the Java
//! Card applet selected on the channel, or to the card, whose instruction
//! then picks the native application's, the toolkit's or a file command.

use alloc::vec::Vec;

use super::channel::{App, ChannelId};
use super::command::{Cla, Command};
use super::rfm::PrivateUse;
use super::select::{names_aid, SelectBy, StatusData, DF_NAME_LEN, STATUS_NO_INDICATION};
use super::{AID_ARAM, AID_ECASD, AID_ISDR};
use crate::apdu::{CmdResult, Ins, Response, Sw};
use crate::javacard::AppletId;
use crate::transport::t0::{CommandData, Header};
use crate::transport::Interface;
use crate::uicc::stk::Template;
use crate::Euicc;

/// The length of the status word.
const SW_LEN: usize = 2;
/// The bytes of random GET CHALLENGE answers without Le.
const CHALLENGE_LEN: usize = 8;

/// The commands the card answers on any channel, also while a Java Card
/// applet is selected there (in the UICC's proprietary class): CAT
/// (TERMINAL PROFILE, FETCH, TERMINAL RESPONSE, ENVELOPE), STATUS, TERMINAL
/// CAPABILITY, SUSPEND UICC.
const CARD_LEVEL: [Ins; 7] = [
    Ins::TERMINAL_PROFILE,
    Ins::FETCH,
    Ins::TERMINAL_RESPONSE,
    Ins::ENVELOPE,
    Ins::STATUS,
    Ins::TERMINAL_CAPABILITY,
    Ins::SUSPEND_UICC,
];

/// The commands that exist in the proprietary class only (TS 102 221
/// 10.1.1, Table 10.5): with an interindustry class they are unknown.
const PROPRIETARY_ONLY: [Ins; 14] = [
    Ins::TERMINAL_PROFILE,
    Ins::FETCH,
    Ins::TERMINAL_RESPONSE,
    Ins::ENVELOPE,
    Ins::STATUS,
    Ins::TERMINAL_CAPABILITY,
    Ins::SUSPEND_UICC,
    Ins::GET_IDENTITY,
    Ins::INCREASE,
    Ins::RETRIEVE_DATA,
    Ins::SET_DATA,
    Ins::MANAGE_SECURE_CHANNEL,
    Ins::TRANSACT_DATA,
    Ins::STORE_DATA,
];

/// The commands that exist in the interindustry class only.
const INTERINDUSTRY_ONLY: [Ins; 16] = [
    Ins::SELECT,
    Ins::READ_BINARY,
    Ins::READ_RECORD,
    Ins::UPDATE_BINARY,
    Ins::UPDATE_RECORD,
    Ins::SEARCH_RECORD,
    Ins::VERIFY_PIN,
    Ins::CHANGE_PIN,
    Ins::DISABLE_PIN,
    Ins::ENABLE_PIN,
    Ins::UNBLOCK_PIN,
    Ins::ACTIVATE_FILE,
    Ins::DEACTIVATE_FILE,
    Ins::AUTHENTICATE,
    Ins::GET_CHALLENGE,
    Ins::MANAGE_CHANNEL,
];

/// The commands of a script on the private channel: those of TS 102 226
/// 8.2.1 (UICC) / 8.1 (SIM), and GET RESPONSE / STATUS of the SIM style
/// scripts.  No AUTHENTICATE, GET IDENTITY, MANAGE CHANNEL, toolkit or ES10
/// commands.
const SCRIPT_COMMANDS: [Ins; 21] = [
    Ins::SELECT,
    Ins::READ_BINARY,
    Ins::UPDATE_BINARY,
    Ins::READ_RECORD,
    Ins::UPDATE_RECORD,
    Ins::SEARCH_RECORD,
    Ins::INCREASE,
    Ins::VERIFY_PIN,
    Ins::CHANGE_PIN,
    Ins::DISABLE_PIN,
    Ins::ENABLE_PIN,
    Ins::UNBLOCK_PIN,
    Ins::DEACTIVATE_FILE,
    Ins::ACTIVATE_FILE,
    Ins::CREATE_FILE,
    Ins::DELETE_FILE,
    Ins::RESIZE_FILE,
    Ins::RETRIEVE_DATA,
    Ins::SET_DATA,
    Ins::GET_RESPONSE,
    Ins::STATUS,
];

/// The commands the C firmware refused in a script (it ran every other one).
const SCRIPT_REFUSED_C: [Ins; 6] =
    [Ins::MANAGE_CHANNEL, Ins::ENVELOPE, Ins::STORE_DATA, Ins::FETCH, Ins::TERMINAL_RESPONSE, Ins::TERMINAL_PROFILE];

/// The ISO commands that are always case 1 or 2, also on an applet's channel
/// (in an interindustry class).
const ISO_WITHOUT_DATA: [Ins; 6] =
    [Ins::READ_BINARY, Ins::READ_RECORD, Ins::GET_RESPONSE, Ins::GET_DATA, Ins::GET_CHALLENGE, Ins::MANAGE_CHANNEL];

/// The UICC's commands that are always case 2, also on an applet's channel
/// (in the UICC's proprietary class).
const UICC_WITHOUT_DATA: [Ins; 2] = [Ins::FETCH, Ins::STATUS];

/// A command to an applet that has no data whatever P3 is: an ISO or UICC
/// command of its class.  An INS names such a command only in its class
/// (ISO/IEC 7816-4 5.4.1, TS 102 221 10.1.1); in another proprietary class it
/// is the applet's own, which T=0 cannot tell case 2 from case 3 / 4 for.
fn applet_command_without_data(cla: Cla, ins: Ins) -> bool {
    if cla.is_interindustry() {
        ISO_WITHOUT_DATA.contains(&ins)
    } else {
        cla.is_uicc_proprietary() && UICC_WITHOUT_DATA.contains(&ins)
    }
}

/// The card's commands that always carry data (case 3 or 4).
const WITH_DATA: [Ins; 17] = [
    Ins::UPDATE_BINARY,
    Ins::UPDATE_RECORD,
    Ins::SEARCH_RECORD,
    Ins::INCREASE,
    Ins::CHANGE_PIN,
    Ins::DISABLE_PIN,
    Ins::ENABLE_PIN,
    Ins::AUTHENTICATE,
    Ins::TERMINAL_PROFILE,
    Ins::ENVELOPE,
    Ins::TERMINAL_RESPONSE,
    Ins::STORE_DATA,
    Ins::TERMINAL_CAPABILITY,
    Ins::SET_DATA,
    Ins::MANAGE_SECURE_CHANNEL,
    Ins::TRANSACT_DATA,
    Ins::SUSPEND_UICC,
];

/// P2 b8 of RETRIEVE DATA: the first block, which carries the tag.
const RETRIEVE_FIRST_BLOCK: u8 = 0x80;

/// Who answered a command.
enum Answer {
    /// the card: its response, or its error (without data)
    Card(CmdResult),
    /// a Java Card applet: its response as it gave it, also data before an
    /// error status word (as the commercial reference card,
    /// docs/javacard-diff.md #7)
    Applet(Response),
}

/// Where a command on a channel goes.
enum Route {
    /// the card's commands
    Card,
    /// SELECT of this applet by its AID
    SelectApplet(AppletId),
    /// SELECT that terminates the session of the applet selected on the channel
    TerminateApplet(AppletId),
    /// SELECT of a native application or an ADF on the applet's channel:
    /// the applet is deselected, the card answers
    LeaveApplet(AppletId),
    /// the applet selected on the channel
    Applet(AppletId),
}

/// A command the card answers on any channel (in the UICC's proprietary class).
fn card_level(cla: Cla, ins: Ins) -> bool {
    cla.is_uicc_proprietary() && CARD_LEVEL.contains(&ins)
}

impl Euicc {
    /// One command APDU (short, case 1 to 4) on the current interface: its
    /// response, at most `max` bytes with SW1 SW2 (`max` at least 2).
    pub fn process_command(&mut self, capdu: &[u8], max: usize) -> Response {
        let omax = max.saturating_sub(SW_LEN);
        let cmd = match Command::parse(capdu) {
            Ok(cmd) => cmd,
            Err(sw) => return Response::status(sw),
        };
        let terminal = self.uicc.interface == Interface::Terminal;
        if terminal && self.uicc.private.is_none() {
            self.jc_tk_first_command(); // EVENT_FIRST_COMMAND_AFTER_ATR, before the command itself
        }
        self.uicc.file_update = None;
        let addressed = match self.uicc.private {
            Some(_) => Some(ChannelId::private(self.uicc.interface)),
            None => ChannelId::logical(self.uicc.interface, cmd.cla.channel()),
        };
        let ef_before = addressed.and_then(|c| self.uicc.channel(c).ef);
        let answer = self.dispatch(&cmd, omax);
        if let Some(c) = addressed {
            let channel = self.uicc.channel_mut(c);
            if channel.transfer.is_some() && (cmd.ins == Ins::SELECT || channel.ef != ef_before) {
                channel.transfer = None; // a BER-TLV transfer ends with its file's selection
            }
        }
        let (mut response, applet) = match answer {
            Answer::Card(Ok(response)) => (response, false),
            Answer::Card(Err(sw)) => (Response::status(sw), false),
            Answer::Applet(response) => (response, true),
        };
        if let Some(update) =
            self.uicc.file_update.filter(|_| response.sw.is_ok() || response.sw.is_proactive_pending())
        {
            self.uicc.file_update = None;
            match self.uicc.private {
                Some(PrivateUse::RfmScript) => self.jc_tk_file_updated(&update, true),
                None if terminal => self.jc_tk_file_updated(&update, false),
                _ => {}
            }
        }
        // data only with '9000' and warnings (an applet's stays, see Answer::Applet)
        let with_data = applet || response.sw.is_ok() || response.sw.is_warning();
        if response.data.len() > omax || !with_data {
            response.data.clear();
        }
        response.sw = self.announce_proactive(response.sw);
        response
    }

    /// What P3 of a T=0 command header is (ISO/IEC 7816-3 12.2): T=0 cannot
    /// tell case 2 from case 3 by the header, the card has to know its
    /// commands.
    pub(crate) fn command_case(&self, header: &Header) -> CommandData {
        let (cla, ins) = (Cla(header.cla), header.ins);
        let lc = |yes: bool| if yes { CommandData::Lc } else { CommandData::None };
        let applet = self.applet_channel(cla) && !cla.is_sim();
        let selects_aid = ins == Ins::SELECT && SelectBy::from_p1(header.p1) == Some(SelectBy::DfName);
        let card_level = self.card_level_with_applet(cla, ins, header.p3 != 0);
        if applet && !(card_level || selects_aid) {
            // the applet's: T=0 cannot tell case 2 from case 3/4 for proprietary
            // commands, so the applet is asked (lazy receive), except for the ISO
            // commands that are always case 1/2; SELECT by AID and the card-level
            // commands are the card's and are received at once
            let on_demand = header.p3 != 0 && !applet_command_without_data(cla, ins);
            return if on_demand { CommandData::OnDemand } else { CommandData::None };
        }
        match ins {
            Ins::SELECT => lc(!(SelectBy::from_p1(header.p1) == Some(SelectBy::ParentDf) && header.p3 == 0)),
            _ if WITH_DATA.contains(&ins) => CommandData::Lc,
            Ins::VERIFY_PIN | Ins::UNBLOCK_PIN | Ins::ACTIVATE_FILE | Ins::DEACTIVATE_FILE => lc(header.p3 != 0),
            Ins::RETRIEVE_DATA => lc(header.p2 & RETRIEVE_FIRST_BLOCK != 0),
            // READ BINARY / RECORD, STATUS, GET RESPONSE, FETCH, MANAGE CHANNEL, GET CHALLENGE, ...
            _ => CommandData::None,
        }
    }

    /// The command on the channel its class names (or the private one): to
    /// an applet or to the card.
    fn dispatch(&mut self, cmd: &Command<'_>, omax: usize) -> Answer {
        let channel = match self.command_channel(cmd) {
            Ok(channel) => channel,
            Err(sw) => return Answer::Card(Err(sw)),
        };
        // after an applet refused its selection: '6999' until the next SELECT
        if self.uicc.private.is_none() && self.uicc.channel(channel).select_refused {
            if matches!(cmd.ins, Ins::SELECT | Ins::MANAGE_CHANNEL) {
                self.uicc.channel_mut(channel).select_refused = false;
            } else if cmd.cla.is_proprietary() && !card_level(cmd.cla, cmd.ins) {
                return Answer::Card(Err(Sw::APPLET_SELECT_FAILED));
            }
        }
        match self.route(channel, cmd) {
            Route::Card => Answer::Card(self.uicc_command(channel, cmd, omax)),
            Route::SelectApplet(applet) => self.select_applet(channel, applet, cmd, omax),
            Route::TerminateApplet(applet) => Answer::Card(self.terminate_applet(channel, applet, cmd.data)),
            Route::LeaveApplet(applet) => {
                self.deselect_applet(channel, applet);
                Answer::Card(self.uicc_command(channel, cmd, omax))
            }
            Route::Applet(applet) => Answer::Applet(self.jc_process(applet, channel.number(), cmd.apdu, omax)),
        }
    }

    /// The channel of the command: the private one while a script or a
    /// FileView runs (its commands only), else the open logical channel its
    /// class names.
    fn command_channel(&self, cmd: &Command<'_>) -> Result<ChannelId, Sw> {
        let interface = self.uicc.interface;
        if self.uicc.private.is_some() {
            // own context, class 'A0' (SIM) or '00' / '80' (UICC)
            let allowed = if crate::c_compat() {
                !SCRIPT_REFUSED_C.contains(&cmd.ins)
            } else {
                SCRIPT_COMMANDS.contains(&cmd.ins)
            };
            return if allowed { Ok(ChannelId::private(interface)) } else { Err(Sw::INS_NOT_SUPPORTED) };
        }
        if cmd.cla == Cla::INVALID {
            return Err(Sw::LOGICAL_CHANNEL_NOT_SUPPORTED); // '6881', as commercial UICCs
        }
        if cmd.cla.is_sim() {
            return Err(Sw::CLA_NOT_SUPPORTED);
        }
        // the commands of the other class are unknown ('6D00'), on an applet's
        // channel they are the applet's
        let other_class: &[Ins] = if cmd.cla.is_interindustry() { &PROPRIETARY_ONLY } else { &INTERINDUSTRY_ONLY };
        if !self.applet_channel(cmd.cla) && other_class.contains(&cmd.ins) {
            return Err(Sw::INS_NOT_SUPPORTED);
        }
        ChannelId::logical(interface, cmd.cla.channel())
            .filter(|&c| self.uicc.channel(c).open)
            .ok_or(Sw::LOGICAL_CHANNEL_NOT_SUPPORTED)
    }

    /// [`card_level`] while an applet is selected on the channel: '80 10'
    /// without data (no TERMINAL PROFILE) and FETCH without a proactive
    /// command pending go to the applet, as on the commercial reference card
    /// (docs/javacard-diff.md #9).
    fn card_level_with_applet(&self, cla: Cla, ins: Ins, has_data: bool) -> bool {
        let to_applet = match ins {
            Ins::TERMINAL_PROFILE => !has_data,
            Ins::FETCH => !self.proactive_pending(),
            _ => false,
        };
        card_level(cla, ins) && !to_applet
    }

    /// An ADF of the profile has this AID (or starts with it).
    fn names_adf(&self, aid: &[u8]) -> bool {
        !self.fs.is_empty() && self.fs.find_adf(aid).is_some()
    }

    /// SELECT by AID reaches a native application or an ADF of the profile.
    fn native_select_target(&self, aid: &[u8]) -> bool {
        names_aid(aid, &AID_ISDR) || names_aid(aid, &AID_ECASD) || names_aid(aid, &AID_ARAM) || self.names_adf(aid)
    }

    /// Where the command goes on the channel.  An applet deleted with its
    /// profile is no longer selected on it.
    fn route(&mut self, channel: ChannelId, cmd: &Command<'_>) -> Route {
        let app = self.uicc.channel(channel).app;
        let card_level = match app {
            App::Applet(_) => self.card_level_with_applet(cmd.cla, cmd.ins, !cmd.data.is_empty()),
            _ => card_level(cmd.cla, cmd.ins),
        };
        if self.uicc.private.is_some() || card_level {
            return Route::Card;
        }
        // SELECT is interindustry: a proprietary-class 'A4' on an applet's channel is the applet's
        let selects_aid = cmd.selects_application();
        if selects_aid {
            // the ISD-R, the ECASD and the profile's ADFs win over applets with the same AID
            let aid = cmd.data;
            let reserved = names_aid(aid, &AID_ISDR) || names_aid(aid, &AID_ECASD) || self.names_adf(aid);
            if !reserved {
                if let Some(applet) = self.jc_find_applet(aid, self.fs.slot) {
                    return Route::SelectApplet(applet);
                }
            }
        }
        let App::Applet(applet) = app else { return Route::Card };
        if !self.jc_applet_valid(applet) {
            self.uicc.channel_mut(channel).app = App::None; // deleted with its profile
            return Route::Card;
        }
        if cmd.terminates_application() {
            Route::TerminateApplet(applet)
        } else if cmd.ins == Ins::MANAGE_CHANNEL && cmd.cla.is_interindustry() {
            Route::Card
        } else if selects_aid && self.native_select_target(cmd.data) {
            Route::LeaveApplet(applet)
        } else {
            Route::Applet(applet) // everything else goes to the selected applet
        }
    }

    /// SELECT of an applet by its AID: it becomes the channel's (unless it
    /// refuses), with its answer.
    fn select_applet(&mut self, channel: ChannelId, applet: AppletId, cmd: &Command<'_>, omax: usize) -> Answer {
        let number = channel.number();
        if !self.jc_applet_available(applet, number) {
            // selected on another channel / interface; the current one stays
            return Answer::Card(Err(Sw::CONDITIONS_NOT_SATISFIED));
        }
        if let App::Applet(current) = self.uicc.channel(channel).app {
            self.jc_deselect(current);
        }
        self.adf_session_end(channel);
        self.uicc.channel_mut(channel).app = App::Applet(applet);
        let response = self.jc_select(applet, number, cmd.apdu, omax);
        // not selected (select() refused, or selected elsewhere); an applet whose
        // select() accepted stays selected whatever its process() answers
        if matches!(response.sw, Sw::APPLET_SELECT_FAILED | Sw::CONDITIONS_NOT_SATISFIED)
            && !self.jc_selected_on(applet, number)
        {
            let c = self.uicc.channel_mut(channel);
            c.app = App::None;
            c.select_refused = response.sw == Sw::APPLET_SELECT_FAILED;
        }
        Answer::Applet(response)
    }

    /// The termination of the applet's session: the AID must be the applet's.
    fn terminate_applet(&mut self, channel: ChannelId, applet: AppletId, aid: &[u8]) -> CmdResult {
        if !crate::c_compat() {
            if !DF_NAME_LEN.contains(&aid.len()) {
                return Err(Sw::WRONG_LENGTH);
            }
            if !names_aid(aid, &self.jc_applet_aid(applet).unwrap_or_default()) {
                return Err(Sw::FILE_NOT_FOUND);
            }
        }
        self.deselect_applet(channel, applet);
        Ok(Response::ok(Vec::new()))
    }

    /// The applet is no longer the channel's: no application, at the MF.
    fn deselect_applet(&mut self, channel: ChannelId, applet: AppletId) {
        self.jc_deselect(applet);
        let mf = self.mf();
        let c = self.uicc.channel_mut(channel);
        c.app = App::None;
        c.df = mf;
        c.ef = None;
    }

    /// The application session of the channel's ADF ends (TS 102 221 8.5.3):
    /// EVENT_APPLICATION_DESELECT for the toolkit applets.
    pub(super) fn adf_session_end(&mut self, channel: ChannelId) {
        let App::Adf(adf) = self.uicc.channel(channel).app else { return };
        if self.uicc.private.is_some() || self.uicc.interface != Interface::Terminal {
            return;
        }
        if let Some(node) = self.fs.node(adf).copied() {
            self.jc_tk_app_deselect(node.aid());
        }
    }

    /// The card's command: of the native application selected on the
    /// channel, the toolkit's, or a file command.
    fn uicc_command(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let app = self.uicc.channel(channel).app;
        let terminal = self.uicc.interface == Interface::Terminal;
        match cmd.ins {
            Ins::MANAGE_CHANNEL => self.manage_channel(channel, cmd, omax),
            Ins::SELECT => {
                if self.fs.is_empty() && SelectBy::from_p1(cmd.p1) != Some(SelectBy::DfName) {
                    return Err(Sw::MEMORY_PROBLEM); // no file system loaded
                }
                self.select_file(channel, cmd.p1, cmd.p2, cmd.data, omax)
            }
            Ins::STATUS => {
                if terminal && self.uicc.terminal_profile_received && self.uicc.private.is_none() {
                    self.jc_tk_status(); // EVENT_STATUS_COMMAND (proactive polling)
                }
                if app.has_files() {
                    if self.fs.is_empty() {
                        return Err(Sw::MEMORY_PROBLEM);
                    }
                    return self.status(channel, StatusData::from_p2(cmd.p2), omax);
                }
                if cmd.p1 != STATUS_NO_INDICATION && !matches!(app, App::Applet(_)) {
                    return Err(Sw::INS_NOT_SUPPORTED); // GlobalPlatform GET STATUS is not offered
                }
                // a native application has no FCP: its AID for '00' and '01'
                match StatusData::from_p2(cmd.p2) {
                    Some(StatusData::None) => Ok(Response::ok(Vec::new())),
                    Some(StatusData::Fcp | StatusData::Aid) => self.status(channel, Some(StatusData::Aid), omax),
                    None => Err(Sw::INCORRECT_P1P2),
                }
            }
            Ins::GET_DATA if app == App::AraM => self.aram_get_data(channel, cmd.p1, cmd.p2, omax),
            // GlobalPlatform data: a secure channel is needed
            Ins::GET_DATA if matches!(app, App::IsdR | App::Isd) => Err(Sw::SECURITY_NOT_SATISFIED),
            Ins::GET_DATA if app == App::Ecasd => Err(Sw::INCORRECT_P1P2),
            Ins::STORE_DATA if app == App::IsdR => self.store_data(channel, cmd, omax),
            Ins::STORE_DATA => Err(Sw::INS_NOT_SUPPORTED),
            Ins::TERMINAL_CAPABILITY => {
                if terminal {
                    self.jc_tk_terminal_capability(cmd.data);
                }
                Ok(Response::ok(Vec::new()))
            }
            Ins::TERMINAL_PROFILE => {
                if terminal {
                    self.uicc.terminal_profile_received = true;
                    self.stk_terminal_profile(cmd.data);
                }
                Ok(Response::ok(Vec::new()))
            }
            Ins::ENVELOPE => self.envelope(cmd.data, omax),
            Ins::FETCH => self.fetch(omax),
            Ins::TERMINAL_RESPONSE => self.terminal_response(cmd.data),
            Ins::GET_CHALLENGE => {
                let mut challenge = alloc::vec![0; cmd.le.unwrap_or(CHALLENGE_LEN).min(omax)];
                // no random numbers: no challenge ('6F00'), never a predictable one
                crate::crypto::random(&mut challenge).map_err(|_| Sw::UNKNOWN)?;
                Ok(Response::ok(challenge))
            }
            Ins::GET_RESPONSE => Err(Sw::CONDITIONS_NOT_SATISFIED), // outside a T=0 context
            _ => self.file_command(channel, cmd, omax),
        }
    }

    /// ENVELOPE: a menu selection, an SMS-PP data download (RFM), the
    /// toolkit applets' events.
    fn envelope(&mut self, data: &[u8], omax: usize) -> CmdResult {
        if self.uicc.interface == Interface::Terminal && !data.is_empty() {
            if data[0] == Template::MenuSelection as u8 {
                return self.stk_menu_selection(data);
            }
            if let Some(response) = self.jc_tk_envelope(data, omax) {
                return Ok(response);
            }
        }
        self.sms_pp_download(data, omax)
    }

    /// A command on the file system of the profile (no application or an ADF selected).
    fn file_command(&mut self, channel: ChannelId, cmd: &Command<'_>, omax: usize) -> CmdResult {
        let c = self.uicc.channel(channel);
        let (app, df) = (c.app, c.df);
        if !app.has_files() {
            return Err(Sw::INS_NOT_SUPPORTED);
        }
        if self.fs.is_empty() {
            return Err(Sw::MEMORY_PROBLEM);
        }
        match cmd.ins {
            Ins::READ_BINARY => self.binary(channel, false, cmd, omax),
            Ins::UPDATE_BINARY => self.binary(channel, true, cmd, omax),
            Ins::READ_RECORD => self.record(channel, false, cmd, omax),
            Ins::UPDATE_RECORD => self.record(channel, true, cmd, omax),
            Ins::SEARCH_RECORD => self.search_record(channel, cmd, omax),
            Ins::INCREASE => self.increase(channel, cmd, omax),
            Ins::RETRIEVE_DATA => self.retrieve_data(channel, cmd, omax),
            Ins::SET_DATA => self.set_data(channel, cmd),
            Ins::VERIFY_PIN | Ins::CHANGE_PIN | Ins::DISABLE_PIN | Ins::ENABLE_PIN | Ins::UNBLOCK_PIN => {
                let df = match app {
                    App::Adf(adf) => adf,
                    _ => df,
                };
                self.pin_command(df, cmd.ins, cmd.p2, cmd.data)
            }
            Ins::AUTHENTICATE => {
                let App::Adf(adf) = app else { return Err(Sw::CONDITIONS_NOT_SATISFIED) };
                if !crate::c_compat() && !self.application_pin_satisfied(adf) {
                    return Err(Sw::SECURITY_NOT_SATISFIED);
                }
                self.authenticate(adf, cmd.p2, cmd.data, omax)
            }
            Ins::GET_IDENTITY => {
                let App::Adf(adf) = app else { return Err(Sw::INS_NOT_SUPPORTED) };
                if !crate::c_compat() && !self.application_pin_satisfied(adf) {
                    return Err(Sw::SECURITY_NOT_SATISFIED);
                }
                self.get_identity(adf, cmd.p1, cmd.p2, cmd.data.len(), omax)
            }
            Ins::ACTIVATE_FILE | Ins::DEACTIVATE_FILE => self.file_life_cycle(channel, cmd),
            _ => Err(Sw::INS_NOT_SUPPORTED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// review: an INS of an ISO command in a proprietary class is the applet's
    /// own, whose data T=0 receives on demand
    #[test]
    fn applet_commands_without_data() {
        assert!(applet_command_without_data(Cla(0x00), Ins::READ_BINARY));
        assert!(applet_command_without_data(Cla(0x01), Ins::GET_RESPONSE));
        assert!(applet_command_without_data(Cla(0x80), Ins::FETCH));
        for (cla, ins) in [
            (0x80, Ins::READ_BINARY),
            (0x90, Ins::GET_DATA),
            (0x80, Ins::MANAGE_CHANNEL),
            (0x00, Ins::FETCH),
            (0xB0, Ins::STATUS),
        ] {
            assert!(!applet_command_without_data(Cla(cla), ins), "{cla:02X} {ins:?}");
        }
    }
}
