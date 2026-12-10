//! The core's side of the Java Card runtime (the `rjcvm` crate: the
//! rjcvm of the `rjcvm/` submodule when it is checked out, see
//! build.rs).
//!
//! The rest of the core calls the runtime through the `jc_*` / `ram_*` hooks
//! below.  With the runtime built in (`cfg(javacard)`), a hook takes the
//! runtime's state out of the card, runs it with the card as its
//! [`rjcvm::Host`] (implemented here) and puts it back; the toolkit's menu
//! and event changes reported meanwhile are acted on afterwards.  A hook called
//! again from inside such a call (a host function the runtime uses), and every
//! hook without the runtime, answers as the runtime does with no package
//! loaded: no applet is found or selected, the toolkit has no menu entries,
//! events, timers or TARs, SUCI is the USIM's own, a profile's application PE
//! is skipped (or fails the installation when it is mandated), and the
//! commands of a RAM script answer '6D00'.

use alloc::vec::Vec;
use core::fmt;

use crate::apdu::{Ins, Response, Sw};
use crate::rsp::profiles::SlotId;
use crate::tlv::{Tag, Tlv};
#[cfg(javacard)]
use crate::uicc::fs::NodeId;
#[cfg(javacard)]
use crate::uicc::FileChange;
use crate::uicc::FileUpdate;
#[cfg(javacard)]
use crate::uicc::FileViewContext;
use crate::{logw, Euicc};

#[cfg(javacard)]
const _: () = assert!(rjcvm::PRESENT, "crates/euicc and crates/rjcvm disagree about the rjcvm/ submodule");
#[cfg(not(javacard))]
const _: () = assert!(!rjcvm::PRESENT, "crates/euicc and crates/rjcvm disagree about the rjcvm/ submodule");

/// An applet instance of the runtime.
#[cfg(javacard)]
pub(crate) use rjcvm::AppletId;

/// An applet instance of the runtime: there are none without it.
#[cfg(not(javacard))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppletId {}

/// at most this many packages (the runtime's limit; storage keys "jcp<n>", tests)
#[cfg(test)]
pub(crate) const JC_MAX_PKGS: usize = 8;
/// the largest response a toolkit applet posts
pub(crate) const TK_BUF: usize = 255;

/// The terminal did not send the command data a [`DataFetch`] asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotReceived;

/// T=0 lazy receive: receives the current command's data on demand (procedure
/// byte + Lc bytes).  Only an applet asks for it.
pub(crate) type DataFetch = fn(&mut Euicc, &mut [u8]) -> Result<(), NotReceived>;

// The PE-Application of a profile package (SIMalliance / TCA eUICC Profile
// Package: Interoperable Format Technical Specification, 8.7)
/// PE-Application
#[cfg(javacard)]
const TAG_PE_APPLICATION: Tag = Tag(0xA8);
/// its PEHeader, and in it `mandated`
const TAG_PE_HEADER: Tag = Tag(0xA0);
const TAG_MANDATED: Tag = Tag(0x80);
/// loadBlock { loadPackageAID, ..., loadBlockObject }
#[cfg(javacard)]
const TAG_LOAD_BLOCK: Tag = Tag(0xA1);
#[cfg(javacard)]
const TAG_AID: Tag = Tag(0x4F);
#[cfg(javacard)]
const TAG_LOAD_BLOCK_OBJECT: Tag = Tag(0xC4);
/// instanceList { instance { 4F package, 4F class, 4F instance, [4F extradite
/// SD], 82 privileges, [83 lifeCycleState], C9 parameters,
/// [EA applicationParameters] } }
#[cfg(javacard)]
const TAG_INSTANCE_LIST: Tag = Tag(0xA2);
#[cfg(javacard)]
const TAG_LIFE_CYCLE_STATE: Tag = Tag(0x83);
#[cfg(javacard)]
const TAG_APP_PARAMETERS: Tag = Tag(0xC9);
#[cfg(javacard)]
const TAG_SYSTEM_PARAMETERS: Tag = Tag(0xEA);
/// the AIDs of an instance (package, class, instance, extradition SD)
#[cfg(javacard)]
const INSTANCE_AIDS: usize = 4;
/// the bytes of an AID, at most
#[cfg(javacard)]
const AID_MAX: usize = 16;
/// the default life cycle state of an instance: SELECTABLE
#[cfg(javacard)]
const LCS_SELECTABLE: u8 = 0x07;

/// The application PEs of a profile package being installed, PE by PE (a
/// package skipped for an unsupported API skips its instances).
#[derive(Clone, Default, Debug)]
pub(crate) struct ProfileApps {
    installed: usize,
    /// the AIDs of the packages skipped: not loaded, so not bounded by the
    /// runtime's package capacity (a profile may carry many optional ones)
    #[cfg(javacard)]
    skipped: Vec<Vec<u8>>,
}

impl ProfileApps {
    /// the applet instances installed so far
    pub(crate) fn installed(&self) -> usize {
        self.installed
    }

    /// the AIDs of the packages skipped (an API the runtime does not provide)
    #[cfg(javacard)]
    pub(crate) fn skipped(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.skipped.iter().map(Vec::as_slice)
    }

    /// remember a skipped package for the PEs after this one (without memory
    /// for it, its instances fail later as of an unknown package)
    #[cfg(javacard)]
    fn skip(&mut self, aid: &[u8]) {
        if aid.len() > AID_MAX || self.is_skipped(aid) {
            return;
        }
        if self.skipped.try_reserve(1).is_err() {
            logw!("SAIP: no memory to remember a skipped package");
            return;
        }
        self.skipped.push(aid.to_vec());
    }

    /// a later PE loaded the package: its instances are no longer skipped
    #[cfg(javacard)]
    fn unskip(&mut self, aid: &[u8]) {
        self.skipped.retain(|s| s != aid);
    }

    /// the package was skipped
    #[cfg(javacard)]
    fn is_skipped(&self, aid: &[u8]) -> bool {
        self.skipped().any(|s| s == aid)
    }
}

/// Why an application PE of a profile package was not installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileAppError {
    /// a load block without loadPackageAID
    #[cfg(javacard)]
    NoPackageAid,
    /// the load block's package was not loaded
    #[cfg(javacard)]
    LoadRejected,
    /// no PEHeader, an instance names fewer than three AIDs or has a
    /// malformed lifeCycleState, or the elements do not parse
    #[cfg(javacard)]
    Malformed,
    /// an instance of a package that is not loaded
    #[cfg(javacard)]
    UnknownPackage,
    /// the instance was not installed
    #[cfg(javacard)]
    InstallFailed,
    /// the runtime is busy (called from inside it)
    #[cfg(javacard)]
    Busy,
    /// the element is mandated and this build has no Java Card runtime
    #[cfg(not(javacard))]
    NoRuntime,
}

impl fmt::Display for ProfileAppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            #[cfg(javacard)]
            ProfileAppError::NoPackageAid => "load block without loadPackageAID",
            #[cfg(javacard)]
            ProfileAppError::LoadRejected => "load block rejected",
            #[cfg(javacard)]
            ProfileAppError::Malformed => "malformed PE-Application",
            #[cfg(javacard)]
            ProfileAppError::UnknownPackage => "instance of an unknown package",
            #[cfg(javacard)]
            ProfileAppError::InstallFailed => "applet installation failed",
            #[cfg(javacard)]
            ProfileAppError::Busy => "the Java Card runtime is busy",
            #[cfg(not(javacard))]
            ProfileAppError::NoRuntime => "no Java Card runtime",
        })
    }
}

/// The runtime's state could not be stored: it stays dirty (saved again with
/// the next change).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotStored;

/// AIDs an applet may not take: they would shadow the ISD-R / ECASD
#[cfg(javacard)]
const RESERVED_AID: [[u8; 16]; 2] = [crate::uicc::AID_ISDR, crate::uicc::AID_ECASD];

/// a toolkit applet's menu entry
pub(crate) struct MenuItem {
    pub(crate) id: u8,
    pub(crate) text: Vec<u8>,
    pub(crate) next_action: u8,
    pub(crate) help: bool,
}

/// The toolkit changes a call into the runtime reported (acted on after it).
#[cfg(javacard)]
#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    menu: bool,
    sys: bool,
}

/// The runtime's state in the card (none while a call into the runtime runs),
/// and the toolkit changes it reported during that call.
#[cfg(javacard)]
pub(crate) struct Slot {
    st: Option<alloc::boxed::Box<rjcvm::State>>,
    pending: Pending,
}

#[cfg(javacard)]
impl Default for Slot {
    fn default() -> Self {
        Slot { st: Some(alloc::boxed::Box::default()), pending: Pending::default() }
    }
}

/// does a RAM script C-APDU have command data (P3 = Lc)? (INSTALL, LOAD,
/// DELETE, GET STATUS, SET STATUS: GlobalPlatform 11.1.2)
pub(crate) fn ram_has_data(hdr: &[u8]) -> bool {
    // DELETE shares 'E4' with DELETE FILE, GET STATUS 'F2' with STATUS
    hdr.get(1).is_some_and(|&ins| {
        matches!(Ins(ins), Ins::INSTALL | Ins::LOAD | Ins::DELETE_FILE | Ins::STATUS | Ins::SET_STATUS)
    })
}

/// the PEHeader of a PE (A0 { 80 mandated NULL, 81 id }), its first element
fn pe_header<'a>(pe: &Tlv<'a>) -> Option<Tlv<'a>> {
    pe.children().next().filter(|h| h.tag == TAG_PE_HEADER)
}

/// PEHeader.mandated, as saip.rs reads it
fn mandated(pe: &Tlv<'_>) -> bool {
    pe_header(pe).is_some_and(|h| h.find(TAG_MANDATED).is_some())
}

/// the runtime's response as the core's
#[cfg(javacard)]
fn response(r: rjcvm::Response) -> Response {
    Response { data: r.data, sw: Sw(r.sw.0) }
}

/// The hooks: `|rt| expr` on the runtime with the card as its host, else
/// `$default` (no runtime, or called from inside the runtime).
macro_rules! hooks {
    ($( $(#[$m:meta])* fn $name:ident(&mut self $(, $a:ident: $t:ty)*) $(-> $r:ty)? { |$rt:ident| $call:expr } else $default:block )*) => { $(
        $(#[$m])*
        #[allow(unused_variables)]
        pub(crate) fn $name(&mut self $(, $a: $t)*) $(-> $r)? {
            #[cfg(javacard)]
            if let Some(r) = self.with_jc(|$rt| $call) {
                return r;
            }
            $default
        }
    )* };
}

impl Euicc {
    hooks! {
        /// restore the runtime's stored state (start-up, factory reset)
        fn jc_load_state(&mut self) { |rt| rt.load_state() } else {}
        /// store the runtime's state
        fn jc_save_state(&mut self) -> Result<(), NotStored> { |rt| rt.save_state().map_err(|_| NotStored) } else { Ok(()) }
        /// the packages and applets of a profile slot (it is deleted)
        fn jc_delete_slot(&mut self, slot: Option<SlotId>) { |rt| rt.delete_slot(runtime_slot(slot)) } else {}
        /// "power on" of a host interface
        fn jc_host_reset(&mut self, terminal_active: bool) { |rt| rt.host_reset(terminal_active) } else {}
        /// card reset of the terminal's interface
        fn jc_card_reset(&mut self) { |rt| rt.card_reset() } else {}
        fn jc_access_card_reset(&mut self) { |rt| rt.file_views().card_reset() } else {}
        fn jc_access_erase(&mut self) { |rt| rt.file_views().erase() } else {}
        /// another file system is presented
        fn jc_access_reset(&mut self) { |rt| rt.file_views().file_system_changed() } else {}
        /// the selectable applet SELECT by this AID reaches in the presented
        /// profile `slot`
        fn jc_find_applet(&mut self, aid: &[u8], slot: Option<SlotId>) -> Option<AppletId> {
            |rt| rt.state().find_applet(aid, runtime_slot(slot))
        } else {
            None
        }
        fn jc_applet_valid(&mut self, applet: AppletId) -> bool { |rt| rt.state().is_installed(applet) } else { false }
        /// the applet may be selected on this channel (it is not selected elsewhere)
        fn jc_applet_available(&mut self, applet: AppletId, channel: u8) -> bool {
            |rt| rt.can_select(applet, channel)
        } else {
            false
        }
        fn jc_selected_on(&mut self, applet: AppletId, channel: u8) -> bool {
            |rt| rt.is_selected_on(applet, channel)
        } else {
            false
        }
        /// SELECT of the applet: its response (at most `omax` bytes)
        fn jc_select(&mut self, applet: AppletId, channel: u8, apdu: &[u8], omax: usize) -> Response {
            |rt| response(rt.select(applet, channel, apdu, omax))
        } else {
            Response::status(Sw::FILE_NOT_FOUND)
        }
        /// a command to the applet selected on the channel: its response
        fn jc_process(&mut self, applet: AppletId, channel: u8, apdu: &[u8], omax: usize) -> Response {
            |rt| response(rt.process(applet, channel, apdu, omax))
        } else {
            Response::status(Sw::FILE_NOT_FOUND)
        }
        fn jc_deselect(&mut self, applet: AppletId) { |rt| rt.deselect(applet) } else {}
        fn jc_release(&mut self, applet: AppletId) { |rt| rt.release(applet) } else {}
        /// the SUCI of the calculator applet registered for this USIM (at most
        /// `omax` bytes): None if there is none (the USIM's own); Err: the
        /// status word GET IDENTITY answers when the applet gives none
        fn jc_suci_get(&mut self, usim_aid: &[u8], omax: usize) -> Result<Option<Vec<u8>>, Sw> {
            |rt| rt.suci(usim_aid, omax).map_err(|e| match e {
                rjcvm::SuciError::Busy => Sw::CONDITIONS_NOT_SATISFIED,
                rjcvm::SuciError::Invalid => Sw::UNKNOWN,
            })
        } else {
            Ok(None)
        }
        fn jc_tk_erase(&mut self) { |rt| rt.toolkit().erase() } else {}
        fn jc_tk_reset(&mut self) { |rt| rt.toolkit().reset() } else {}
        fn jc_tk_card_session(&mut self) { |rt| rt.toolkit().card_session() } else {}
        fn jc_tk_first_command(&mut self) { |rt| rt.toolkit().first_command() } else {}
        fn jc_tk_status(&mut self) { |rt| rt.toolkit().status_command() } else {}
        fn jc_tk_profile_download(&mut self) { |rt| rt.toolkit().profile_download() } else {}
        fn jc_tk_remote_done(&mut self) { |rt| rt.toolkit().remote_update_done() } else {}
        fn jc_tk_handler_available(&mut self) { |rt| rt.toolkit().handler_available() } else {}
        fn jc_tk_app_deselect(&mut self, aid: &[u8]) { |rt| rt.toolkit().application_deselected(aid) } else {}
        fn jc_tk_terminal_capability(&mut self, d: &[u8]) { |rt| rt.toolkit().terminal_capability(d) } else {}
        /// a command updated a file (by an RFM script if `remote`)
        fn jc_tk_file_updated(&mut self, update: &FileUpdate, remote: bool) {
            |rt| {
                let (offset, length, tag, value_len, deleted) = match &update.change {
                    FileChange::Range { offset, length } => (*offset, *length, &[][..], 0, false),
                    FileChange::DataObject { tag, value_len, deleted } => (0, 0, tag.as_bytes(), *value_len, *deleted),
                };
                let update = rjcvm::FileUpdate { node: update.node.index(), remote, offset, length, tag, value_len, deleted };
                rt.toolkit().file_updated(&update);
            }
        } else {}
        /// a toolkit applet's session is going on
        fn jc_tk_session(&mut self) -> bool { |rt| rt.toolkit().session_active() } else { false }
        /// the event list values the toolkit applets registered
        fn jc_tk_event_list(&mut self) -> Vec<u8> { |rt| rt.toolkit().event_list() } else { Vec::new() }
        fn jc_tk_poll_interval(&mut self) -> u16 { |rt| rt.toolkit().poll_interval() } else { 0 }
        fn jc_tk_menu_count(&mut self) -> usize { |rt| rt.toolkit().menu_count() } else { 0 }
        /// the k-th visible toolkit menu entry
        fn jc_tk_menu_get(&mut self, k: usize) -> Option<MenuItem> {
            |rt| rt.toolkit().menu_item(k).map(|m| MenuItem { id: m.id, text: m.text.to_vec(), next_action: m.next_action, help: m.help })
        } else {
            None
        }
        /// MENU SELECTION of a toolkit applet's entry
        fn jc_tk_menu_selection(&mut self, id: u8, help: bool) { |rt| { rt.toolkit().menu_selection(id, help); } } else {}
        /// TERMINAL RESPONSE: true if it was the response to an applet's
        /// command (the applet resumed); else the card's own
        fn jc_tk_terminal_response(&mut self, d: &[u8]) -> bool {
            |rt| rt.toolkit().terminal_response(d).is_some()
        } else {
            false
        }
        /// ENVELOPE for the toolkit applets: their response; None if it is not theirs
        fn jc_tk_envelope(&mut self, d: &[u8], omax: usize) -> Option<Response> {
            |rt| rt.toolkit().envelope(d, omax).map(response)
        } else {
            None
        }
        /// the toolkit applet registered to formatted SMS-PP with this TAR, and
        /// its minimum security level
        fn jc_tk_sms_tar(&mut self, tar: &[u8; 3]) -> Option<(AppletId, u8)> { |rt| rt.toolkit().sms_tar(tar) } else { None }
        /// a formatted SMS-PP for the applet: the response data it posted (at
        /// most `omax` bytes), '6200' if it posted a failure (RP-ERROR)
        fn jc_tk_formatted_sms(&mut self, applet: AppletId, env: &[u8], data_offset: usize, data_len: usize, omax: usize) -> Response {
            |rt| {
                let p = rt.toolkit().formatted_sms(applet, env, data_offset, data_len, omax);
                Response { data: p.data, sw: if p.success { Sw::OK } else { Sw::WARNING } }
            }
        } else {
            Response::ok(Vec::new())
        }
        /// an unformatted SMS-PP for the toolkit applets: their response; None
        /// if no applet is registered (acknowledged)
        fn jc_tk_unformatted_sms(&mut self, env: &[u8], omax: usize) -> Option<Response> {
            |rt| rt.toolkit().unformatted_sms(env, omax).map(response)
        } else {
            None
        }
    }

    /// a load sequence belongs to the profile it started in
    pub(crate) fn ram_reset(&mut self) {
        #[cfg(javacard)]
        let _ = self.with_jc(|rt| rt.gp_reset());
    }

    /// one command of a RAM script (TAR '000000'): card content management;
    /// its response
    pub(crate) fn ram_exec(&mut self, command: &[u8]) -> Response {
        #[cfg(javacard)]
        if let Some(r) = self.with_jc(|rt| rt.gp_command(command)) {
            return match r {
                Ok(r) => response(r),
                Err(sw) => Response::status(Sw(sw.0)),
            };
        }
        let _ = command;
        Response::status(Sw::INS_NOT_SUPPORTED)
    }

    /// an application PE (SAIP, tag A8) of a profile package being installed
    /// into slot (`apps`: new at the start of the package)
    pub(crate) fn jc_install_profile_app(
        &mut self,
        apps: &mut ProfileApps,
        pe: &Tlv<'_>,
        slot: SlotId,
    ) -> Result<(), ProfileAppError> {
        #[cfg(javacard)]
        {
            self.with_jc(|rt| apps.install(rt, pe, slot)).unwrap_or(Err(ProfileAppError::Busy))
        }
        #[cfg(not(javacard))]
        {
            let _ = (apps, slot);
            if mandated(pe) {
                logw!("SAIP: mandated application PE: this build has no Java Card runtime");
                return Err(ProfileAppError::NoRuntime);
            }
            logw!("SAIP: application PE skipped: this build has no Java Card runtime");
            Ok(())
        }
    }

    /// the SAIP PE-Application elements of a profile package (tests)
    #[cfg(all(test, javacard))]
    pub(crate) fn jc_install_profile_apps(&mut self, upp: &[u8], slot: SlotId) -> Result<(), ProfileAppError> {
        let mut o = 0usize;
        let mut apps = ProfileApps::default();
        while o < upp.len() {
            let pe = Tlv::parse(&upp[o..]).ok_or(ProfileAppError::Malformed)?;
            o += pe.raw.len();
            self.jc_install_profile_app(&mut apps, &pe, slot)?;
        }
        Ok(())
    }

    /// the AID of an installed applet (None also while the runtime is busy)
    pub(crate) fn jc_applet_aid(&self, applet: AppletId) -> Option<Vec<u8>> {
        #[cfg(javacard)]
        {
            self.jc.st.as_ref()?.applet_aid(applet).map(<[u8]>::to_vec)
        }
        #[cfg(not(javacard))]
        match applet {}
    }

    /// run `f` on the runtime, with the card as its host (tests, tools); None
    /// without the runtime or from inside a call into it
    #[cfg(javacard)]
    pub(crate) fn with_jc<R>(&mut self, f: impl FnOnce(&mut rjcvm::Rt<'_>) -> R) -> Option<R> {
        let mut st = self.jc.st.take()?;
        let r = f(&mut rjcvm::Rt::new(&mut st, self));
        self.jc.st = Some(st);
        self.jc_after();
        Some(r)
    }

    /// the runtime's state (tests): None without the runtime or during a call into it
    #[cfg(all(test, javacard))]
    pub(crate) fn jc_state(&mut self) -> Option<&mut rjcvm::State> {
        self.jc.st.as_deref_mut()
    }

    /// after a call into the runtime: the menu / event changes it reported
    #[cfg(javacard)]
    fn jc_after(&mut self) {
        let p = core::mem::take(&mut self.jc.pending);
        if p.menu {
            self.stk_menu_changed();
        }
        if p.sys {
            self.stk_sys_changed();
        }
    }
}

#[cfg(javacard)]
impl ProfileApps {
    /// SAIP PE-Application (tag A8): A0 header, A1 loadBlock {4F loadPackageAID,
    /// ..., C4 loadBlockObject}, A2 instanceList: the load file and the
    /// instances, through the runtime's card content management (GlobalPlatform
    /// INSTALL)
    fn install(&mut self, rt: &mut rjcvm::Rt<'_>, pe: &Tlv<'_>, slot: SlotId) -> Result<(), ProfileAppError> {
        if pe.tag != TAG_PE_APPLICATION {
            return Ok(());
        }
        let owner = runtime_slot(Some(slot));
        // PE-Application { app-Header PEHeader, ... }: the header is not optional
        if pe_header(pe).is_none() {
            logw!("SAIP: PE-Application without PEHeader");
            return Err(ProfileAppError::Malformed);
        }
        // PEHeader.mandated: the profile is not usable without this element
        let mandated = mandated(pe);
        // the package of this PE skipped (its instances are not installed)
        let mut skipped: Option<&[u8]> = None;
        if let Some(lb) = pe.find(TAG_LOAD_BLOCK) {
            // loadPackageAID names the package the load block carries; it is mandatory,
            // and the package loaded must be the one it names
            let named = lb.find(TAG_AID).map(|t| t.val);
            let lr = match (lb.find(TAG_LOAD_BLOCK_OBJECT), named) {
                (Some(_), None) => {
                    logw!("SAIP: PE-Application without loadPackageAID");
                    return Err(ProfileAppError::NoPackageAid);
                }
                (Some(lbo), Some(aid)) => rt.load_announced_package(lbo.val, owner, aid).map(|_| ()),
                (None, _) => Err(rjcvm::LoadError::InvalidLoadFile),
            };
            match (lr, named) {
                (Err(rjcvm::LoadError::UnknownImport), Some(aid)) if !mandated && aid.len() <= AID_MAX => {
                    // e.g. a SIM Toolkit applet: the profile is installed without it
                    logw!("SAIP: applet package skipped (unsupported API)");
                    self.skip(aid);
                    skipped = Some(aid); // nor its instances below
                }
                (Err(_), _) => {
                    logw!("SAIP: PE-Application load block rejected");
                    return Err(ProfileAppError::LoadRejected);
                }
                (Ok(()), Some(aid)) => self.unskip(aid),
                (Ok(()), None) => {}
            }
        }
        let Some(il) = pe.find(TAG_INSTANCE_LIST) else { return Ok(()) };
        for inst in il.children() {
            let mut aids: [&[u8]; INSTANCE_AIDS] = [&[]; INSTANCE_AIDS];
            let mut na = 0;
            let mut params: &[u8] = &[];
            let mut app_params: Option<Tlv<'_>> = None;
            let mut lcs = LCS_SELECTABLE;
            for f in inst.children() {
                match f.tag {
                    TAG_AID if na < INSTANCE_AIDS => {
                        aids[na] = f.val;
                        na += 1;
                    }
                    // lifeCycleState OCTET STRING (SIZE(1))
                    TAG_LIFE_CYCLE_STATE => match *f.val {
                        [state] => lcs = state,
                        _ => return Err(ProfileAppError::Malformed),
                    },
                    TAG_APP_PARAMETERS => params = f.val,
                    // applicationParameters: [0] UICC toolkit, [1] UICC access parameters
                    TAG_SYSTEM_PARAMETERS => app_params = Some(f),
                    _ => {}
                }
            }
            if na < 3 {
                return Err(ProfileAppError::Malformed);
            }
            if skipped == Some(aids[0]) || self.is_skipped(aids[0]) {
                if mandated {
                    // a mandated instance of a package an optional PE skipped
                    logw!("SAIP: mandated application instance of a skipped package");
                    return Err(ProfileAppError::UnknownPackage);
                }
                continue;
            }
            let Some(pkg) = rt.state().find_package(aids[0], owner) else {
                logw!("SAIP: application instance of an unknown package");
                return Err(ProfileAppError::UnknownPackage);
            };
            // the install parameters of INSTALL [for install]: C9 and the EA template
            let mut b = crate::tlv::TlvBuilder::new(params.len() + 512);
            b.put(TAG_APP_PARAMETERS, params);
            if let Some(ea) = &app_params {
                b.put_raw(ea.raw);
            }
            let installed = b
                .finish()
                .is_ok_and(|p| rt.install_with_parameters(pkg, aids[1], aids[2], &p, rjcvm::LifeCycle(lcs)).is_ok());
            if !installed {
                logw!("SAIP: applet installation failed");
                return Err(ProfileAppError::InstallFailed);
            }
            self.installed += 1;
        }
        Ok(())
    }
}

/// The runtime's slot of a profile's.
#[cfg(javacard)]
fn runtime_slot(slot: Option<SlotId>) -> Option<rjcvm::SlotId> {
    slot.and_then(|s| rjcvm::SlotId::new(u8::from(s)))
}

/// [`rjcvm::FileCtx::app`] of a context in an ADF (0: the UICC's files), the
/// value of the recorded toolkit vectors (testdata/jctk).
#[cfg(javacard)]
const FILE_CTX_APP_ADF: i16 = 3;

/// A node of a [`rjcvm::FileCtx`] (-1: none).
#[cfg(javacard)]
fn file_ctx_node(index: i16) -> Option<NodeId> {
    u16::try_from(index).ok().map(NodeId::from_index)
}

/// The index of a node in a [`rjcvm::FileCtx`] (-1: none).
#[cfg(javacard)]
fn file_ctx_index(node: Option<NodeId>) -> i16 {
    node.and_then(|n| i16::try_from(n.index()).ok()).unwrap_or(-1)
}

#[cfg(javacard)]
fn file_ctx_to(x: &rjcvm::FileCtx) -> FileViewContext {
    FileViewContext {
        adf: file_ctx_node(x.adf).filter(|_| x.app != 0),
        df: NodeId::from_index(x.cur_df),
        ef: file_ctx_node(x.cur_ef),
        record: u16::try_from(x.cur_rec).ok().filter(|&r| r != 0),
    }
}

#[cfg(javacard)]
fn file_ctx_from(u: &FileViewContext) -> rjcvm::FileCtx {
    rjcvm::FileCtx {
        app: if u.adf.is_some() { FILE_CTX_APP_ADF } else { 0 },
        adf: file_ctx_index(u.adf),
        cur_df: file_ctx_index(Some(u.df)),
        cur_ef: file_ctx_index(u.ef),
        cur_rec: u.record.and_then(|r| i16::try_from(r).ok()).unwrap_or(0),
    }
}

/// The card as the runtime's host.
#[cfg(javacard)]
impl rjcvm::Host for Euicc {
    fn storage_get(&mut self, key: &str) -> Option<Vec<u8>> {
        crate::platform::storage_get(key)
    }
    fn storage_write(&mut self, key: &str, data: &[u8]) -> Result<(), rjcvm::StorageError> {
        crate::platform::plat().storage_write(key, data).map_err(|_| rjcvm::StorageError)
    }
    fn storage_erase(&mut self, key: &str) {
        let _ = crate::platform::plat().storage_erase(key);
    }
    fn random(&mut self, buf: &mut [u8]) -> Result<(), rjcvm::RandomError> {
        crate::crypto::random(buf).map_err(|_| rjcvm::RandomError)
    }
    fn compat(&self) -> bool {
        crate::c_compat()
    }
    fn aid_reserved(&self, aid: &[u8]) -> bool {
        RESERVED_AID.iter().any(|r| r.starts_with(aid))
    }
    fn interface(&self) -> rjcvm::Interface {
        rjcvm::Interface(self.command_interface() as u8)
    }
    fn data_fetch_available(&self) -> bool {
        self.uicc.data_fetch.is_some()
    }
    fn data_fetch(&mut self, len: usize) -> Option<Vec<u8>> {
        let f = self.uicc.data_fetch?;
        let mut buf = alloc::vec![0u8; len];
        f(self, &mut buf).ok().map(|()| buf)
    }
    fn slot(&self) -> Option<rjcvm::SlotId> {
        runtime_slot(self.fs.slot)
    }
    fn enabled_slot(&self) -> Option<rjcvm::SlotId> {
        self.profiles.enabled().and_then(|s| rjcvm::SlotId::new(u8::from(s)))
    }
    fn slot_exists(&self, slot: rjcvm::SlotId) -> bool {
        crate::rsp::profiles::SlotId::new(usize::from(slot.get()))
            .is_some_and(|s| self.profiles.installed_profile(s).is_some())
    }
    fn fs_count(&self) -> usize {
        self.fs.len()
    }
    fn fs_node(&self, node: usize) -> Option<rjcvm::FileNode> {
        let n = self.fs.nodes.get(node)?;
        Some(rjcvm::FileNode {
            typ: rjcvm::FileType::from_u8(n.typ as u8).unwrap_or_default(),
            fid: n.fid,
            parent: n.parent.map(u16::from),
            rec_len: n.record_len,
            nb_rec: n.record_count,
            aid: n.aid,
            aid_len: n.aid_len,
        })
    }
    fn fs_find_adf(&self, aid: &[u8]) -> Option<usize> {
        self.fs.find_adf(aid).map(|n| n.index())
    }
    fn fs_df_target(&self, df: usize) -> usize {
        u16::try_from(df).map_or(df, |d| self.fs.df_target(crate::uicc::fs::NodeId::from_index(d)).index())
    }
    fn file_ctx_init(&self, adf: Option<usize>) -> rjcvm::FileCtx {
        file_ctx_from(&self.file_view_context(adf.map(NodeId::from_index)))
    }
    fn file_ctx_exec(&mut self, ctx: &mut rjcvm::FileCtx, command: &[u8]) -> rjcvm::Response {
        /// the response APDU of a file command: 256 bytes of data and the status word
        const RAPDU_MAX: usize = 258;
        let mut u = file_ctx_to(ctx);
        let r = self.file_view_command(&mut u, command, RAPDU_MAX);
        #[cfg(test)]
        {
            // the FileView commands against the C core's recorded ones (toolkit tests)
            let (adp, add) = test_support::ACCESS.with(|c| c.get());
            crate::javacard::tests::toolkit::sim::check_exec(
                ctx,
                adp,
                &add,
                command,
                &r.to_bytes(),
                &file_ctx_from(&u),
            );
        }
        *ctx = file_ctx_from(&u);
        rjcvm::Response { data: r.data, sw: rjcvm::Sw(r.sw.0) }
    }
    fn file_ctx_select_sfi(&self, ctx: &mut rjcvm::FileCtx, sfi: u8) -> Result<(), rjcvm::Sw> {
        let mut u = file_ctx_to(ctx);
        let r = self.file_view_select_sfi(&mut u, sfi);
        #[cfg(test)]
        crate::javacard::tests::toolkit::sim::check_sfi(ctx, sfi, r.err().unwrap_or(Sw::OK).0, &file_ctx_from(&u));
        *ctx = file_ctx_from(&u);
        r.map_err(|sw| rjcvm::Sw(sw.0))
    }
    fn access_begin(&mut self, adp: u8, add: &[u8; 3]) {
        #[cfg(test)]
        test_support::ACCESS.with(|c| c.set((adp, *add)));
        self.access.begin_rfm(adp, add);
    }
    fn access_end(&mut self) {
        self.access.end_rfm();
    }
    fn terminal_profile_received(&self) -> bool {
        Euicc::terminal_profile_received(self)
    }
    fn terminal_profile(&self) -> Vec<u8> {
        self.stk_terminal_profile_data()
    }
    fn proactive_pending(&self) -> bool {
        Euicc::proactive_pending(self)
    }
    fn proactive_set(&mut self, cmd: &[u8]) -> Result<(), rjcvm::ProactiveBusy> {
        self.set_proactive_command(cmd).map_err(|_| rjcvm::ProactiveBusy)
    }
    fn stk_session(&self) -> bool {
        Euicc::stk_session(self)
    }
    fn stk_command_number(&mut self) -> u8 {
        Euicc::stk_command_number(self)
    }
    fn menu_changed(&mut self) {
        self.jc.pending.menu = true;
    }
    fn sys_changed(&mut self) {
        self.jc.pending.sys = true;
    }
}

/// the runtime's log lines into the core's log
#[cfg(javacard)]
pub(crate) fn log_to_core(level: rjcvm::Level, args: core::fmt::Arguments<'_>) {
    use crate::platform::Level as L;
    let l = match level {
        rjcvm::Level::Error => L::Error,
        rjcvm::Level::Warn => L::Warn,
        rjcvm::Level::Info => L::Info,
        rjcvm::Level::Debug => L::Debug,
    };
    crate::platform::log(l, args);
}

#[cfg(test)]
pub(crate) mod test_support {
    /// the storage keys of the runtime ("jcs", "jcp<n>", "jtk", "jac"), shared with its tests
    pub(crate) static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(javacard)]
    std::thread_local! {
        /// the access rights of the FileView command running (for the toolkit tests' check)
        pub(crate) static ACCESS: core::cell::Cell<(u8, [u8; 3])> = const { core::cell::Cell::new((0, [0; 3])) };
    }

    /// the result of a load as the recorded vectors show it: the package
    /// index, -2 for an API the runtime does not provide, -1 otherwise
    #[cfg(javacard)]
    pub(crate) fn load_code(r: Result<rjcvm::PackageId, rjcvm::LoadError>) -> i32 {
        match r {
            Ok(p) => p.index() as i32,
            Err(rjcvm::LoadError::UnknownImport) => -2,
            Err(_) => -1,
        }
    }

    /// the result of an installation as the recorded vectors show it: 0, -2
    /// for an AID taken in the slot, -1 otherwise
    #[cfg(javacard)]
    pub(crate) fn install_code<T>(r: Result<T, rjcvm::InstallError>) -> i32 {
        match r {
            Ok(_) => 0,
            Err(rjcvm::InstallError::AidTaken) => -2,
            Err(_) => -1,
        }
    }
}

/// the runtime's tests with this card as its host (vectors in testdata/jc, jctk)
#[cfg(all(test, javacard))]
mod tests;
