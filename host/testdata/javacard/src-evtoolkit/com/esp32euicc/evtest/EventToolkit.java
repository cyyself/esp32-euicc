package com.esp32euicc.evtest;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.system.HandlerBuilder;
import uicc.system.TerminalCapabilityHandler;
import uicc.toolkit.BERTLVEditHandler;
import uicc.toolkit.EditHandler;
import uicc.system.UICCPlatform;
import uicc.toolkit.BERTLVViewHandler;
import uicc.toolkit.EnvelopeHandler;
import uicc.toolkit.EnvelopeHandlerSystem;
import uicc.toolkit.EnvelopeResponseHandler;
import uicc.toolkit.EnvelopeResponseHandlerSystem;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveHandlerSystem;
import uicc.toolkit.ProactiveResponseHandler;
import uicc.toolkit.ProactiveResponseHandlerSystem;
import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;

/**
 * Test toolkit applet for the events of the eUICC's CAT runtime (ETSI TS 102 241 6.2):
 *
 *   LOCATION_STATUS     DISPLAY TEXT "Location", keeps the location status byte
 *   USER_ACTIVITY       counted, then cleared (the event list shrinks)
 *   STATUS_COMMAND      requestPollInterval(30); the 2nd STATUS starts its timer
 *                       (TIMER MANAGEMENT), the 3rd opens a channel (OPEN CHANNEL),
 *                       the 4th stops polling (POLL_NO_DURATION)
 *   TIMER_EXPIRATION    DISPLAY TEXT "Timer"
 *   CALL_CONTROL        address starting "11": not allowed; else allowed with the
 *                       address replaced by "1234" (EnvelopeResponseHandler)
 *   UNRECOGNIZED        response TLV with the envelope tag, then DISPLAY TEXT
 *   FIRST_COMMAND_AFTER_ATR, TERMINAL_CAPABILITY, channel events: counted
 *   EXTERNAL_FILE_UPDATE   EF.LOCI of the USIM (registerFileEvent): position, length, file list
 *   REMOTE_FILE_UPDATE     EF.SPN of the USIM (updated by RFM)
 *   PROACTIVE_HANDLER_AVAILABLE  registered after the location DISPLAY TEXT: DISPLAY TEXT "Avail"
 *   APPLICATION_DESELECT   counted, the AID checked, no ProactiveHandler
 *
 * process(): CLA 80 INS 01 returns the state for the test (see below).
 */
public class EventToolkit extends Applet implements ToolkitInterface, ToolkitConstants {
    private static final byte[] LOCATION = {'L', 'o', 'c', 'a', 't', 'i', 'o', 'n'};
    private static final byte[] TIMER = {'T', 'i', 'm', 'e', 'r'};
    private static final byte[] UNREC = {'U', 'n', 'r', 'e', 'c'};
    private static final byte[] AVAIL = {'A', 'v', 'a', 'i', 'l'};
    static final byte G_DESELECT_AID = 0x20;  /* the deselected application's AID is there */
    static final byte G_DESELECT_NO_PRO = 0x40; /* no ProactiveHandler at APPLICATION_DESELECT */
    static final byte G_TERMCAP = (byte) 0x80;  /* TerminalCapabilityHandler (A9, the 83 TLV), volatile array */
    private static final byte[] NUMBER = {(byte) 0x81, 0x21, 0x43};
    private static final byte[] TEN_SECONDS = {0x00, 0x00, 0x10}; /* hh mm ss, BCD swapped */
    private static final byte[] LOCI = {0x01, 0x3F, 0x00, 0x7F, (byte) 0xFF, 0x6F, 0x7E}; /* File List value */
    private static final byte[] SPN = {0x01, 0x3F, 0x00, 0x7F, (byte) 0xFF, 0x6F, 0x46};
    private static final byte[] USIM = {(byte) 0xA0, 0x00, 0x00, 0x00, (byte) 0x87, 0x10, 0x02};
    static final byte G_LOCI_LIST = 0x01; /* the File List names EF.LOCI */
    static final byte G_AID = 0x02;       /* the AID of the ADF is there */
    static final byte G_TAG_D8 = 0x04;    /* getTag(): intra-UICC */
    static final byte G_SPN_LIST = 0x08;  /* the remote update's File List names EF.SPN */
    static final byte G_NETWORK = 0x10;   /* the remote update comes from the network */

    static final byte F_TIMER_EVENT_REFUSED = 0x01; /* setEvent(EVENT_TIMER_EXPIRATION) -> EVENT_NOT_ALLOWED */
    static final byte F_ERSP_GONE = 0x02;           /* no EnvelopeResponseHandler after send() */
    static final byte F_TIMER_NOT_OWNED = 0x04;     /* TIMER MANAGEMENT, other timer -> COMMAND_NOT_ALLOWED */
    static final byte F_NO_PROACTIVE_FIRST = 0x08;  /* no ProactiveHandler at FIRST_COMMAND_AFTER_ATR */
    static final byte F_POLL = 0x10;                /* getPollInterval() == 30 */
    static final byte F_CHANNEL_NOT_OWNED = 0x20;   /* SEND DATA, other channel -> COMMAND_NOT_ALLOWED */
    static final byte F_SECOND_TIMER_REFUSED = 0x40; /* one timer in the install parameters */
    static final byte F_BUILT = (byte) 0x80;        /* HandlerBuilder: EditHandler, BERTLVEditHandler */

    private ToolkitRegistry reg;
    private byte timer, chan, lastLoc, flags, lastResult;
    private short locations, activities, statuses, timers, calls, unrec, firsts, caps, chanEvents;
    private short extUpdates, remUpdates, updPos, updLen, avail, deselects;
    private short cbs, cbLen, ussds;   /* cell broadcast pages (joined length), USSD downloads */
    static final short EVENT_UNFORMATTED_SMS_CB = 6, EVENT_UNFORMATTED_USSD = 122;   /* TS 31.130 */
    private byte flags2;

    public static void install(byte[] b, short off, byte len) {
        EventToolkit a = new EventToolkit();
        a.register(b, (short) (off + 1), b[off]);
        a.init();
    }

    private void init() {
        reg = ToolkitRegistrySystem.getEntry();
        reg.setEvent(EVENT_EVENT_DOWNLOAD_LOCATION_STATUS);
        reg.setEvent(EVENT_EVENT_DOWNLOAD_USER_ACTIVITY);
        reg.setEvent(EVENT_CALL_CONTROL_BY_NAA);
        reg.setEvent(EVENT_UNRECOGNIZED_ENVELOPE);
        reg.setEvent(EVENT_FIRST_COMMAND_AFTER_ATR);
        reg.setEvent(EVENT_TERMINAL_CAPABILITY);
        reg.setEvent(EVENT_APPLICATION_DESELECT);
        reg.setEvent(EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE);
        reg.setEvent(EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS);
        reg.setEvent(EVENT_UNFORMATTED_SMS_CB);
        reg.setEvent(EVENT_UNFORMATTED_USSD);
        reg.registerFileEvent(EVENT_EXTERNAL_FILE_UPDATE, LOCI, (short) 0, (short) LOCI.length, USIM, (short) 0,
                              (byte) USIM.length);
        reg.registerFileEvent(EVENT_REMOTE_FILE_UPDATE, SPN, (short) 0, (short) SPN.length, USIM, (short) 0,
                              (byte) USIM.length);
        reg.requestPollInterval((short) 30);
        if (reg.getPollInterval() == (short) 30)
            flags |= F_POLL;
        timer = reg.allocateTimer();
        try {
            reg.allocateTimer();
        } catch (ToolkitException e) {
            if (e.getReason() == ToolkitException.NO_TIMER_AVAILABLE)
                flags |= F_SECOND_TIMER_REFUSED;
        }
        try {
            reg.setEvent(EVENT_TIMER_EXPIRATION);
        } catch (ToolkitException e) {
            if (e.getReason() == ToolkitException.EVENT_NOT_ALLOWED)
                flags |= F_TIMER_EVENT_REFUSED;
        }
    }

    public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
        if (clientAID == null && parameter == (byte) 1)
            return this;
        return null;
    }

    public void process(APDU apdu) {
        if (selectingApplet())
            return;
        byte[] b = apdu.getBuffer();
        if ((b[ISO7816.OFFSET_CLA] & (byte) 0xFC) != (byte) 0x80)
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        if (b[ISO7816.OFFSET_INS] == 0x02) { /* a registration from process(): triggered after it */
            reg.setEvent(EVENT_PROACTIVE_HANDLER_AVAILABLE);
            return;
        }
        if (b[ISO7816.OFFSET_INS] != 0x01)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        short o = 0;
        o = Util.setShort(b, o, locations);
        o = Util.setShort(b, o, activities);
        o = Util.setShort(b, o, statuses);
        o = Util.setShort(b, o, timers);
        o = Util.setShort(b, o, calls);
        o = Util.setShort(b, o, unrec);
        o = Util.setShort(b, o, firsts);
        o = Util.setShort(b, o, caps);
        o = Util.setShort(b, o, chanEvents);
        b[o++] = lastLoc;
        b[o++] = flags;
        b[o++] = timer;
        b[o++] = chan;
        b[o++] = lastResult;
        o = Util.setShort(b, o, extUpdates);
        o = Util.setShort(b, o, remUpdates);
        o = Util.setShort(b, o, updPos);
        o = Util.setShort(b, o, updLen);
        b[o++] = flags2;
        o = Util.setShort(b, o, avail);
        o = Util.setShort(b, o, deselects);
        o = Util.setShort(b, o, cbs);
        o = Util.setShort(b, o, cbLen);
        o = Util.setShort(b, o, ussds);
        apdu.setOutgoingAndSend((short) 0, o);
    }

    private void display(byte[] text) {
        ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
        ph.initDisplayText((byte) 0x80, (byte) 0x04, text, (short) 0, (short) text.length);
        lastResult = ph.send();
    }

    public void processToolkit(short event) {
        EnvelopeHandler env;
        EnvelopeResponseHandler ersp;
        ProactiveHandler ph;
        switch (event) {
        case EVENT_FIRST_COMMAND_AFTER_ATR:
            firsts++;
            try {
                ProactiveHandlerSystem.getTheHandler();
            } catch (ToolkitException e) {
                if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE)
                    flags |= F_NO_PROACTIVE_FIRST;
            }
            return;
        case EVENT_TERMINAL_CAPABILITY:
            caps++;
            BERTLVViewHandler tc = TerminalCapabilityHandler.getTheHandler();
            byte[] vol = UICCPlatform.getTheVolatileByteArray();
            if (tc.getTag() == (byte) 0xA9 && tc.findTLV((byte) 0x83, (byte) 1) != TLV_NOT_FOUND &&
                tc.getValueByte((short) 0) == 0x07 && vol != null && vol.length >= 256)
                flags2 |= G_TERMCAP;
            return;
        case EVENT_EXTERNAL_FILE_UPDATE:
        case EVENT_REMOTE_FILE_UPDATE:
            env = EnvelopeHandlerSystem.getTheHandler();
            if (event == EVENT_EXTERNAL_FILE_UPDATE)
                extUpdates++;
            else
                remUpdates++;
            if (env.getTag() == (byte) 0xD8)
                flags2 |= G_TAG_D8;
            if (env.findTLV(TAG_AID, (byte) 1) != TLV_NOT_FOUND)
                flags2 |= G_AID;
            if (env.findTLV(TAG_FILE_LIST, (byte) 1) != TLV_NOT_FOUND && env.getValueLength() == (short) 7) {
                byte last = env.getValueByte((short) 6);
                if (event == EVENT_EXTERNAL_FILE_UPDATE && last == (byte) 0x7E)
                    flags2 |= G_LOCI_LIST;
                if (event == EVENT_REMOTE_FILE_UPDATE && last == (byte) 0x46)
                    flags2 |= G_SPN_LIST;
            }
            if (env.findTLV(TAG_DEVICE_IDENTITIES, (byte) 1) != TLV_NOT_FOUND && env.getValueByte((short) 0) == (byte) 0x83)
                flags2 |= G_NETWORK;
            if (env.findTLV(TAG_FILE_UPDATE_INFORMATION, (byte) 1) != TLV_NOT_FOUND) {
                updPos = env.getValueShort((short) 0);
                updLen = env.getValueShort((short) 2);
            }
            return;
        case EVENT_EVENT_DOWNLOAD_LOCATION_STATUS:
            locations++;
            env = EnvelopeHandlerSystem.getTheHandler();
            if (env.findTLV(TAG_LOCATION_STATUS, (byte) 1) != TLV_NOT_FOUND)
                lastLoc = env.getValueByte((short) 0);
            display(LOCATION);
            reg.setEvent(EVENT_PROACTIVE_HANDLER_AVAILABLE); /* one more command when the slot is free */
            return;
        case EVENT_PROACTIVE_HANDLER_AVAILABLE:
            avail++;
            display(AVAIL);
            return;
        case EVENT_UNFORMATTED_SMS_CB:
            cbs++;
            env = EnvelopeHandlerSystem.getTheHandler();
            if (env.findTLV((byte) 0x0C, (byte) 1) != TLV_NOT_FOUND)
                cbLen = env.getValueLength();
            return;
        case EVENT_UNFORMATTED_USSD:
            ussds++;
            return;
        case EVENT_APPLICATION_DESELECT:
            deselects++;
            env = EnvelopeHandlerSystem.getTheHandler();
            if (env.findTLV(TAG_AID, (byte) 1) != TLV_NOT_FOUND && env.getValueByte((short) 0) == (byte) 0xA0)
                flags2 |= G_DESELECT_AID;
            try {
                ProactiveHandlerSystem.getTheHandler();
            } catch (ToolkitException e) {
                if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE)
                    flags2 |= G_DESELECT_NO_PRO;
            }
            return;
        case EVENT_EVENT_DOWNLOAD_USER_ACTIVITY:
            activities++;
            reg.clearEvent(EVENT_EVENT_DOWNLOAD_USER_ACTIVITY);
            return;
        case EVENT_EVENT_DOWNLOAD_DATA_AVAILABLE:
        case EVENT_EVENT_DOWNLOAD_CHANNEL_STATUS:
            chanEvents++;
            return;
        case EVENT_STATUS_COMMAND:
            statuses++;
            ph = ProactiveHandlerSystem.getTheHandler();
            if (statuses == 2) {
                ph.init(PRO_CMD_TIMER_MANAGEMENT, (byte) 0x00, DEV_ID_TERMINAL);
                ph.appendTLV((byte) (TAG_TIMER_IDENTIFIER | TAG_SET_CR), timer);
                ph.appendTLV((byte) (TAG_TIMER_VALUE | TAG_SET_CR), TEN_SECONDS, (short) 0, (short) 3);
                lastResult = ph.send();
                ph.init(PRO_CMD_TIMER_MANAGEMENT, (byte) 0x00, DEV_ID_TERMINAL);
                ph.appendTLV((byte) (TAG_TIMER_IDENTIFIER | TAG_SET_CR), (byte) (timer + 1));
                try {
                    ph.send();
                } catch (ToolkitException e) {
                    if (e.getReason() == ToolkitException.COMMAND_NOT_ALLOWED)
                        flags |= F_TIMER_NOT_OWNED;
                }
            } else if (statuses == 3) {
                ph.init(PRO_CMD_OPEN_CHANNEL, (byte) 0x01, DEV_ID_TERMINAL);
                ph.appendTLV((byte) (TAG_BEARER_DESCRIPTION | TAG_SET_CR), (byte) 0x03);
                ph.appendTLV((byte) (TAG_BUFFER_SIZE | TAG_SET_CR), (short) 1400);
                lastResult = ph.send();
                ProactiveResponseHandler rsp = ProactiveResponseHandlerSystem.getTheHandler();
                if (lastResult == RES_CMD_PERF)
                    chan = rsp.getChannelIdentifier();
                ph.init(PRO_CMD_SEND_DATA, (byte) 0x01, (byte) (DEV_ID_CHANNEL_1 + chan));
                ph.appendTLV((byte) (TAG_CHANNEL_DATA | TAG_SET_CR), (byte) 0x55);
                try {
                    ph.send();
                } catch (ToolkitException e) {
                    if (e.getReason() == ToolkitException.COMMAND_NOT_ALLOWED)
                        flags |= F_CHANNEL_NOT_OWNED;
                }
            } else if (statuses == 4) {
                reg.requestPollInterval(POLL_NO_DURATION);
            }
            return;
        case EVENT_TIMER_EXPIRATION:
            timers++;
            display(TIMER);
            return;
        case EVENT_CALL_CONTROL_BY_NAA:
            calls++;
            env = EnvelopeHandlerSystem.getTheHandler();
            ersp = EnvelopeResponseHandlerSystem.getTheHandler();
            if (env.findTLV(TAG_ADDRESS, (byte) 1) != TLV_NOT_FOUND && env.getValueByte((short) 1) == (byte) 0x11) {
                ersp.postAsBERTLV(true, (byte) 0x01); /* not allowed */
                return;
            }
            if (env.findTLV(TAG_ADDRESS, (byte) 1) != TLV_NOT_FOUND && env.getValueByte((short) 1) == (byte) 0x99) {
                ersp.postAsBERTLV(false, (byte) 0x00); /* allowed, no modification (the boolean is ignored) */
                return;
            }
            ersp.appendTLV((byte) (TAG_ADDRESS | TAG_SET_CR), NUMBER, (short) 0, (short) NUMBER.length);
            ersp.postAsBERTLV(true, (byte) 0x02); /* allowed with modifications */
            return;
        case EVENT_UNRECOGNIZED_ENVELOPE:
            unrec++;
            EditHandler eh = (EditHandler) HandlerBuilder.buildTLVHandler(HandlerBuilder.EDIT_HANDLER, (short) 16);
            eh.appendTLV((byte) 0x0D, (byte) 0x42);
            BERTLVEditHandler bh = (BERTLVEditHandler) HandlerBuilder.buildTLVHandler(HandlerBuilder.BER_EDIT_HANDLER,
                                                                                  (short) 16);
            bh.setTag((byte) 0xAB);
            bh.appendTLV((byte) 0x01, (byte) 0x02);
            if (eh.getLength() == (short) 3 && bh.getTag() == (byte) 0xAB && bh.getSize() == (short) 5)
                flags |= F_BUILT;
            env = EnvelopeHandlerSystem.getTheHandler();
            ersp = EnvelopeResponseHandlerSystem.getTheHandler();
            ersp.appendTLV(TAG_TEXT_STRING, env.getTag());
            ersp.post(true);
            display(UNREC);
            try {
                EnvelopeResponseHandlerSystem.getTheHandler();
            } catch (ToolkitException e) {
                if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE)
                    flags |= F_ERSP_GONE;
            }
            return;
        default:
            return;
        }
    }
}
