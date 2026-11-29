package com.esp32euicc.tktest;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.toolkit.EnvelopeHandler;
import uicc.toolkit.EnvelopeHandlerSystem;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveHandlerSystem;
import uicc.toolkit.ProactiveResponseHandler;
import uicc.toolkit.ProactiveResponseHandlerSystem;
import uicc.toolkit.TerminalProfile;
import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;

/**
 * Test toolkit applet for the eUICC's CAT runtime (ETSI TS 102 241).
 *
 * Menu entries "Hello STK" (with help) and "Echo".  Hello: DISPLAY TEXT, then
 * SELECT ITEM (Red / Green / Blue), then DISPLAY TEXT of the choice; Green
 * disables the Echo entry, Red enables it again, Blue tries a SET UP MENU
 * (not allowed for applets).  Echo: GET INPUT, then DISPLAY TEXT of the text.
 *
 * process(): CLA 80 INS 01 returns the state for the test:
 *   menu selections (2), profile downloads (2), last item chosen (1), last
 *   general result (1), check flags (1), echo length (1)
 */
public class HelloToolkit extends Applet implements ToolkitInterface, ToolkitConstants {
    private static final byte[] HELLO = {'H', 'e', 'l', 'l', 'o', ' ', 'S', 'T', 'K'};
    private static final byte[] ECHO = {'E', 'c', 'h', 'o'};
    private static final byte[] TITLE = {'C', 'o', 'l', 'o', 'u', 'r'};
    private static final byte[] RED = {'R', 'e', 'd'};
    private static final byte[] GREEN = {'G', 'r', 'e', 'e', 'n'};
    private static final byte[] BLUE = {'B', 'l', 'u', 'e'};
    private static final byte[] CHOSE = {'Y', 'o', 'u', ' ', 'c', 'h', 'o', 's', 'e', ' '};
    private static final byte[] PROMPT = {'S', 'a', 'y', ' ', 's', 'o', 'm', 'e', 't', 'h', 'i', 'n', 'g'};
    private static final byte[] HELP = {'H', 'e', 'l', 'p', ':', ' ', 'h', 'e', 'l', 'l', 'o'};
    private static final byte[] DENIED = {'D', 'e', 'n', 'i', 'e', 'd'};

    /* flags: checks made at installation / profile download */
    static final byte F_MENU_EVENT_REFUSED = 0x01; /* setEvent(EVENT_MENU_SELECTION) -> EVENT_NOT_ALLOWED */
    static final byte F_NO_PROACTIVE_AT_PD = 0x02; /* no ProactiveHandler at EVENT_PROFILE_DOWNLOAD */
    static final byte F_TERMINAL_PROFILE = 0x04;   /* TerminalProfile.check: DISPLAY TEXT supported */
    static final byte F_SET_UP_MENU_REFUSED = 0x08; /* send(SET UP MENU) -> COMMAND_NOT_ALLOWED */
    static final byte F_ENVELOPE_TAG = 0x10;       /* EnvelopeHandler.getTag() == D3 */

    private ToolkitRegistry reg;
    private byte idHello, idEcho;
    private short selections, downloads;
    private byte lastItem, lastResult, flags, echoLen;
    private byte[] buf;

    private HelloToolkit() {
        buf = new byte[40];
    }

    public static void install(byte[] b, short off, byte len) {
        HelloToolkit a = new HelloToolkit();
        a.register(b, (short) (off + 1), b[off]);
        a.init();
    }

    private void init() {
        reg = ToolkitRegistrySystem.getEntry();
        idHello = reg.initMenuEntry(HELLO, (short) 0, (short) HELLO.length, PRO_CMD_DISPLAY_TEXT, true, (byte) 0,
                                    (short) 0);
        idEcho = reg.initMenuEntry(ECHO, (short) 0, (short) ECHO.length, PRO_CMD_GET_INPUT, false, (byte) 0,
                                   (short) 0);
        short[] events = {EVENT_PROFILE_DOWNLOAD};
        reg.setEventList(events, (short) 0, (short) 1);
        try {
            reg.setEvent(EVENT_MENU_SELECTION);
        } catch (ToolkitException e) {
            if (e.getReason() == ToolkitException.EVENT_NOT_ALLOWED)
                flags |= F_MENU_EVENT_REFUSED;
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
        if ((b[ISO7816.OFFSET_CLA] & (byte) 0xFC) != (byte) 0x80 || b[ISO7816.OFFSET_INS] != 0x01)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        Util.setShort(b, (short) 0, selections);
        Util.setShort(b, (short) 2, downloads);
        b[4] = lastItem;
        b[5] = lastResult;
        b[6] = flags;
        b[7] = echoLen;
        apdu.setOutgoingAndSend((short) 0, (short) 8);
    }

    public void processToolkit(short event) {
        if (event == EVENT_PROFILE_DOWNLOAD) {
            downloads++;
            try {
                ProactiveHandlerSystem.getTheHandler();
            } catch (ToolkitException e) {
                if (e.getReason() == ToolkitException.HANDLER_NOT_AVAILABLE)
                    flags |= F_NO_PROACTIVE_AT_PD;
            }
            if (TerminalProfile.check((short) 16)) /* byte 3 bit 1: DISPLAY TEXT */
                flags |= F_TERMINAL_PROFILE;
            return;
        }
        EnvelopeHandler env = EnvelopeHandlerSystem.getTheHandler();
        if (env.getTag() == (byte) 0xD3)
            flags |= F_ENVELOPE_TAG;
        byte id = env.getItemIdentifier();
        ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
        if (event == EVENT_MENU_SELECTION_HELP_REQUEST) {
            ph.initDisplayText((byte) 0x80, (byte) 0x04, HELP, (short) 0, (short) HELP.length);
            lastResult = ph.send();
            return;
        }
        if (event != EVENT_MENU_SELECTION)
            return;
        selections++;
        if (id == idHello)
            hello(ph);
        else if (id == idEcho)
            echo(ph);
    }

    private void hello(ProactiveHandler ph) {
        ph.initDisplayText((byte) 0x80, (byte) 0x04, HELLO, (short) 0, (short) HELLO.length);
        lastResult = ph.send();
        if (lastResult != RES_CMD_PERF)
            return;
        ph.init(PRO_CMD_SELECT_ITEM, (byte) 0, DEV_ID_TERMINAL);
        ph.appendTLV((byte) (TAG_ALPHA_IDENTIFIER | TAG_SET_CR), TITLE, (short) 0, (short) TITLE.length);
        ph.appendTLV(TAG_ITEM, (byte) 1, RED, (short) 0, (short) RED.length);
        ph.appendTLV(TAG_ITEM, (byte) 2, GREEN, (short) 0, (short) GREEN.length);
        ph.appendTLV(TAG_ITEM, (byte) 3, BLUE, (short) 0, (short) BLUE.length);
        lastResult = ph.send();
        if (lastResult != RES_CMD_PERF)
            return;
        ProactiveResponseHandler rsp = ProactiveResponseHandlerSystem.getTheHandler();
        lastItem = rsp.getItemIdentifier();
        byte[] name = lastItem == 1 ? RED : lastItem == 2 ? GREEN : BLUE;
        if (lastItem == 2)
            reg.disableMenuEntry(idEcho);
        else if (lastItem == 1)
            reg.enableMenuEntry(idEcho);
        else {
            /* a registry change inside an aborted transaction is undone */
            JCSystem.beginTransaction();
            reg.disableMenuEntry(idHello);
            JCSystem.abortTransaction();
            ph.init((byte) 0x25, (byte) 0, DEV_ID_TERMINAL); /* SET UP MENU: system command */
            try {
                ph.send();
            } catch (ToolkitException e) {
                if (e.getReason() == ToolkitException.COMMAND_NOT_ALLOWED)
                    flags |= F_SET_UP_MENU_REFUSED;
            }
            name = DENIED;
        }
        short n = Util.arrayCopyNonAtomic(CHOSE, (short) 0, buf, (short) 0, (short) CHOSE.length);
        n = Util.arrayCopyNonAtomic(name, (short) 0, buf, n, (short) name.length);
        ph.initDisplayText((byte) 0x80, (byte) 0x04, buf, (short) 0, n);
        lastResult = ph.send();
    }

    private void echo(ProactiveHandler ph) {
        ph.initGetInput((byte) 0x01, (byte) 0x04, PROMPT, (short) 0, (short) PROMPT.length, (short) 1, (short) 20);
        lastResult = ph.send();
        if (lastResult != RES_CMD_PERF)
            return;
        ProactiveResponseHandler rsp = ProactiveResponseHandlerSystem.getTheHandler();
        short len = rsp.getTextStringLength();
        byte dcs = rsp.getTextStringCodingScheme();
        rsp.copyTextString(buf, (short) 0);
        echoLen = (byte) len;
        ph.initDisplayText((byte) 0x80, dcs, buf, (short) 0, len);
        lastResult = ph.send();
    }
}
