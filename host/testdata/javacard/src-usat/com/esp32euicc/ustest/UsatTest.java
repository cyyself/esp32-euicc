package com.esp32euicc.ustest;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.toolkit.EnvelopeResponseHandler;
import uicc.toolkit.EnvelopeResponseHandlerSystem;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveHandlerSystem;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;
import uicc.usim.toolkit.ToolkitConstants;
import uicc.usim.toolkit.USATEnvelopeHandler;
import uicc.usim.toolkit.USATEnvelopeHandlerSystem;

/**
 * Test applet for SMS-PP triggering (3GPP TS 31.130, uicc.usim.toolkit):
 *   EVENT_FORMATTED_SMS_PP_ENV    the deciphered secured data (USATEnvelopeHandler), "PONG" posted
 *                                 for the PoR, then DISPLAY TEXT of the secured data
 *   EVENT_UNFORMATTED_SMS_PP_ENV  the short message, "ACK" posted, then DISPLAY TEXT of it
 * process(): CLA 80 INS 40: formatted (2), unformatted (2), secured data length (1), short
 * message length (1), TP-UDL offset (1), user data length (1).
 */
public class UsatTest extends Applet implements ToolkitInterface, ToolkitConstants {
    private static final byte[] PONG = {'P', 'O', 'N', 'G'};
    private static final byte[] ACK = {'A', 'C', 'K'};
    private short formatted, unformatted;
    private byte sdLen, smLen, udlOff, udl;
    private byte[] buf;

    private UsatTest() {
        buf = new byte[64];
    }

    public static void install(byte[] b, short off, byte len) {
        UsatTest a = new UsatTest();
        a.register(b, (short) (off + 1), b[off]);
        ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
        reg.setEvent(EVENT_FORMATTED_SMS_PP_ENV);
        reg.setEvent(EVENT_UNFORMATTED_SMS_PP_ENV);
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
        if ((b[ISO7816.OFFSET_CLA] & (byte) 0xFC) != (byte) 0x80 || b[ISO7816.OFFSET_INS] != 0x40)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        Util.setShort(b, (short) 0, formatted);
        Util.setShort(b, (short) 2, unformatted);
        b[4] = sdLen;
        b[5] = smLen;
        b[6] = udlOff;
        b[7] = udl;
        apdu.setOutgoingAndSend((short) 0, (short) 8);
    }

    private void display(short len) {
        ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
        ph.initDisplayText((byte) 0x80, (byte) 0x04, buf, (short) 0, len);
        ph.send();
    }

    public void processToolkit(short event) {
        USATEnvelopeHandler env = USATEnvelopeHandlerSystem.getTheHandler();
        EnvelopeResponseHandler ersp = EnvelopeResponseHandlerSystem.getTheHandler();
        udlOff = (byte) env.getTPUDLOffset();
        udl = (byte) env.getUserDataLength();
        if (event == EVENT_FORMATTED_SMS_PP_ENV) {
            formatted++;
            short off = env.getSecuredDataOffset();
            short len = env.getSecuredDataLength();
            sdLen = (byte) len;
            if (len > (short) buf.length)
                len = (short) buf.length;
            env.copyValue(off, buf, (short) 0, len);
            ersp.appendArray(PONG, (short) 0, (short) PONG.length);
            ersp.post(true);
            display(len);
        } else if (event == EVENT_UNFORMATTED_SMS_PP_ENV) {
            unformatted++;
            short off = env.getShortMessageOffset();
            short len = env.getShortMessageLength();
            smLen = (byte) len;
            if (len > (short) buf.length)
                len = (short) buf.length;
            env.copyValue(off, buf, (short) 0, len);
            ersp.appendArray(ACK, (short) 0, (short) ACK.length);
            ersp.post(true);
            display(len);
        }
    }
}
