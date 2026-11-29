package com.esp32euicc.sctest;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.usim.suci.SUCICalculator;
import uicc.usim.suci.SUCIException;
import uicc.usim.suci.SUCIRegistry;

/**
 * Test applet for the SUCI interface (3GPP TS 31.130 uicc.usim.suci): registers itself as the
 * USIM's SUCICalculator and answers GET IDENTITY with a fixed SUCI TLV.  process(), CLA 80:
 *   40 deregister, 41 register, 42 state: getSUCI calls (2), flags (1), 43 deregister again.
 */
public class SuciTest extends Applet implements SUCICalculator {
    static final byte[] SUCI = {(byte) 0xA1, 0x0D, 0x01, 0x00, (byte) 0xF1, 0x10, (byte) 0xF0, (byte) 0xFF, 0x00, 0x00,
                                0x21, 0x43, 0x65, (byte) 0x87, 0x09};
    static final byte F_ALREADY = 0x01;       /* a second registration: ALREADY_REGISTERED */
    static final byte F_NOT_REGISTERED = 0x02; /* deregistering twice: NOT_REGISTERED */
    private short calls;
    private byte flags;

    public static void install(byte[] b, short off, byte len) {
        SuciTest a = new SuciTest();
        a.register(b, (short) (off + 1), b[off]);
        SUCIRegistry.registerSUCICalculator(a);
        try {
            SUCIRegistry.registerSUCICalculator(a);
        } catch (SUCIException e) {
            if (e.getReason() == SUCIException.ALREADY_REGISTERED)
                a.flags |= F_ALREADY;
        }
    }

    public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
        return null;
    }

    public short getSUCI(byte[] buffer, short bOffset, short bLength) {
        calls++;
        return (short) (Util.arrayCopyNonAtomic(SUCI, (short) 0, buffer, bOffset, (short) SUCI.length) - bOffset);
    }

    public void process(APDU apdu) {
        if (selectingApplet())
            return;
        byte[] b = apdu.getBuffer();
        if ((b[ISO7816.OFFSET_CLA] & (byte) 0xFC) != (byte) 0x80)
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40:
            SUCIRegistry.deregisterSUCICalculator(this);
            return;
        case 0x41:
            SUCIRegistry.registerSUCICalculator(this);
            return;
        case 0x42:
            Util.setShort(b, (short) 0, calls);
            b[2] = flags;
            apdu.setOutgoingAndSend((short) 0, (short) 3);
            return;
        case 0x43:
            try {
                SUCIRegistry.deregisterSUCICalculator(this);
            } catch (SUCIException e) {
                if (e.getReason() == SUCIException.NOT_REGISTERED)
                    flags |= F_NOT_REGISTERED;
            }
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
