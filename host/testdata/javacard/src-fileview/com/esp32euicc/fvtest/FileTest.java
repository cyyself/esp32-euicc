package com.esp32euicc.fvtest;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import uicc.access.FileView;
import uicc.access.UICCConstants;
import uicc.access.UICCException;
import uicc.access.UICCSystem;

/**
 * Test applet for uicc.access (ETSI TS 102 241 chapter 7): FileView on the
 * UICC and on the USIM ADF (its AID in the command data).  process(), CLA 80 (INS 4x: clear of the card-level 1x commands):
 *   40  UICC view: EF.ICCID (READ BINARY)
 *   41  ADF view: EF.IMSI
 *   42  ADF view: UPDATE BINARY EF.IMSI (no ADM in the access domain: SECURITY)
 *   43  ADF view: SELECT EF.ICCID (outside the ADF: FILE_NOT_FOUND)
 *   44  UICC view: EF.DIR record 1 (Le bytes)
 *   45  ADF view: UPDATE BINARY EF.LOCI with the data after the AID
 *   46  ADF view: status() (the ADF's FCP)
 *   47  UICC view: search EF.DIR for '61': the record numbers
 *   48  UICC view: select by SFI 02 (EF.ICCID), READ BINARY
 * A UICCException comes back as status word '6F' || reason.
 */
public class FileTest extends Applet implements UICCConstants {
    private FileView uicc;
    private byte[] buf;
    private short[] recs;

    private FileTest() {
        uicc = UICCSystem.getTheUICCView(JCSystem.NOT_A_TRANSIENT_OBJECT);
        buf = new byte[128];
        recs = new short[8];
    }

    public static void install(byte[] b, short off, byte len) {
        new FileTest().register(b, (short) (off + 1), b[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet())
            return;
        byte[] b = apdu.getBuffer();
        if ((b[ISO7816.OFFSET_CLA] & (byte) 0xFC) != (byte) 0x80)
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        short lc = apdu.setIncomingAndReceive();
        byte aidLen = b[ISO7816.OFFSET_CDATA];
        try {
            short n = run(b, lc, aidLen);
            apdu.setOutgoingAndSend((short) 0, n);
        } catch (UICCException e) {
            ISOException.throwIt((short) (0x6F00 | e.getReason()));
        }
    }

    private FileView adf(byte[] b, byte aidLen) {
        FileView v = UICCSystem.getTheFileView(b, (short) (ISO7816.OFFSET_CDATA + 1), aidLen,
                                               JCSystem.NOT_A_TRANSIENT_OBJECT);
        if (v == null)
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        return v;
    }

    private short run(byte[] b, short lc, byte aidLen) {
        FileView v;
        short n;
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40:
            uicc.select((short) 0x3F00);
            uicc.select((short) 0x2FE2);
            return uicc.readBinary((short) 0, b, (short) 0, (short) 10);
        case 0x41:
            v = adf(b, aidLen);
            v.select((short) 0x6F07);
            return v.readBinary((short) 0, b, (short) 0, (short) 9);
        case 0x42:
            v = adf(b, aidLen);
            v.select((short) 0x6F07);
            v.readBinary((short) 0, buf, (short) 0, (short) 9);
            v.updateBinary((short) 0, buf, (short) 0, (short) 9);
            return 0;
        case 0x43:
            v = adf(b, aidLen);
            v.select((short) 0x2FE2);
            return 0;
        case 0x44:
            uicc.select((short) 0x3F00);
            uicc.select((short) 0x2F00);
            n = (short) (b[ISO7816.OFFSET_P1] & 0xFF);
            return uicc.readRecord((short) 1, REC_ACC_MODE_ABSOLUTE, (short) 0, b, (short) 0, n);
        case 0x45:
            v = adf(b, aidLen);
            v.select((short) 0x6F7E);
            n = (short) (lc - 1 - aidLen);
            v.updateBinary((short) 0, b, (short) (ISO7816.OFFSET_CDATA + 1 + aidLen), n);
            return 0;
        case 0x46:
            v = adf(b, aidLen);
            return v.status(b, (short) 0, (short) 64);
        case 0x47:
            uicc.select((short) 0x3F00);
            uicc.select((short) 0x2F00);
            buf[0] = 0x61;
            n = uicc.searchRecord(SIMPLE_SEARCH_START_FORWARD, (short) 1, (short) 0, buf, (short) 0, (short) 1,
                                  recs, (short) 0, (short) 8);
            for (short i = 0; i < n && i < 8; i++)
                b[i] = (byte) recs[i];
            return n;
        case 0x48:
            uicc.select((short) 0x3F00);
            uicc.select((byte) 0x02);
            return uicc.readBinary((short) 0, b, (short) 0, (short) 10);
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            return 0;
        }
    }
}
