package com.esp32euicc.test;

import javacard.framework.*;
import javacard.security.*;

/**
 * Test applet for the ESP32 eUICC Java Card VM.
 * CLA 80:
 *   INS 01 echo           - returns the command data
 *   INS 02 counter        - increments a persistent counter, returns it (2 bytes)
 *   INS 03 store          - stores data persistently (max 32 bytes)
 *   INS 04 load           - returns stored data
 *   INS 05 transient      - writes P1 into a CLEAR_ON_DESELECT array; returns [old, new]
 *   INS 06 verify PIN     - OwnerPIN.check, 63Cx on failure
 *   INS 07 secret         - requires the PIN, returns "SECRET"
 *   INS 08 math           - sum/xor/shift/loop/switch over the data, via helper object
 *   INS 09 throw          - ISOException with SW = P1P2
 *   INS 0A catch          - internal exceptions caught (array index, null, arithmetic)
 *   INS 0B sha256         - MessageDigest SHA-256 over the data
 *   INS 0C random         - RandomData, returns P2 bytes
 *   INS 0D tx             - transaction: update then abort, counter unchanged
 *   INS 0E statics        - static field / static array access
 */
public class TestApplet extends Applet {
    private static final byte INS_ECHO = 0x01;

    private short counter;
    private byte[] stored;
    private byte storedLen;
    private byte[] scratch;
    private OwnerPIN pin;
    private Helper helper;
    private MessageDigest sha;
    private RandomData rnd;

    static short sCalls;
    static final byte[] SECRET = {'S', 'E', 'C', 'R', 'E', 'T'};

    private TestApplet(byte[] bArray, short bOffset, byte bLength) {
        stored = new byte[32];
        scratch = JCSystem.makeTransientByteArray((short) 4, JCSystem.CLEAR_ON_DESELECT);
        pin = new OwnerPIN((byte) 3, (byte) 8);
        pin.update(new byte[] {'1', '2', '3', '4'}, (short) 0, (byte) 4);
        helper = new Helper((short) 7);
        sha = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        rnd = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        // install parameters: [AID len][AID][priv len][priv][param len][params]
        byte aidLen = bArray[bOffset];
        register(bArray, (short) (bOffset + 1), aidLen);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new TestApplet(bArray, bOffset, bLength);
    }

    public boolean select() {
        pin.reset();
        return true;
    }

    public void process(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        if (selectingApplet()) {
            buf[0] = (byte) 0x6F;
            buf[1] = 0;
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            return;
        }
        sCalls++;
        if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80)
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        short len;
        switch (buf[ISO7816.OFFSET_INS]) {
        case INS_ECHO:
            len = apdu.setIncomingAndReceive();
            apdu.setOutgoingAndSend(ISO7816.OFFSET_CDATA, len);
            return;
        case 0x02:
            counter++;
            Util.setShort(buf, (short) 0, counter);
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            return;
        case 0x03:
            len = apdu.setIncomingAndReceive();
            if (len > 32)
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            Util.arrayCopy(buf, ISO7816.OFFSET_CDATA, stored, (short) 0, len);
            storedLen = (byte) len;
            return;
        case 0x04:
            Util.arrayCopyNonAtomic(stored, (short) 0, buf, (short) 0, storedLen);
            apdu.setOutgoingAndSend((short) 0, storedLen);
            return;
        case 0x05:
            buf[0] = scratch[0];
            scratch[0] = buf[ISO7816.OFFSET_P1];
            buf[1] = scratch[0];
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            return;
        case 0x06:
            len = apdu.setIncomingAndReceive();
            if (!pin.check(buf, ISO7816.OFFSET_CDATA, (byte) len))
                ISOException.throwIt((short) (0x63C0 | pin.getTriesRemaining()));
            return;
        case 0x07:
            if (!pin.isValidated())
                ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
            Util.arrayCopyNonAtomic(SECRET, (short) 0, buf, (short) 0, (short) SECRET.length);
            apdu.setOutgoingAndSend((short) 0, (short) SECRET.length);
            return;
        case 0x08:
            len = apdu.setIncomingAndReceive();
            short r = helper.compute(buf, ISO7816.OFFSET_CDATA, len);
            Util.setShort(buf, (short) 0, r);
            Util.setShort(buf, (short) 2, helper.mix(buf[ISO7816.OFFSET_P1]));
            apdu.setOutgoingAndSend((short) 0, (short) 4);
            return;
        case 0x09:
            ISOException.throwIt(Util.getShort(buf, ISO7816.OFFSET_P1));
            return;
        case 0x0A:
            buf[0] = catchTests(null);
            apdu.setOutgoingAndSend((short) 0, (short) 1);
            return;
        case 0x0B:
            len = apdu.setIncomingAndReceive();
            short n = sha.doFinal(buf, ISO7816.OFFSET_CDATA, len, buf, (short) 0);
            apdu.setOutgoingAndSend((short) 0, n);
            return;
        case 0x0C:
            rnd.generateData(buf, (short) 0, (short) (buf[ISO7816.OFFSET_P2] & 0xFF));
            apdu.setOutgoingAndSend((short) 0, (short) (buf[ISO7816.OFFSET_P2] & 0xFF));
            return;
        case 0x0D:
            JCSystem.beginTransaction();
            counter += 100;
            stored[0] = (byte) 0xEE;
            JCSystem.abortTransaction();
            Util.setShort(buf, (short) 0, counter);
            buf[2] = stored[0];
            apdu.setOutgoingAndSend((short) 0, (short) 3);
            return;
        case 0x0E:
            Util.setShort(buf, (short) 0, sCalls);
            buf[2] = SECRET[5];
            buf[3] = (byte) Helper.TABLE.length;
            buf[4] = Helper.TABLE[3];
            apdu.setOutgoingAndSend((short) 0, (short) 5);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private byte catchTests(byte[] nothing) {
        byte flags = 0;
        byte[] small = new byte[2];
        try {
            small[5] = 1;
        } catch (ArrayIndexOutOfBoundsException e) {
            flags |= 1;
        }
        try {
            nothing[0] = 1;
        } catch (NullPointerException e) {
            flags |= 2;
        }
        try {
            short z = (short) (small[0] * 0);
            short q = (short) (10 / z);
            small[1] = (byte) q;
        } catch (ArithmeticException e) {
            flags |= 4;
        }
        try {
            ISOException.throwIt((short) 0x6A88);
        } catch (ISOException e) {
            if (e.getReason() == (short) 0x6A88)
                flags |= 8;
        }
        try {
            helper.fail();
        } catch (CardRuntimeException e) {
            flags |= 16;
        } finally {
            flags |= 32;
        }
        return flags;
    }
}
