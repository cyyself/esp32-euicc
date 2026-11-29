package com.esp32euicc.jcpeer;

import javacard.framework.*;

import com.esp32euicc.jcshare.JcShare;

/**
 * Client of JcDiff's shareable interface (applet firewall test).
 * CLA 80 INS 30: P1P2 unused, data = JcDiff instance AID.
 */
public class JcPeer extends Applet {
    private byte[] own;
    private byte[] out;
    private short[] st;

    private JcPeer(byte[] bArray, short bOffset, byte bLength) {
        own = new byte[4];
        out = JCSystem.makeTransientByteArray((short) 128, JCSystem.CLEAR_ON_DESELECT);
        st = JCSystem.makeTransientShortArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
        register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new JcPeer(bArray, bOffset, bLength);
    }

    private void put(byte v) {
        out[st[0]] = v;
        st[0]++;
    }

    private void putS(short v) {
        Util.setShort(out, st[0], v);
        st[0] += 2;
    }

    private void exc(Exception e) {
        byte c = 18;
        short r = 0;
        if (e instanceof SecurityException) c = 15;
        else if (e instanceof NullPointerException) c = 10;
        else if (e instanceof ClassCastException) c = 11;
        else if (e instanceof ArrayIndexOutOfBoundsException) c = 9;
        else if (e instanceof SystemException) c = 3;
        else if (e instanceof ISOException) c = 1;
        else if (e instanceof CardRuntimeException) c = 8;
        else if (e instanceof RuntimeException) c = 17;
        if (e instanceof CardRuntimeException)
            r = ((CardRuntimeException) e).getReason();
        put(c);
        putS(r);
    }

    public void process(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        if (selectingApplet())
            return;
        if (buf[ISO7816.OFFSET_INS] != 0x30)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        short len = apdu.setIncomingAndReceive();
        st[0] = 0;
        AID srv = JCSystem.lookupAID(buf, ISO7816.OFFSET_CDATA, (byte) len);
        put((byte) (srv == null ? 0 : 1));
        if (srv == null) {
            flush(apdu);
            return;
        }
        Shareable s = null;
        try {
            s = JCSystem.getAppletShareableInterfaceObject(srv, (byte) 1);
            put((byte) (s == null ? 0 : 1));
        } catch (Exception e) {
            exc(e);
        }
        try {
            put((byte) (JCSystem.getAppletShareableInterfaceObject(srv, (byte) 2) == null ? 1 : 0));
        } catch (Exception e) {
            exc(e);
        }
        if (s == null) {
            flush(apdu);
            return;
        }
        JcShare j = null;
        try {
            j = (JcShare) s;
            put((byte) 0);
        } catch (Exception e) {
            exc(e);
            flush(apdu);
            return;
        }
        try {
            putS(j.ping((short) 41));
        } catch (Exception e) {
            exc(e);
        }
        try {
            byte[] l = j.leak();
            put((byte) (l == null ? 0 : 1));
            putS((short) l.length);
        } catch (Exception e) {
            exc(e);
        }
        try {
            byte[] l = j.leak();
            put(l[0]);
        } catch (Exception e) {
            exc(e);
        }
        try {
            j.fill(own, (short) 7);
            put(own[0]);
        } catch (Exception e) {
            exc(e);
        }
        try {
            j.fill(buf, (short) 9);
            put(buf[0]);
        } catch (Exception e) {
            exc(e);
        }
        try {
            short n = j.prev(buf);
            putS(n);
            AID me = JCSystem.getAID();
            put((byte) (n > 0 && me.equals(buf, (short) 0, (byte) n) ? 1 : 0));
        } catch (Exception e) {
            exc(e);
        }
        try {
            Object o = s;
            put((byte) ((o instanceof JcShare ? 1 : 0) | (o instanceof Shareable ? 2 : 0)));
        } catch (Exception e) {
            exc(e);
        }
        flush(apdu);
    }

    private void flush(APDU apdu) {
        short n = st[0];
        Util.arrayCopyNonAtomic(out, (short) 0, apdu.getBuffer(), (short) 0, n);
        apdu.setOutgoingAndSend((short) 0, n);
    }
}
