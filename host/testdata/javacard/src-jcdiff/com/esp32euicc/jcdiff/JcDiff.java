package com.esp32euicc.jcdiff;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.*;

import com.esp32euicc.jcshare.JcShare;

/**
 * Differential test applet: the same commands on two cards give byte-comparable
 * answers.  Only Java Card 2.2.2 API.  Every probe writes either 00 + values
 * (it worked) or <exception code> <reason, 2 bytes> (see exc()).
 *
 * CLA 80..FF (any channel); INS values clear of the UICC ones (80 10 TERMINAL
 * PROFILE, 12 FETCH, 14 TERMINAL RESPONSE, 32 INCREASE ...):
 *   34 arithmetic      35 switch (data: shorts)   36 objects / casts / arrays
 *   37 exceptions       38 Util                    39 JCSystem
 *   3A transactions     3B leave a transaction open 3C after 3B
 *   3D OwnerPIN         3E algorithm availability  3F crypto (P1 = test)
 *   40 APDU class (P1 = mode)   41 uncaught exceptions (P1 = case)
 *   42 transient memory (P1 0 = write P2, 1 = read)   43 next select() fails
 *   45 counters (instance / static)   46 storing JCRE temporary objects
 */
public class JcDiff extends Applet implements JcShare {
    private byte[] out;     /* result buffer (transient) */
    private short[] st;     /* st[0] = result length, st[1] = 0 (opaque zero) */
    private byte[] tReset, tDeselect, scr;
    private byte[] pers;
    private short fieldT;
    private Object objRef;
    private OwnerPIN pin;
    private boolean failSelectOnce;
    private short selects, deselects, pings;
    private short instCounter;
    private MessageDigest sha;
    private Cipher ecb, cbc;
    private AESKey k128, k256;
    private RandomData rnd;

    static short sCounter;
    static Object sObj;
    static final byte[] STAB = {(byte) 1, (byte) 2, (byte) 3, (byte) 0x80, (byte) 0x7F, (byte) 0xFF};
    static final short SCONST = (short) 0x1234;
    static final byte[] PINV = {'1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2'};
    static final byte[] PINBAD = {'9', '9', '9', '9'};
    static final byte[] K = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
        0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};

    private JcDiff(byte[] bArray, short bOffset, byte bLength) {
        out = JCSystem.makeTransientByteArray((short) 256, JCSystem.CLEAR_ON_DESELECT);
        st = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
        tReset = JCSystem.makeTransientByteArray((short) 4, JCSystem.CLEAR_ON_RESET);
        tDeselect = JCSystem.makeTransientByteArray((short) 4, JCSystem.CLEAR_ON_DESELECT);
        scr = JCSystem.makeTransientByteArray((short) 64, JCSystem.CLEAR_ON_DESELECT);
        pers = new byte[16];
        pin = new OwnerPIN((byte) 3, (byte) 8);
        try {
            sha = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        } catch (CryptoException e) {
        }
        try {
            ecb = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
            cbc = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
            k128 = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
            k256 = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);
        } catch (CryptoException e) {
        }
        try {
            rnd = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        } catch (CryptoException e) {
        }
        register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new JcDiff(bArray, bOffset, bLength);
    }

    public boolean select() {
        if (failSelectOnce) {
            failSelectOnce = false;
            return false;
        }
        selects++;
        return true;
    }

    public void deselect() {
        deselects++;
    }

    public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
        if (parameter == 1)
            return this;
        return null;
    }

    /* ------------------------------------------------------------ JcShare */

    public short ping(short v) {
        pings++;
        return (short) (v + 1);
    }

    public byte[] leak() {
        return pers;
    }

    public void fill(byte[] b, short v) {
        b[0] = (byte) v;
    }

    public short prev(byte[] o) {
        AID p = JCSystem.getPreviousContextAID();
        if (p == null)
            return (short) -1;
        return (short) p.getBytes(o, (short) 0);
    }

    /* ------------------------------------------------------------ results */

    private void put(byte v) {
        out[st[0]] = v;
        st[0]++;
    }

    private void putS(short v) {
        Util.setShort(out, st[0], v);
        st[0] += 2;
    }

    private void ok() {
        put((byte) 0);
    }

    private static byte b(boolean v) {
        return (byte) (v ? 1 : 0);
    }

    static byte excCode(Exception e) {
        if (e instanceof ISOException) return 1;
        if (e instanceof CryptoException) return 2;
        if (e instanceof SystemException) return 3;
        if (e instanceof TransactionException) return 4;
        if (e instanceof PINException) return 5;
        if (e instanceof APDUException) return 6;
        if (e instanceof UserException) return 7;
        if (e instanceof CardRuntimeException) return 8;
        if (e instanceof CardException) return 19;
        if (e instanceof ArrayIndexOutOfBoundsException) return 9;
        if (e instanceof NullPointerException) return 10;
        if (e instanceof ClassCastException) return 11;
        if (e instanceof NegativeArraySizeException) return 12;
        if (e instanceof ArithmeticException) return 13;
        if (e instanceof ArrayStoreException) return 14;
        if (e instanceof SecurityException) return 15;
        if (e instanceof IndexOutOfBoundsException) return 16;
        if (e instanceof RuntimeException) return 17;
        return 18;
    }

    private void exc(Exception e) {
        put(excCode(e));
        short r = 0;
        if (e instanceof CardRuntimeException)
            r = ((CardRuntimeException) e).getReason();
        else if (e instanceof CardException)
            r = ((CardException) e).getReason();
        putS(r);
    }

    private void flush(APDU apdu) {
        short n = st[0];
        Util.arrayCopyNonAtomic(out, (short) 0, apdu.getBuffer(), (short) 0, n);
        apdu.setOutgoingAndSend((short) 0, n);
    }

    /* ------------------------------------------------------------ process */

    public void process(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        if (selectingApplet()) {
            Util.setShort(buf, (short) 0, selects);
            Util.setShort(buf, (short) 2, deselects);
            buf[4] = JCSystem.getAssignedChannel();
            apdu.setOutgoingAndSend((short) 0, (short) 5);
            return;
        }
        if ((buf[ISO7816.OFFSET_CLA] & 0x80) == 0)
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        st[0] = 0;
        st[1] = 0;
        byte p1 = buf[ISO7816.OFFSET_P1], p2 = buf[ISO7816.OFFSET_P2];
        switch (buf[ISO7816.OFFSET_INS]) {
        case 0x34: arith(); break;
        case 0x35: sw(apdu); break;
        case 0x36: objects(); break;
        case 0x37: exceptions(); break;
        case 0x38: util(); break;
        case 0x39: system(); break;
        case 0x3A: transactions(); break;
        case 0x3B:
            JCSystem.beginTransaction();
            fieldT = (short) 77;
            pers[0] = (byte) 0x77;
            put((byte) 0x17);
            break;
        case 0x3C:
            putS(fieldT);
            put(pers[0]);
            put(JCSystem.getTransactionDepth());
            break;
        case 0x3D: pins(); break;
        case 0x3E: avail(); break;
        case 0x3F: crypto(apdu, p1, p2); break;
        case 0x40: apduTests(apdu, p1, p2); return;
        case 0x41: uncaught(apdu, p1); return;
        case 0x42:
            if (p1 == 0) {
                tReset[0] = p2;
                tDeselect[0] = p2;
                pers[15] = p2;
            }
            put(tReset[0]);
            put(tDeselect[0]);
            put(pers[15]);
            break;
        case 0x43:
            failSelectOnce = true;
            break;
        case 0x45:
            instCounter++;
            sCounter++;
            putS(instCounter);
            putS(sCounter);
            putS(selects);
            putS(deselects);
            putS(pings);
            break;
        case 0x46: temporaries(apdu); break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        flush(apdu);
    }

    /* ------------------------------------------------------------ 10 arithmetic */

    private void arith() {
        short a = (short) 0x7FFF;
        putS((short) (a + 1));
        short m = (short) 0x4000;
        putS((short) (m * 4));
        short n = (short) -7;
        putS((short) (n / 2));
        putS((short) (n % 2));
        short two = (short) -2;
        putS((short) (7 / two));
        putS((short) (7 % two));
        short mn = (short) 0x8000, m1 = (short) -1;
        putS((short) (mn / m1));
        putS((short) (mn % m1));
        short s = (short) 0x8001;
        putS((short) (s >> 1));
        putS((short) (s >>> 1));
        putS((short) (s << 1));
        short k = (short) 17;
        putS((short) (s >> k));
        putS((short) (s >>> k));
        putS((short) (s << k));
        short k2 = (short) 33;
        putS((short) (s >> k2));
        putS((short) (s >>> k2));
        byte bb = (byte) 0x80;
        putS((short) (bb >> 1));
        putS((short) ((byte) (bb >>> 1)));
        putS((short) (bb & 0xFF));
        putS((short) ~s);
        putS((short) -mn);
        byte c = (byte) 0x7F;
        c++;
        put(c);
        byte d = (byte) (c * 3);
        put(d);
        short e = (short) 1000;
        e *= (short) 1000;
        putS(e);
        short f = (short) 0xFFFF;
        f >>>= 4;
        putS(f);
        short g = (short) 0x00F0;
        putS((short) (g ^ (short) 0x0FF0));
        putS((short) (g | (short) 0x0F0F));
        putS((short) (g & (short) 0xFF3F));
        put(b(mn < a));
        put(b((short) (mn - 1) > a));
    }

    /* ------------------------------------------------------------ 11 switch */

    private static byte tsw(short k) {
        switch (k) {
        case -1: return 1;
        case 0: return 2;
        case 1: return 3;
        case 2: return 4;
        case 3: return 5;
        default: return 9;
        }
    }

    private static byte lsw(short k) {
        switch (k) {
        case -1000: return 1;
        case 7: return 2;
        case 300: return 3;
        case 32767: return 4;
        case -32768: return 5;
        default: return 9;
        }
    }

    private static byte bsw(byte k) {
        switch (k) {
        case (byte) 0x80: return 1;
        case 0: return 2;
        case 0x7F: return 3;
        default: return 9;
        }
    }

    private void sw(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();
        for (short i = 0; (short) (i + 1) < len; i += 2) {
            short k = Util.getShort(buf, (short) (ISO7816.OFFSET_CDATA + i));
            put(tsw(k));
            put(lsw(k));
            put(bsw((byte) k));
        }
    }

    /* ------------------------------------------------------------ 12 objects */

    private void objects() {
        Shape a = new Sq((short) 3);
        Rect r = new Rect((short) 3, (short) 5);
        Shape bshape = r;
        putS(a.area());
        putS(bshape.area());
        putS(bshape.perim());
        putS(r.weight());
        Object o = r;
        put((byte) ((o instanceof Shape ? 1 : 0) | (o instanceof Sq ? 2 : 0) | (o instanceof Rect ? 4 : 0)
                | ((Object) a instanceof Rect ? 8 : 0)));
        try {
            Rect rr = (Rect) (Object) a;
            putS(rr.area());
        } catch (Exception e) {
            exc(e);
        }
        try {
            Object[] arr = new Sq[2];
            arr[0] = new Object();
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            Sq[] arr2 = new Sq[1];
            Object[] oa = arr2;
            oa[0] = r;
            ok();
            put(b(arr2[0] == r));
        } catch (Exception e) {
            exc(e);
        }
        try {
            byte[] x = new byte[(short) (st[1] - 1)];
            putS((short) x.length);
        } catch (Exception e) {
            exc(e);
        }
        short[] sa = new short[3];
        Object[] ob = new Object[2];
        boolean[] ba = new boolean[2];
        put((byte) ((sa[2] == 0 ? 1 : 0) | (ob[1] == null ? 2 : 0) | (!ba[1] ? 4 : 0)));
        Object ao = new byte[2];
        put((byte) ((ao instanceof byte[] ? 1 : 0) | (ao instanceof short[] ? 2 : 0) | (ao instanceof Object ? 4 : 0)
                | (ao instanceof Object[] ? 8 : 0)));
        try {
            short[] ss = (short[]) ao;
            putS((short) ss.length);
        } catch (Exception e) {
            exc(e);
        }
        Object so = new Sq[1];
        put((byte) ((so instanceof Object[] ? 1 : 0) | (so instanceof Sq[] ? 2 : 0) | (so instanceof Rect[] ? 4 : 0)
                | (so instanceof Shape[] ? 8 : 0)));
        Shape[] shapes = new Shape[2];
        shapes[0] = a;
        shapes[1] = r;
        putS((short) (shapes[0].area() + shapes[1].area()));
        put((byte) ((a.equals(a) ? 1 : 0) | (a.equals(r) ? 2 : 0) | (a.equals(null) ? 4 : 0)));
        putS(sCounter);
        put(STAB[3]);
        putS((short) STAB.length);
        putS(SCONST);
        if (JCSystem.isObjectDeletionSupported())
            JCSystem.requestObjectDeletion();
    }

    /* ------------------------------------------------------------ 13 exceptions */

    private static void throwAioobe(byte[] x) {
        x[x.length] = 0;
    }

    private static short finRet() {
        try {
            return 1;
        } finally {
            sCounter = sCounter;
        }
    }

    private static void deep(short n) {
        if (n == 0)
            ISOException.throwIt((short) 0x6A84);
        deep((short) (n - 1));
    }

    private void exceptions() {
        short seq = 0;
        try {
            try {
                seq = (short) (seq * 10 + 1);
                ISOException.throwIt((short) 0x6A81);
            } finally {
                seq = (short) (seq * 10 + 2);
            }
        } catch (ISOException e) {
            seq = (short) (seq * 10 + 3);
            putS(e.getReason());
        }
        putS(seq);
        try {
            try {
                throwAioobe(scr);
            } catch (ArrayIndexOutOfBoundsException e) {
                ISOException.throwIt((short) 0x6A82);
            }
        } catch (Exception e) {
            exc(e);
        }
        putS(finRet());
        try {
            UserException.throwIt((short) 0x55);
        } catch (UserException e) {
            exc(e);
        }
        try {
            deep((short) 5);
        } catch (Exception e) {
            exc(e);
        }
        try {
            ISOException.throwIt((short) 0x1111);
        } catch (ISOException e1) {
            try {
                ISOException.throwIt((short) 0x2222);
            } catch (ISOException e2) {
                put(b(e1 == e2));
            }
            putS(e1.getReason());
        }
        try {
            SystemException.throwIt(SystemException.NO_TRANSIENT_SPACE);
        } catch (Exception e) {
            exc(e);
        }
        try {
            Util.arrayCopy(pers, (short) -1, pers, (short) 0, (short) 1);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            Util.arrayCopy(null, (short) 0, pers, (short) 0, (short) 1);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            putS(Util.getShort(pers, (short) (pers.length - 1)));
        } catch (Exception e) {
            exc(e);
        }
        try {
            Util.arrayFillNonAtomic(scr, (short) 0, (short) -1, (byte) 0);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            putS(Util.arrayCopyNonAtomic(scr, (short) scr.length, scr, (short) 0, (short) 0));
        } catch (Exception e) {
            exc(e);
        }
        try {
            putS(Util.arrayCopyNonAtomic(scr, (short) (scr.length + 1), scr, (short) 0, (short) 0));
        } catch (Exception e) {
            exc(e);
        }
        try {
            putS(Util.arrayCopyNonAtomic(scr, (short) 0, scr, (short) 0, (short) -1));
        } catch (Exception e) {
            exc(e);
        }
        try {
            ISOException n = null;
            throw n;
        } catch (Exception e) {
            exc(e);
        }
        try {
            short z = st[1];
            putS((short) (5 / z));
        } catch (Exception e) {
            exc(e);
        }
        try {
            short z = st[1];
            putS((short) (5 % z));
        } catch (Exception e) {
            exc(e);
        }
        try {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        } catch (CardRuntimeException e) {
            exc(e);
        }
        try {
            PINException.throwIt(PINException.ILLEGAL_VALUE);
        } catch (RuntimeException e) {
            exc(e);
        }
        try {
            APDUException.throwIt(APDUException.BAD_LENGTH);
        } catch (Exception e) {
            exc(e);
        }
        try {
            TransactionException.throwIt(TransactionException.BUFFER_FULL);
        } catch (Exception e) {
            exc(e);
        }
        try {
            Sq q = null;
            putS(q.area());
        } catch (Exception e) {
            exc(e);
        }
        try {
            byte[] q = null;
            putS((short) q.length);
        } catch (Exception e) {
            exc(e);
        }
        try {
            ISOException own = new ISOException((short) 0x3333);
            throw own;
        } catch (ISOException e) {
            putS(e.getReason());
        }
        try {
            CardRuntimeException.throwIt((short) 0x4444);
        } catch (ISOException e) {
            put((byte) 0x61);
        } catch (CardRuntimeException e) {
            exc(e);
        }
        try {
            ISOException.throwIt((short) 0x5555);
        } catch (CryptoException e) {
            put((byte) 0x62);
        } catch (Exception e) {
            exc(e);
        }
    }

    /* ------------------------------------------------------------ 14 Util */

    private void util() {
        byte[] x = scr;
        for (short i = 0; i < 32; i++)
            x[i] = (byte) i;
        put(Util.arrayCompare(x, (short) 0, x, (short) 0, (short) 4));
        put(Util.arrayCompare(x, (short) 0, x, (short) 1, (short) 4));
        put(Util.arrayCompare(x, (short) 1, x, (short) 0, (short) 4));
        x[40] = (byte) 0x80;
        x[41] = (byte) 0x01;
        put(Util.arrayCompare(x, (short) 40, x, (short) 41, (short) 1));
        put(Util.arrayCompare(x, (short) 41, x, (short) 40, (short) 1));
        put(Util.arrayCompare(x, (short) 0, x, (short) 5, (short) 0));
        try {
            put(Util.arrayCompare(x, (short) 0, x, (short) 5, (short) -1));
        } catch (Exception e) {
            exc(e);
        }
        try {
            put(Util.arrayCompare(x, (short) 60, x, (short) 0, (short) 8));
        } catch (Exception e) {
            exc(e);
        }
        putS(Util.arrayCopy(x, (short) 0, x, (short) 2, (short) 6));
        for (short i = 0; i < 10; i++)
            put(x[i]);
        putS(Util.arrayCopyNonAtomic(x, (short) 4, x, (short) 0, (short) 6));
        for (short i = 0; i < 10; i++)
            put(x[i]);
        putS(Util.arrayFillNonAtomic(x, (short) 3, (short) 4, (byte) 0x77));
        for (short i = 0; i < 10; i++)
            put(x[i]);
        putS(Util.setShort(x, (short) 1, (short) 0xABCD));
        putS(Util.getShort(x, (short) 1));
        put(x[1]);
        put(x[2]);
        putS(Util.makeShort((byte) 0x80, (byte) 0x01));
        putS(Util.makeShort((byte) 0x01, (byte) 0xFF));
        putS(Util.arrayCopy(STAB, (short) 0, x, (short) 0, (short) STAB.length));
        put(x[5]);
        try {
            putS(Util.arrayCopy(x, (short) 0, STAB, (short) 0, (short) 1));
        } catch (Exception e) {
            exc(e);
        }
        put(STAB[0]);
    }

    /* ------------------------------------------------------------ 15 JCSystem */

    private void system() {
        putS(JCSystem.getVersion());
        put(b(JCSystem.isObjectDeletionSupported()));
        put(JCSystem.getTransactionDepth());
        put(JCSystem.isTransient(tReset));
        put(JCSystem.isTransient(tDeselect));
        put(JCSystem.isTransient(pers));
        put(JCSystem.isTransient(STAB));
        try {
            put(JCSystem.isTransient(null));
        } catch (Exception e) {
            exc(e);
        }
        AID me = JCSystem.getAID();
        put(b(me == JCSystem.getAID()));
        byte l = me.getBytes(scr, (short) 0);
        put(l);
        put(b(JCSystem.lookupAID(scr, (short) 0, l) == me));
        put(b(me.equals(scr, (short) 0, l)));
        put(b(me.partialEquals(scr, (short) 0, (byte) 5)));
        put(b(me.RIDEquals(me)));
        scr[(short) (l - 1)] ^= 0x55;
        put(b(JCSystem.lookupAID(scr, (short) 0, l) == null));
        try {
            put(b(JCSystem.lookupAID(scr, (short) 0, (byte) 3) == null));
        } catch (Exception e) {
            exc(e);
        }
        put(JCSystem.getAssignedChannel());
        put(b(JCSystem.getPreviousContextAID() == null));
        put(b(JCSystem.isAppletActive(me)));
        Shareable s = JCSystem.getAppletShareableInterfaceObject(me, (byte) 1);
        put((byte) (s == null ? 0 : (s == this ? 2 : 1)));
        put(b(JCSystem.getAppletShareableInterfaceObject(me, (byte) 2) == null));
        try {
            JCSystem.makeTransientByteArray((short) 2, (byte) 3);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            JCSystem.makeTransientByteArray((short) (st[1] - 1), JCSystem.CLEAR_ON_RESET);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            JCSystem.makeTransientObjectArray((short) 1, (byte) 0);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        /* informational (card dependent) */
        putS(JCSystem.getMaxCommitCapacity());
        putS(JCSystem.getUnusedCommitCapacity());
        putS(JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
        putS(JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
        putS(JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
    }

    /* ------------------------------------------------------------ 16 transactions */

    private void transactions() {
        fieldT = (short) 5;
        Util.arrayFillNonAtomic(pers, (short) 0, (short) 12, (byte) 0);
        pers[0] = (byte) 1;
        tDeselect[1] = (byte) 0x11;
        objRef = null;
        byte[] loc = null;
        try {
            JCSystem.beginTransaction();
            put(JCSystem.getTransactionDepth());
            try {
                JCSystem.beginTransaction();
                ok();
            } catch (Exception e) {
                exc(e);
            }
            fieldT = (short) 9;
            pers[0] = (byte) 2;
            Util.arrayCopy(STAB, (short) 0, pers, (short) 1, (short) 2);
            Util.arrayCopyNonAtomic(STAB, (short) 0, pers, (short) 4, (short) 2);
            Util.arrayFillNonAtomic(pers, (short) 7, (short) 2, (byte) 0x55);
            Util.setShort(pers, (short) 10, (short) 0x6666);
            tDeselect[1] = (byte) 0x66;
            objRef = new byte[2];
            loc = (byte[]) objRef;
            JCSystem.abortTransaction();
            put(JCSystem.getTransactionDepth());
            putS(fieldT);
            for (short i = 0; i < 12; i++)
                put(pers[i]);
            put(tDeselect[1]);
            put(b(objRef == null));
            put(b(loc == null));
            try {
                putS((short) loc.length);
            } catch (Exception e) {
                exc(e);
            }
        } catch (Exception e) {
            exc(e);
        }
        try {
            JCSystem.abortTransaction();
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            JCSystem.commitTransaction();
            ok();
        } catch (Exception e) {
            exc(e);
        }
        JCSystem.beginTransaction();
        fieldT = (short) 11;
        pers[0] = (byte) 3;
        JCSystem.commitTransaction();
        putS(fieldT);
        put(pers[0]);
        put(JCSystem.getTransactionDepth());
        objRef = null;
    }

    /* ------------------------------------------------------------ 19 OwnerPIN */

    private void tries() {
        put(pin.getTriesRemaining());
    }

    private void pins() {
        pin.update(PINV, (short) 0, (byte) 4);
        tries();
        put(b(pin.isValidated()));
        put(b(pin.check(PINV, (short) 0, (byte) 4)));
        put(b(pin.isValidated()));
        tries();
        put(b(pin.check(PINBAD, (short) 0, (byte) 4)));
        put(b(pin.isValidated()));
        tries();
        put(b(pin.check(PINV, (short) 0, (byte) 3)));
        tries();
        put(b(pin.check(PINV, (short) 0, (byte) 5)));
        tries();
        pin.resetAndUnblock();
        tries();
        try {
            put(b(pin.check(PINV, (short) 0, (byte) 9)));
        } catch (Exception e) {
            exc(e);
        }
        tries();
        pin.resetAndUnblock();
        put(b(pin.check(PINBAD, (short) 0, (byte) 4)));
        put(b(pin.check(PINBAD, (short) 0, (byte) 4)));
        put(b(pin.check(PINBAD, (short) 0, (byte) 4)));
        tries();
        put(b(pin.check(PINBAD, (short) 0, (byte) 4)));
        tries();
        put(b(pin.check(PINV, (short) 0, (byte) 4)));
        put(b(pin.isValidated()));
        pin.reset();
        tries();
        pin.resetAndUnblock();
        tries();
        put(b(pin.check(PINV, (short) 0, (byte) 4)));
        pin.reset();
        put(b(pin.isValidated()));
        tries();
        try {
            pin.update(PINV, (short) 0, (byte) 9);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        tries();
        try {
            put(b(pin.check(null, (short) 0, (byte) 4)));
        } catch (Exception e) {
            exc(e);
        }
        tries();
        try {
            put(b(pin.check(PINV, (short) 10, (byte) 4)));
        } catch (Exception e) {
            exc(e);
        }
        tries();
        try {
            pin.update(PINV, (short) 10, (byte) 4);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        pin.update(PINV, (short) 0, (byte) 4);
        tries();
        put(b(pin.check(PINV, (short) 0, (byte) 4)));
        pin.update(PINV, (short) 0, (byte) 4);
        put(b(pin.isValidated()));
    }

    /* ------------------------------------------------------------ 1A algorithms */

    private void md(byte alg) {
        try {
            MessageDigest.getInstance(alg, false);
            ok();
        } catch (Exception e) {
            exc(e);
        }
    }

    private void ci(byte alg) {
        try {
            Cipher.getInstance(alg, false);
            ok();
        } catch (Exception e) {
            exc(e);
        }
    }

    private void sig(byte alg) {
        try {
            Signature.getInstance(alg, false);
            ok();
        } catch (Exception e) {
            exc(e);
        }
    }

    private void key(byte type, short len) {
        try {
            KeyBuilder.buildKey(type, len, false);
            ok();
        } catch (Exception e) {
            exc(e);
        }
    }

    private void avail() {
        md(MessageDigest.ALG_SHA);
        md(MessageDigest.ALG_MD5);
        md(MessageDigest.ALG_RIPEMD160);
        md(MessageDigest.ALG_SHA_256);
        md(MessageDigest.ALG_SHA_384);
        md(MessageDigest.ALG_SHA_512);
        md((byte) 0x55);
        try {
            RandomData.getInstance(RandomData.ALG_PSEUDO_RANDOM);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        ci(Cipher.ALG_DES_CBC_NOPAD);
        ci(Cipher.ALG_DES_ECB_NOPAD);
        ci(Cipher.ALG_DES_CBC_ISO9797_M2);
        ci(Cipher.ALG_RSA_PKCS1);
        ci(Cipher.ALG_RSA_NOPAD);
        ci(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD);
        ci(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD);
        ci(Cipher.ALG_AES_CBC_ISO9797_M2);
        sig(Signature.ALG_DES_MAC8_NOPAD);
        sig(Signature.ALG_DES_MAC8_ISO9797_1_M2_ALG3);
        sig(Signature.ALG_AES_MAC_128_NOPAD);
        sig(Signature.ALG_RSA_SHA_PKCS1);
        sig(Signature.ALG_ECDSA_SHA);
        sig(Signature.ALG_ECDSA_SHA_256);
        sig(Signature.ALG_HMAC_SHA_256);
        key(KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_2KEY);
        key(KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_3KEY);
        key(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128);
        key(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_192);
        key(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256);
        key(KeyBuilder.TYPE_AES, (short) 100);
        key(KeyBuilder.TYPE_RSA_PUBLIC, KeyBuilder.LENGTH_RSA_1024);
        key(KeyBuilder.TYPE_RSA_CRT_PRIVATE, KeyBuilder.LENGTH_RSA_2048);
        key(KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256);
        key(KeyBuilder.TYPE_HMAC, KeyBuilder.LENGTH_HMAC_SHA_256_BLOCK_64);
        try {
            KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH, false);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            Checksum.getInstance(Checksum.ALG_ISO3309_CRC16, false);
            ok();
        } catch (Exception e) {
            exc(e);
        }
        if (JCSystem.isObjectDeletionSupported())
            JCSystem.requestObjectDeletion();
    }

    /* ------------------------------------------------------------ 1B crypto */

    private void crypto(APDU apdu, byte p1, byte p2) {
        byte[] buf = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();
        short d = ISO7816.OFFSET_CDATA;
        try {
            switch (p1) {
            case 0: /* SHA-256 one shot */
                ok();
                st[0] += sha.doFinal(buf, d, len, out, st[0]);
                break;
            case 1: { /* SHA-256 in pieces of P2 bytes */
                short o = 0;
                while ((short) (len - o) > p2) {
                    sha.update(buf, (short) (d + o), p2);
                    o += p2;
                }
                ok();
                st[0] += sha.doFinal(buf, (short) (d + o), (short) (len - o), out, st[0]);
                break;
            }
            case 2: /* reset after a partial update */
                sha.update(buf, d, len);
                sha.reset();
                ok();
                st[0] += sha.doFinal(buf, d, (short) 0, out, st[0]);
                put(sha.getAlgorithm());
                put(sha.getLength());
                break;
            case 3: /* AES-128 ECB encrypt */
                k128.setKey(K, (short) 0);
                ecb.init(k128, Cipher.MODE_ENCRYPT);
                ok();
                st[0] += ecb.doFinal(buf, d, len, out, st[0]);
                break;
            case 4: /* AES-128 ECB decrypt */
                k128.setKey(K, (short) 0);
                ecb.init(k128, Cipher.MODE_DECRYPT);
                ok();
                st[0] += ecb.doFinal(buf, d, len, out, st[0]);
                break;
            case 5: /* AES-256 ECB encrypt */
                k256.setKey(K, (short) 0);
                ecb.init(k256, Cipher.MODE_ENCRYPT);
                ok();
                st[0] += ecb.doFinal(buf, d, len, out, st[0]);
                break;
            case 6: /* AES-128 CBC encrypt, IV = first 16 bytes */
                k128.setKey(K, (short) 0);
                cbc.init(k128, Cipher.MODE_ENCRYPT, buf, d, (short) 16);
                ok();
                st[0] += cbc.doFinal(buf, (short) (d + 16), (short) (len - 16), out, st[0]);
                break;
            case 7: /* AES-128 CBC zero IV, update(16) + doFinal(rest), then again (IV back) */
                k128.setKey(K, (short) 0);
                cbc.init(k128, Cipher.MODE_ENCRYPT);
                ok();
                st[0] += cbc.update(buf, d, (short) 16, out, st[0]);
                st[0] += cbc.doFinal(buf, (short) (d + 16), (short) (len - 16), out, st[0]);
                st[0] += cbc.doFinal(buf, d, (short) 16, out, st[0]);
                break;
            case 8: /* not a block multiple */
                k128.setKey(K, (short) 0);
                ecb.init(k128, Cipher.MODE_ENCRYPT);
                putS(ecb.doFinal(buf, d, len, out, (short) 100));
                break;
            case 9: { /* key states */
                AESKey k = k128;
                k.clearKey();
                put(b(k.isInitialized()));
                putS(k.getSize());
                put(k.getType());
                try {
                    ecb.init(k, Cipher.MODE_ENCRYPT);
                    ok();
                } catch (Exception e) {
                    exc(e);
                }
                k.setKey(K, (short) 0);
                put(b(k.isInitialized()));
                put(k.getKey(scr, (short) 0));
                put(scr[15]);
                put(ecb.getAlgorithm());
                try {
                    ecb.init(k, (byte) 7);
                    ok();
                } catch (Exception e) {
                    exc(e);
                }
                try {
                    k.setKey(K, (short) 20);
                    ok();
                } catch (Exception e) {
                    exc(e);
                }
                break;
            }
            case 10: { /* update(20) then doFinal(12) */
                k128.setKey(K, (short) 0);
                ecb.init(k128, Cipher.MODE_ENCRYPT);
                short n1 = ecb.update(buf, d, (short) 20, scr, (short) 0);
                short n2 = ecb.doFinal(buf, (short) (d + 20), (short) 12, scr, n1);
                putS(n1);
                putS(n2);
                Util.arrayCopyNonAtomic(scr, (short) 0, out, st[0], (short) (n1 + n2));
                st[0] += (short) (n1 + n2);
                break;
            }
            case 11: /* random data of P2 bytes into a 64-byte array */
                rnd.generateData(scr, (short) 0, p2);
                ok();
                break;
            case 12: /* doFinal without init */
                Cipher c = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
                putS(c.doFinal(buf, d, (short) 16, out, (short) 100));
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
        } catch (Exception e) {
            exc(e);
        }
    }

    /* ------------------------------------------------------------ 1C APDU */

    private void apduTests(APDU apdu, byte p1, byte p2) {
        byte[] buf = apdu.getBuffer();
        switch (p1) {
        case 0: { /* incoming: states and lengths */
            byte s0 = apdu.getCurrentState();
            short n = apdu.setIncomingAndReceive();
            byte s1 = apdu.getCurrentState();
            short tot = n;
            short more = 0;
            while (apdu.getCurrentState() == APDU.STATE_PARTIAL_INCOMING) {
                more = apdu.receiveBytes(ISO7816.OFFSET_CDATA);
                tot += more;
            }
            byte s2 = apdu.getCurrentState();
            short sum = 0;
            for (short i = 0; i < n; i++)
                sum += (short) (buf[(short) (ISO7816.OFFSET_CDATA + i)] & 0xFF);
            short le = apdu.setOutgoing();
            byte s3 = apdu.getCurrentState();
            buf[0] = s0;
            Util.setShort(buf, (short) 1, n);
            buf[3] = s1;
            Util.setShort(buf, (short) 4, tot);
            buf[6] = s2;
            Util.setShort(buf, (short) 7, le);
            buf[9] = s3;
            Util.setShort(buf, (short) 10, sum);
            apdu.setOutgoingLength((short) 12);
            apdu.sendBytes((short) 0, (short) 12);
            return;
        }
        case 1: { /* case 2: setOutgoing / setOutgoingLength(P2) */
            short le = apdu.setOutgoing();
            short n = (short) (p2 & 0xFF);
            try {
                apdu.setOutgoingLength(n);
            } catch (APDUException e) {
                ISOException.throwIt((short) (0x6F00 | e.getReason()));
            }
            for (short i = 0; i < n; i++)
                buf[i] = (byte) i;
            if (n >= 2)
                Util.setShort(buf, (short) 0, le);
            apdu.sendBytes((short) 0, n);
            return;
        }
        case 2: { /* properties */
            short o = 0;
            buf[o++] = APDU.getProtocol();
            buf[o++] = apdu.getNAD();
            buf[o++] = APDU.getCLAChannel();
            Util.setShort(buf, o, APDU.getInBlockSize());
            o += 2;
            Util.setShort(buf, o, APDU.getOutBlockSize());
            o += 2;
            buf[o++] = b(apdu.isCommandChainingCLA());
            buf[o++] = b(apdu.isSecureMessagingCLA());
            buf[o++] = b(apdu.isISOInterindustryCLA());
            buf[o++] = b(APDU.getCurrentAPDU() == apdu);
            buf[o++] = b(APDU.getCurrentAPDUBuffer() == buf);
            buf[o++] = apdu.getCurrentState();
            buf[o++] = (byte) buf.length;
            buf[o++] = (byte) (buf.length >> 8);
            apdu.setOutgoingAndSend((short) 0, o);
            return;
        }
        case 3: /* two sendBytes */
            apdu.setOutgoing();
            apdu.setOutgoingLength((short) 8);
            for (short i = 0; i < 8; i++)
                buf[i] = (byte) (0xA0 + i);
            apdu.sendBytes((short) 0, (short) 3);
            buf[3] = apdu.getCurrentState();
            apdu.sendBytes((short) 3, (short) 5);
            return;
        case 4: { /* sendBytesLong of P2 bytes */
            short n = (short) (p2 & 0xFF);
            byte[] src = new byte[n];
            for (short i = 0; i < n; i++)
                src[i] = (byte) i;
            apdu.setOutgoing();
            apdu.setOutgoingLength(n);
            apdu.sendBytesLong(src, (short) 0, n);
            return;
        }
        case 5: /* waitExtension */
            apdu.waitExtension();
            buf[0] = (byte) 0x55;
            buf[1] = apdu.getCurrentState();
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            return;
        case 6: { /* setOutgoingNoChaining, P2 bytes (0 = 256) */
            short n = (short) (p2 & 0xFF);
            if (n == 0)
                n = 256;
            short le = apdu.setOutgoingNoChaining();
            apdu.setOutgoingLength(n);
            for (short i = 0; i < n; i++)
                buf[i] = (byte) i;
            Util.setShort(buf, (short) 0, le);
            apdu.sendBytes((short) 0, n);
            return;
        }
        case 7: /* receive and send nothing */
            apdu.setIncomingAndReceive();
            return;
        case 8: /* setOutgoingAndSend of P2 bytes whatever Le is */
            for (short i = 0; i < (short) (p2 & 0xFF); i++)
                buf[i] = (byte) (0x30 + i);
            apdu.setOutgoingAndSend((short) 0, (short) (p2 & 0xFF));
            return;
        case 9: { /* incoming length and offset (2.2.2) */
            short n = apdu.setIncomingAndReceive();
            short il = apdu.getIncomingLength();
            short oc = apdu.getOffsetCdata();
            Util.setShort(buf, (short) 0, n);
            Util.setShort(buf, (short) 2, il);
            Util.setShort(buf, (short) 4, oc);
            apdu.setOutgoingAndSend((short) 0, (short) 6);
            return;
        }
        case 10: /* setOutgoing twice */
            apdu.setOutgoing();
            try {
                apdu.setOutgoing();
                buf[0] = 0;
            } catch (APDUException e) {
                buf[0] = (byte) e.getReason();
            }
            apdu.setOutgoingLength((short) 1);
            apdu.sendBytes((short) 0, (short) 1);
            return;
        case 11: /* receive twice */
            apdu.setIncomingAndReceive();
            try {
                apdu.setIncomingAndReceive();
                buf[0] = 0;
            } catch (APDUException e) {
                buf[0] = (byte) e.getReason();
            }
            apdu.setOutgoingAndSend((short) 0, (short) 1);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    /* ------------------------------------------------------------ 1D uncaught */

    private void uncaught(APDU apdu, byte p1) {
        byte[] buf = apdu.getBuffer();
        switch (p1) {
        case 1: ISOException.throwIt((short) 0x6A80); break;
        case 2: throwAioobe(scr); break;
        case 3: { Sq q = null; q.area(); break; }
        case 4: CardRuntimeException.throwIt((short) 0x1234); break;
        case 5: SystemException.throwIt(SystemException.ILLEGAL_VALUE); break;
        case 6:
            try {
                UserException.throwIt((short) 0x66);
            } catch (UserException e) {
                /* UserException is checked: rethrow as runtime via its reason */
                ISOException.throwIt((short) (0x6F00 | e.getReason()));
            }
            break;
        case 7: /* data sent, then an exception */
            buf[0] = 1;
            buf[1] = 2;
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            ISOException.throwIt((short) 0x6A80);
            break;
        case 8: ISOException.throwIt((short) 0x9000); break;
        case 9: /* data with a warning */
            buf[0] = 3;
            buf[1] = 4;
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            ISOException.throwIt((short) 0x6283);
            break;
        case 10: ISOException.throwIt((short) 0x0000); break;
        case 11: { short z = st[1]; z = (short) (1 / z); buf[0] = (byte) z; break; }
        case 12: { /* uncaught APDUException */
            apdu.setOutgoing();
            apdu.setOutgoing();
            break;
        }
        case 13: ISOException.throwIt((short) 0x6100); break;
        case 14: ISOException.throwIt((short) 0x6C10); break;
        case 15: { Object o = new Sq((short) 1); Rect r = (Rect) o; r.area(); break; }
        case 16: CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM); break;
        case 17: ISOException.throwIt((short) 0x9001); break;
        case 18: ISOException.throwIt((short) 0x6283); break;
        default:
            return; /* nothing sent: plain 9000 */
        }
    }

    /* ------------------------------------------------------------ 22 temporaries */

    private void temporaries(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        try {
            objRef = apdu;
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            objRef = buf;
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            sObj = apdu;
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            Object[] arr = new Object[1];
            arr[0] = buf;
            ok();
        } catch (Exception e) {
            exc(e);
        }
        try {
            objRef = JCSystem.getAID();
            ok();
        } catch (Exception e) {
            exc(e);
        }
        Object local = buf;
        put(b(local == buf));
        objRef = null;
        sObj = null;
    }
}
