package com.esp32euicc.jcshare;

import javacard.framework.Shareable;

/** Shareable interface between JcDiff (server) and JcPeer (client). */
public interface JcShare extends Shareable {
    /** returns v + 1 (and counts the call in the server) */
    short ping(short v);

    /** returns an array owned by the server */
    byte[] leak();

    /** the server writes v into b[0] */
    void fill(byte[] b, short v);

    /** the server copies JCSystem.getPreviousContextAID() into out; -1 if null */
    short prev(byte[] out);
}
