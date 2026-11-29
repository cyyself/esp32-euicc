package com.esp32euicc.test;

import javacard.framework.*;

class Helper extends Base {
    static final byte[] TABLE = {10, 20, 30, 40, 50};
    private short seed;
    private short[] hist;

    Helper(short seed) {
        super((short) 3);
        this.seed = seed;
        hist = new short[4];
    }

    short compute(byte[] b, short off, short len) {
        short sum = 0;
        for (short i = 0; i < len; i++) {
            sum += (short) (b[(short) (off + i)] & 0xFF);
            sum ^= (short) (i << 3);
        }
        hist[(short) (sum & 3)]++;
        return (short) (sum + weight() + seed);
    }

    short mix(byte p) {
        switch (p) {
        case 0: return (short) 0x1111;
        case 1: return (short) (seed * 3);
        case 2: return (short) ((short) (-seed) >> 1);
        case 3: return (short) ((short) (seed << 12) >> 4);
        case 10: return (short) (hist[0] + hist[1] + hist[2] + hist[3]);
        case 100: return base;
        default: return (short) (p % 5);
        }
    }

    short weight() {
        return (short) (super.weight() * 2);
    }

    void fail() {
        CardRuntimeException.throwIt((short) 0x1234);
    }
}
