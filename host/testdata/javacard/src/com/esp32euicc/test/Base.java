package com.esp32euicc.test;

abstract class Base {
    protected short base;

    Base(short b) {
        base = b;
    }

    short weight() {
        return base;
    }

    abstract short compute(byte[] b, short off, short len);
}
