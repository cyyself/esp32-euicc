package com.esp32euicc.jcdiff;

interface Shape {
    short area();

    short perim();
}

class Sq implements Shape {
    protected short s;

    Sq(short s) {
        this.s = s;
    }

    public short area() {
        return (short) (s * s);
    }

    public short perim() {
        return (short) (4 * s);
    }

    short weight() {
        return (short) (s + 1);
    }
}

class Rect extends Sq {
    private short w;

    Rect(short h, short w) {
        super(h);
        this.w = w;
    }

    public short area() {
        return (short) (s * w);
    }

    short weight() {
        return (short) (super.weight() * 2);
    }
}
