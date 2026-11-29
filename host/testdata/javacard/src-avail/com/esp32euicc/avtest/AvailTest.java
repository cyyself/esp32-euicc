package com.esp32euicc.avtest;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.ISO7816;
import javacard.framework.Shareable;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveHandlerSystem;
import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;

/**
 * Test applet: registers EVENT_PROACTIVE_HANDLER_AVAILABLE in install(), so the toolkit
 * runtime has work for it at the end of its own installation (which must not run Java
 * code inside the installation).  processToolkit: DISPLAY TEXT "Ready".
 */
public class AvailTest extends Applet implements ToolkitInterface, ToolkitConstants {
    private static final byte[] READY = {'R', 'e', 'a', 'd', 'y'};

    public static void install(byte[] b, short off, byte len) {
        AvailTest a = new AvailTest();
        a.register(b, (short) (off + 1), b[off]);
        ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
        reg.setEvent(EVENT_PROACTIVE_HANDLER_AVAILABLE);
    }

    public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
        if (clientAID == null && parameter == (byte) 1)
            return this;
        return null;
    }

    public void process(APDU apdu) {
        if (selectingApplet())
            return;
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }

    public void processToolkit(short event) {
        if (event == EVENT_PROACTIVE_HANDLER_AVAILABLE) {
            ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
            ph.initDisplayText((byte) 0x80, (byte) 0x04, READY, (short) 0, (short) READY.length);
            ph.send();
        }
    }
}
