package ni.dekma.plugin_guard;

public final class PluginGuardHookBridge {
    private static volatile Runnable callback;
    private static volatile Object lastSheet;

    private PluginGuardHookBridge() {}

    public static synchronized void install(ClassLoader cl) {
        install(cl, null);
    }

    public static synchronized void install(ClassLoader cl, Runnable cb) {
        callback = cb;
        PluginGuardHookCore.install(cl);
    }

    public static synchronized void uninstall() {
        PluginGuardHookCore.uninstall();
        callback = null;
        lastSheet = null;
    }

    public static Object getLastSheet() {
        return lastSheet;
    }

    public static void notifySheetCreated(Object sheet) {
        lastSheet = sheet;
        Runnable cb = callback;
        if (cb != null) {
            try {
                cb.run();
            } catch (Throwable ignored) {
            }
        }
    }
}
