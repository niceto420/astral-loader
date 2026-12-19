package cc.astralclient.bootstrap;

public final class AstralGuardNative {
    private static final StackWalker W = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static volatile long g;
    private static volatile long m = 0x517C_C1B7_2722_0A95L;

    private AstralGuardNative() {}

    public static native long deriveKey(long salt);

    public static long runtimeMask() {
        return m;
    }

    static native long r();

    static native boolean a(long gate);

    static native boolean b(long gate, String path);

    static native boolean c(long gate, String path);

    static native long d(long gate, String path);

    static native byte[] e(long gate, String path);

    static native String[] f(long gate, String path);

    static void syncMask() {
        m = r();
    }

    private static boolean chk() {
        Class<?> caller = W.walk(s -> s.skip(2).map(StackWalker.StackFrame::getDeclaringClass).findFirst().orElse(null));
        if (caller == null || caller.getClassLoader() != null) {
            return false;
        }
        return caller == MemFs.class
                || caller == MemFs.D.class
                || caller == MemUrl.class
                || caller == MemUrl.A.class
                || caller == MemHook.class;
    }

    static boolean ok() {
        long t = g;
        return t != 0L && chk() && a(t);
    }

    static boolean ex(String p) {
        long t = g;
        return t != 0L && chk() && b(t, p);
    }

    static boolean dir(String p) {
        long t = g;
        return t != 0L && chk() && c(t, p);
    }

    static long sz(String p) {
        long t = g;
        return (t != 0L && chk()) ? d(t, p) : -1L;
    }

    static byte[] rd(String p) {
        long t = g;
        return (t != 0L && chk()) ? e(t, p) : null;
    }

    static String[] ls(String p) {
        long t = g;
        return (t != 0L && chk()) ? f(t, p) : null;
    }
}
