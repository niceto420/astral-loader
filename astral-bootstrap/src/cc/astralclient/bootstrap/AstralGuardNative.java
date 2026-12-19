package cc.astralclient.bootstrap;

public final class AstralGuardNative {
    static {
        String dllPath = System.getProperty("astral.guard.path");
        if (dllPath != null && !dllPath.isBlank()) {
            System.load(dllPath);
        }
    }

    private AstralGuardNative() {}

    public static native boolean isReady();

    public static native long deriveKey(long salt);

    public static native long runtimeMask();

    public static native boolean exists(String path);

    public static native boolean isDirectory(String path);

    public static native long getSize(String path);

    public static native byte[] readEntry(String path);

    public static native String[] listDir(String path);
}
