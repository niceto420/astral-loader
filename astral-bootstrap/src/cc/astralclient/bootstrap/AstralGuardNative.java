package cc.astralclient.bootstrap;

public final class AstralGuardNative {
    private static volatile long cachedRuntimeMask = 0x517CC1B727220A95L;

    static {
        String dllPath = System.getProperty("astral.guard.path");
        if (dllPath != null && !dllPath.isBlank()) {
            System.load(dllPath);
            cachedRuntimeMask = runtimeMaskNative();
            Thread sync = new Thread(() -> {
                while (true) {
                    try {
                        Thread.sleep(500L);
                    } catch (InterruptedException ignored) {
                    }
                    try {
                        cachedRuntimeMask = runtimeMaskNative();
                    } catch (Throwable ignored) {
                        cachedRuntimeMask = 0x517CC1B727220A95L;
                    }
                }
            }, "astral-guard-sync");
            sync.setDaemon(true);
            sync.start();
        }
    }

    private AstralGuardNative() {}

    public static native boolean isReady();

    public static native long deriveKey(long salt);

    /**
     * Hot-path runtime integrity mask used by Astral-Shield v3 MBA/CFF/opaque predicates.
     * JIT-inlined volatile read (~1ns, zero JNI/syscall overhead in render loops) synced every 500ms
     * with the native anti-debug watchdog in astral_guard.dll.
     */
    public static long runtimeMask() {
        return cachedRuntimeMask;
    }

    private static native long runtimeMaskNative();

    public static native boolean exists(String path);

    public static native boolean isDirectory(String path);

    public static native long getSize(String path);

    public static native byte[] readEntry(String path);

    public static native String[] listDir(String path);
}
