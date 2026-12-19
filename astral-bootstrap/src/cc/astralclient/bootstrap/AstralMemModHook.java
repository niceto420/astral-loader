package cc.astralclient.bootstrap;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.file.Path;
import java.nio.file.Paths;

public final class AstralMemModHook {
    private AstralMemModHook() {}

    public static void register(Object discoverer) {
        if (discoverer == null || !AstralGuardNative.isReady()) {
            return;
        }
        try {
            ClassLoader cl = discoverer.getClass().getClassLoader();
            Class<?> finderIface = Class.forName(
                    "net.fabricmc.loader.impl.discovery.ModCandidateFinder",
                    false,
                    cl
            );
            Object finder = Proxy.newProxyInstance(cl, new Class<?>[]{finderIface}, (proxy, method, args) -> {
                if ("findCandidates".equals(method.getName()) && args != null && args.length == 1 && args[0] != null) {
                    Path memRoot = Paths.get(URI.create("astralmem:/mod/"));
                    Method accept = args[0].getClass().getMethod("accept", Path.class, boolean.class);
                    accept.setAccessible(true);
                    accept.invoke(args[0], memRoot, Boolean.FALSE);
                }
                return null;
            });
            Method addFinder = discoverer.getClass().getMethod("addCandidateFinder", finderIface);
            addFinder.setAccessible(true);
            addFinder.invoke(discoverer, finder);
        } catch (Throwable t) {
            System.err.println("[astral-bootstrap] Failed registering in-memory mod candidate: " + t);
            t.printStackTrace(System.err);
        }
    }
}
