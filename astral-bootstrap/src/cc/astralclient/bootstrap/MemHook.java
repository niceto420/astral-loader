package cc.astralclient.bootstrap;

import java.io.FileOutputStream;
import java.io.PrintStream;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;

public final class MemHook {
    private static final ClassDesc HOOK_OWNER = ClassDesc.of("cc.astralclient.bootstrap.MemHook");
    private static final MethodTypeDesc HOOK_DESC = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_Object);
    private static final AtomicBoolean DONE = new AtomicBoolean(false);

    private MemHook() {}

    static void init(String logPath) {
        if (logPath != null && !logPath.isEmpty()) {
            try {
                PrintStream ps = new PrintStream(new FileOutputStream(logPath), true, StandardCharsets.UTF_8);
                System.setOut(ps);
                System.setErr(ps);
            } catch (Throwable ignored) {
            }
        }
        MemUrl.bind();
        AstralGuardNative.syncMask();
        Thread wd = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(500L);
                } catch (InterruptedException ignored) {
                }
                AstralGuardNative.syncMask();
            }
        }, "astral-wd");
        wd.setDaemon(true);
        wd.start();
    }

    static byte[] tx(byte[] raw) {
        try {
            ClassFile cf = ClassFile.of();
            ClassModel model = cf.parse(raw);
            return cf.transformClass(model, ClassTransform.transformingMethodBodies(
                    mm -> mm.methodName().equalsString("discoverMods"),
                    new T()
            ));
        } catch (Throwable t) {
            return null;
        }
    }

    public static void reg(Object discoverer) {
        if (discoverer == null || !DONE.compareAndSet(false, true)) {
            return;
        }
        if (!"net.fabricmc.loader.impl.discovery.ModDiscoverer".equals(discoverer.getClass().getName())) {
            return;
        }
        if (!AstralGuardNative.ok()) {
            return;
        }
        try {
            ClassLoader cl = discoverer.getClass().getClassLoader();
            Class<?> finderIface = Class.forName(
                    "net.fabricmc.loader.impl.discovery.ModCandidateFinder",
                    false,
                    cl
            );
            Object finder = Proxy.newProxyInstance(cl, new Class<?>[]{finderIface}, new P());
            Method addFinder = discoverer.getClass().getMethod("addCandidateFinder", finderIface);
            addFinder.setAccessible(true);
            addFinder.invoke(discoverer, finder);
        } catch (Throwable t) {
            t.printStackTrace(System.err);
        }
    }

    static final class T implements CodeTransform {
        @Override
        public void atStart(CodeBuilder cb) {
            cb.aload(0);
            cb.invokestatic(HOOK_OWNER, "reg", HOOK_DESC);
        }

        @Override
        public void accept(CodeBuilder cb, CodeElement element) {
            cb.with(element);
        }
    }

    static final class P implements InvocationHandler {
        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if ("findCandidates".equals(method.getName()) && args != null && args.length == 1 && args[0] != null) {
                Path memRoot = MemFs.I.getPath(URI.create("astralmem:/mod/"));
                Method accept = args[0].getClass().getMethod("accept", Path.class, boolean.class);
                accept.setAccessible(true);
                accept.invoke(args[0], memRoot, Boolean.FALSE);
            }
            return null;
        }
    }
}
