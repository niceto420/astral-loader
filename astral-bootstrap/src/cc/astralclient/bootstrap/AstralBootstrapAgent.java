package cc.astralclient.bootstrap;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

public final class AstralBootstrapAgent {
    private static final String PROTOCOL_PKG = "cc.astralclient.bootstrap.protocol";
    private static final String TARGET_CLASS = "net/fabricmc/loader/impl/discovery/ModDiscoverer";
    private static final ClassDesc HOOK_OWNER = ClassDesc.of("cc.astralclient.bootstrap.AstralMemModHook");
    private static final MethodTypeDesc HOOK_DESC = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_Object);

    private AstralBootstrapAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        String existing = System.getProperty("java.protocol.handler.pkgs");
        if (existing == null || existing.isBlank()) {
            System.setProperty("java.protocol.handler.pkgs", PROTOCOL_PKG);
        } else if (!existing.contains(PROTOCOL_PKG)) {
            System.setProperty("java.protocol.handler.pkgs", existing + "|" + PROTOCOL_PKG);
        }

        if (!AstralGuardNative.isReady()) {
            System.err.println("[astral-bootstrap] Native guard is not initialized. Aborting.");
            System.exit(1);
            return;
        }

        inst.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(
                    ClassLoader loader,
                    String className,
                    Class<?> classBeingRedefined,
                    ProtectionDomain protectionDomain,
                    byte[] classfileBuffer
            ) {
                if (!TARGET_CLASS.equals(className)) {
                    return null;
                }
                try {
                    ClassFile cf = ClassFile.of();
                    ClassModel model = cf.parse(classfileBuffer);
                    return cf.transformClass(model, ClassTransform.transformingMethodBodies(
                            mm -> mm.methodName().equalsString("discoverMods"),
                            new CodeTransform() {
                                @Override
                                public void atStart(CodeBuilder cb) {
                                    cb.aload(0);
                                    cb.invokestatic(HOOK_OWNER, "register", HOOK_DESC);
                                }

                                @Override
                                public void accept(CodeBuilder cb, CodeElement element) {
                                    cb.with(element);
                                }
                            }
                    ));
                } catch (Throwable t) {
                    System.err.println("[astral-bootstrap] Failed transforming ModDiscoverer: " + t);
                    t.printStackTrace(System.err);
                    return null;
                }
            }
        });
    }
}
