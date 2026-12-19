package cc.astralclient.bootstrap;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

public final class AstralBootstrapAgent {
    private static final String PROTOCOL_PKG = "cc.astralclient.bootstrap.protocol";
    private static final String TARGET_CLASS = "net/fabricmc/loader/impl/discovery/ModDiscoverer";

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
                    ClassReader cr = new ClassReader(classfileBuffer);
                    ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
                    ClassVisitor cv = new ClassVisitor(Opcodes.ASM9, cw) {
                        @Override
                        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
                            if ("discoverMods".equals(name)) {
                                return new MethodVisitor(Opcodes.ASM9, mv) {
                                    @Override
                                    public void visitCode() {
                                        super.visitCode();
                                        mv.visitVarInsn(Opcodes.ALOAD, 0);
                                        mv.visitMethodInsn(
                                                Opcodes.INVOKESTATIC,
                                                "cc/astralclient/bootstrap/AstralMemModHook",
                                                "register",
                                                "(Ljava/lang/Object;)V",
                                                false
                                        );
                                    }
                                };
                            }
                            return mv;
                        }
                    };
                    cr.accept(cv, 0);
                    return cw.toByteArray();
                } catch (Throwable t) {
                    System.err.println("[astral-bootstrap] Failed transforming ModDiscoverer: " + t);
                    t.printStackTrace(System.err);
                    return null;
                }
            }
        });
    }
}
