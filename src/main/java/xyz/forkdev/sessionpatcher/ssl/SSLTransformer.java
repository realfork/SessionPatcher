package xyz.forkdev.sessionpatcher.ssl;

import net.minecraft.launchwrapper.IClassTransformer;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;

public class SSLTransformer implements IClassTransformer {
    @Override
    public byte[] transform(String name, String transformedName, byte[] basicClass) {
        if (!name.equals("com.mojang.authlib.HttpAuthenticationService")) return basicClass;

        // Read class
        ClassNode node = new ClassNode();
        ClassReader reader = new ClassReader(basicClass);
        reader.accept(node, 0);

        // Patch SSL
        for (MethodNode methodNode : node.methods) {
            if (methodNode.name.equals("createUrlConnection") && methodNode.desc.equals("(Ljava/net/URL;)Ljava/net/HttpURLConnection;")) patchSSL(methodNode);
        }

        // Write class bytes
        ClassWriter writer = new ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    private void patchSSL(MethodNode method) {
        int connectionVar = -1; // local var
        AbstractInsnNode targetNode = null; // node to insert at
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn.getOpcode() == Opcodes.ASTORE) {
                VarInsnNode varInsn = (VarInsnNode) insn;

                AbstractInsnNode castNode = insn.getPrevious();
                if (castNode == null) continue;

                AbstractInsnNode invokeNode = castNode.getPrevious();
                if (invokeNode != null && invokeNode.getOpcode() == Opcodes.INVOKEVIRTUAL) {
                    MethodInsnNode methodInsn = (MethodInsnNode) invokeNode;
                    if (methodInsn.name.equals("openConnection")) {
                        targetNode = insn;
                        connectionVar = varInsn.var;
                        break;
                    }
                }
            }
        }

        if (targetNode == null || connectionVar == -1) return; // connection not found, skip

        InsnList patch = new InsnList();
        LabelNode skipLabel = new LabelNode();

        // Check HTTPS
        patch.add(new VarInsnNode(Opcodes.ALOAD, connectionVar));
        patch.add(new TypeInsnNode(Opcodes.INSTANCEOF, "javax/net/ssl/HttpsURLConnection"));
        patch.add(new JumpInsnNode(Opcodes.IFEQ, skipLabel)); // skip if not https

        // Cast to HTTPS
        patch.add(new VarInsnNode(Opcodes.ALOAD, connectionVar));
        patch.add(new TypeInsnNode(Opcodes.CHECKCAST, "javax/net/ssl/HttpsURLConnection"));

        // Set SSL context
        patch.add(new FieldInsnNode(Opcodes.GETSTATIC, "xyz/forkdev/sessionpatcher/ssl/PatchedSSL", "sslContext", "Ljavax/net/ssl/SSLContext;"));
        patch.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "javax/net/ssl/SSLContext", "getSocketFactory", "()Ljavax/net/ssl/SSLSocketFactory;", false));
        patch.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "javax/net/ssl/HttpsURLConnection", "setSSLSocketFactory", "(Ljavax/net/ssl/SSLSocketFactory;)V", false));
        patch.add(skipLabel);

        method.instructions.insert(targetNode, patch);
    }
}