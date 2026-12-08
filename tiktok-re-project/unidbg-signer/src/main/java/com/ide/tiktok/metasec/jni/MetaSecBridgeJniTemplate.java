package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;

/**
 * TikTok libmetasec_ov.so-specific JNI Bridge Template:
 * - ms/bd/o/k->b(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;
 * - com/bytedance/mobsec/metasec/ov/MS->b(...)
 * - Android 14 tracker void callbacks (Bill/Louis/Zeoy/Francies & ms/bd/o/*->*(...)V)
 */
public final class MetaSecBridgeJniTemplate implements JniMockTemplate {
    private static final String NAME = "MetaSecBridgeJniTemplate";
    private static final int CB_GET_VERSION = 0x1000011;
    private static final int CB_GET_APK_PATH = 0x1000001;

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public void register(ModularJniRouter r, JniMockContext ctx) {
        // No-op void trackers (including Android 14 ms/bd/o/c5->a(Method)V)
        r.onVoidMethodMatching(NAME, sig -> sig.contains("->Bill()V")
                        || sig.contains("->Louis()V")
                        || sig.contains("->Zeoy()V")
                        || sig.contains("->Francies()V")
                        || (sig.startsWith("ms/bd/o/") && sig.endsWith(")V")),
                (vm, c, s, a) -> JniDispatchResult.handled(null));

        // MetaSec native -> Java callback bridge
        r.onStaticObjectMethodMatching(NAME,
                sig -> sig.startsWith("ms/bd/o/k->b(IIJLjava/lang/String;Ljava/lang/Object;)")
                        || sig.startsWith("com/bytedance/mobsec/metasec/ov/MS->b(IIJLjava/lang/String;Ljava/lang/Object;)"),
                (vm, c, s, args) -> {
                    int opcode = args.getIntArg(0);
                    long handle = args.getLongArg(2);
                    StringObject str = (StringObject) args.getObjectArg(3);
                    DvmObject<?> obj = args.getObjectArg(4);

                    if (handle != 0L && handle != -1L) {
                        ctx.sessionHandle().set(handle);
                        return JniDispatchResult.handled(DvmBoolean.valueOf((VM) vm, true));
                    }
                    if (opcode == 16777279) {
                        return JniDispatchResult.handled(DvmBoolean.valueOf((VM) vm, true));
                    }
                    if (opcode == 0x1000034) {
                        return JniDispatchResult.handled(DvmBoolean.valueOf((VM) vm, false));
                    }
                    if (opcode == 0x1000033) {
                        return JniDispatchResult.handled(null);
                    }
                    if (opcode == CB_GET_VERSION) {
                        return JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().appVersion));
                    }
                    if (opcode == CB_GET_APK_PATH) {
                        return JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().androidBaseApkPath()));
                    }
                    if (opcode == 0x10003) {
                        return JniDispatchResult.handled(new StringObject((VM) vm, ""));
                    }
                    if (opcode == 0x1000022) {
                        String key = obj instanceof StringObject ? ((StringObject) obj).getValue() : "";
                        String got = ctx.prefStore().get(key);
                        return JniDispatchResult.handled(got == null ? null : new StringObject((VM) vm, got));
                    }
                    if (opcode == 16777251 || opcode == 0x1000023) {
                        String packed = str == null ? "" : str.getValue();
                        String value = obj instanceof StringObject ? ((StringObject) obj).getValue() : "";
                        String key = packed;
                        int bar = packed.indexOf('|');
                        if (bar >= 0 && bar + 1 < packed.length()) {
                            key = packed.substring(bar + 1);
                        }
                        ctx.prefStore().put(key, value == null ? "" : value);
                        return JniDispatchResult.handled(null);
                    }
                    return JniDispatchResult.handled(null);
                });
    }
}
