package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.FloatArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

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
    private static final AtomicLong SENSOR_SEQ = new AtomicLong(0L);

    @Override
    public String name() {
        return NAME;
    }

    private static String effectiveTimeZoneDescriptor(DeviceProfileConfig p) {
        DeviceProfileConfig prof = p != null ? p : DeviceProfileConfig.loadDefault();
        return prof.effectiveTimeZoneId() + ":" + prof.effectiveTimeZoneOffsetHours();
    }

    private static String effectiveLocaleString(DeviceProfileConfig p) {
        DeviceProfileConfig prof = p != null ? p : DeviceProfileConfig.loadDefault();
        return prof.effectiveLocaleTag();
    }

    private static double sensorPhase(DeviceProfileConfig p) {
        long seq = SENSOR_SEQ.incrementAndGet();
        long nano = System.nanoTime();
        long pid = p != null ? p.effectivePid() : 1024L;
        return ((nano & 0xFFFFL) * 0.001) + (seq * 0.73) + (pid * 0.11);
    }

    private static String effectiveAccelJson(DeviceProfileConfig p) {
        int seed = Math.abs(p != null ? p.effectivePid() : 1024);
        double phase = sensorPhase(p);
        double tremorX = 0.009 * Math.sin(phase) + 0.004 * Math.cos(phase * 1.47);
        double tremorY = 0.011 * Math.cos(phase * 0.91) + 0.004 * Math.sin(phase * 1.63);
        double tremorZ = 0.008 * Math.sin(phase * 1.29);
        double ax = ((seed % 11) - 5) * 0.01 + tremorX;
        double ay = (((seed / 11) % 13) - 6) * 0.02 + tremorY;
        double az = 9.75 + ((seed % 7) * 0.01) + tremorZ;
        return String.format(Locale.US, "[%.3f,%.3f,%.3f]", ax, ay, az);
    }

    private static float[] effectiveDynamicOrientation(DeviceProfileConfig p) {
        float[] base = p != null ? p.effectiveSensorOrientation() : new float[] { 0.0f, 0.0f, 0.0f };
        double phase = sensorPhase(p);
        float dPitch = (float) (0.14 * Math.sin(phase) + 0.05 * Math.cos(phase * 1.37));
        float dRoll = (float) (0.11 * Math.cos(phase * 0.89));
        float dAz = (float) (0.09 * Math.sin(phase * 1.19));
        return new float[] { base[0] + dPitch, base[1] + dRoll, base[2] + dAz };
    }

    private static String effectiveDhcpDnsJson(DeviceProfileConfig p) {
        int seed = Math.abs(p != null ? p.effectivePid() : 1024);
        String[] publicDns = new String[] { "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9" };
        String sec = publicDns[seed % publicDns.length];
        if (p != null && p.isCellularActive()) {
            String pri = publicDns[(seed + 1) % publicDns.length];
            if (pri.equals(sec)) {
                sec = "1.0.0.1";
            }
            return "[\"" + pri + "\",\"" + sec + "\"]";
        }
        int octet = (seed % 250) + 1;
        String gw = (seed % 5 == 0) ? ("10.0." + octet + ".1") : ("192.168." + octet + ".1");
        return "[\"" + gw + "\",\"" + sec + "\"]";
    }

    public static JniDispatchResult<DvmObject<?>> handleBridgeOpcode(
            VM vm,
            JniMockContext ctx,
            int opcode,
            long handle,
            StringObject str,
            DvmObject<?> obj
    ) {
        if (opcode == 16777279) {
            return JniDispatchResult.handled(DvmBoolean.valueOf(vm, true));
        }
        if (opcode == 0x1000034 || opcode == 0x100003e) {
            return JniDispatchResult.handled(DvmBoolean.valueOf(vm, false));
        }
        if (opcode == 0x1000040) {
            DeviceProfileConfig p = ctx.profile();
            long ts = p != null ? p.effectiveFirstInstallTimeMs() : 0L;
            return JniDispatchResult.handled(DvmLong.valueOf(vm, ts));
        }
        if (opcode == 0x1000033 || opcode == 0x100001e || opcode == 0x1000032 || opcode == 0x20002 || opcode == 0x10007) {
            return JniDispatchResult.handled(null);
        }
        if (opcode == 0x1000035) {
            return JniDispatchResult.handled(new FloatArray(vm, effectiveDynamicOrientation(ctx.profile())));
        }
        if (opcode == 0x100001b || opcode == 0x1000001b || opcode == 0x100003d) {
            return JniDispatchResult.handled(vm.resolveClass("java/util/ArrayList").newObject(java.util.List.of()));
        }
        if (opcode == 0x10000001) {
            DeviceProfileConfig p = ctx.profile();
            int w = p != null ? p.widthPixels : 1080;
            int h = p != null ? p.heightPixels : 2340;
            return JniDispatchResult.handled(new StringObject(vm, w + "*" + h));
        }
        if (opcode == 0x1000000b) {
            return JniDispatchResult.handled(new IntArray(vm, new int[] { 1, 1 }));
        }
        if (opcode == 0x1000005) {
            DeviceProfileConfig p = ctx.profile();
            int dpi = p != null ? p.densityDpi : 450;
            return JniDispatchResult.handled(new StringObject(vm, String.valueOf(dpi)));
        }
        if (opcode == 0x1000009) {
            return JniDispatchResult.handled(new StringObject(vm, effectiveTimeZoneDescriptor(ctx.profile())));
        }
        if (opcode == 0x1000017) {
            DeviceProfileConfig p = ctx.profile();
            int bat = p != null ? p.effectiveBatteryLevel() : 80;
            return JniDispatchResult.handled(new StringObject(vm, String.valueOf(bat)));
        }
        if (opcode == 0x1000019) {
            return JniDispatchResult.handled(new StringObject(vm, effectiveAccelJson(ctx.profile())));
        }
        if (opcode == 0x100001a) {
            return JniDispatchResult.handled(new StringObject(vm, effectiveLocaleString(ctx.profile())));
        }
        if (opcode == 0x100001c) {
            return JniDispatchResult.handled(new StringObject(vm, effectiveDhcpDnsJson(ctx.profile())));
        }
        if (opcode == 0x100001d) {
            DeviceProfileConfig p = ctx.profile();
            boolean simReady = p != null && p.simOperator != null && !p.simOperator.isEmpty();
            return JniDispatchResult.handled(DvmBoolean.valueOf(vm, simReady));
        }
        if (opcode == 0x30001) {
            JniMockContext.HttpRelayCallback relay = ctx.httpRelayCallback();
            if (relay == null) {
                return JniDispatchResult.handled(null);
            }
            String url = str == null ? "" : str.getValue();
            byte[] body = new byte[0];
            String reqTag = "";
            if (obj instanceof ArrayObject arr) {
                DvmObject<?>[] els = (DvmObject<?>[]) arr.getValue();
                if (els != null && els.length >= 1 && els[0] instanceof ByteArray ba) {
                    body = ba.getValue() == null ? new byte[0] : ba.getValue();
                }
                if (els != null && els.length >= 2 && els[1] instanceof StringObject so) {
                    reqTag = so.getValue() == null ? "" : so.getValue();
                }
            }
            JniMockContext.HttpRelayResponse resp = relay.post(url, body, reqTag);
            int code = resp == null ? 500 : resp.statusCode();
            byte[] respBytes = (resp == null || resp.body() == null) ? new byte[0] : resp.body();
            return JniDispatchResult.handled(new ArrayObject(
                    new StringObject(vm, String.valueOf(code)),
                    new ByteArray(vm, respBytes)));
        }
        if (opcode == CB_GET_VERSION) {
            return JniDispatchResult.handled(new StringObject(vm, ctx.profile().appVersion));
        }
        if (opcode == 0x1000010) {
            return JniDispatchResult.handled(new StringObject(vm, String.valueOf(ctx.profile().versionCode)));
        }
        if (opcode == CB_GET_APK_PATH) {
            return JniDispatchResult.handled(new StringObject(vm, ctx.profile().androidBaseApkPath()));
        }
        if (opcode == 0x10003) {
            return JniDispatchResult.handled(new StringObject(vm, ctx.profile().androidFilesDir() + "/.msdata"));
        }
        if (opcode == 0x1000022) {
            String prefFile = str == null ? "" : str.getValue();
            String prefKey = obj instanceof StringObject ? ((StringObject) obj).getValue() : "";
            String got = (prefFile == null || prefFile.isEmpty())
                    ? null
                    : ctx.prefStore().get(prefFile + "|" + prefKey);
            if (got == null) {
                got = ctx.prefStore().get(prefKey);
            }
            return JniDispatchResult.handled(got == null ? null : new StringObject(vm, got));
        }
        if (opcode == 16777251 || opcode == 0x1000023) {
            String packed = str == null ? "" : str.getValue();
            String value = obj instanceof StringObject ? ((StringObject) obj).getValue() : "";
            ctx.prefStore().put(packed, value == null ? "" : value);
            return JniDispatchResult.handled(null);
        }
        return JniDispatchResult.handled(null);
    }

    @Override
    public void register(ModularJniRouter r, JniMockContext ctx) {
        r.onVoidMethodMatching(NAME, sig -> sig.contains("->Bill()V")
                        || sig.contains("->Louis()V")
                        || sig.contains("->Zeoy()V")
                        || sig.contains("->Francies()V")
                        || (sig.startsWith("ms/bd/o/") && sig.endsWith(")V")),
                (vm, c, s, a) -> JniDispatchResult.handled(null));

        r.onStaticObjectMethodMatching(NAME,
                sig -> sig.startsWith("ms/bd/o/k->b(IIJLjava/lang/String;Ljava/lang/Object;)")
                        || sig.startsWith("com/bytedance/mobsec/metasec/ov/MS->b(IIJLjava/lang/String;Ljava/lang/Object;)"),
                (vm, c, s, args) -> handleBridgeOpcode(
                        vm,
                        ctx,
                        args.getIntArg(0),
                        args.getLongArg(2),
                        (StringObject) args.getObjectArg(3),
                        args.getObjectArg(4)));
    }
}
