package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.jni.SensorPhysicsProfile.SensorDescriptor;
import java.util.ArrayList;
import java.util.List;

public final class HardwareSensorsAndDisplayJniTemplate implements JniMockTemplate {
    private static final String NAME = "HardwareSensorsAndDisplayJniTemplate";
    private static final long STATFS_BLOCK_SIZE = 4096L;
    private static final int GL_VENDOR = 0x1F00;
    private static final int GL_RENDERER = 0x1F01;
    private static final int GL_VERSION = 0x1F02;

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public void register(ModularJniRouter r, JniMockContext ctx) {
        registerSensorManager(r, ctx);
        registerStatFs(r, ctx);
        registerDisplayAndGles(r, ctx);
    }

    private static void registerSensorManager(ModularJniRouter r, JniMockContext ctx) {
        r.onObjectMethod(NAME, "android/hardware/SensorManager->getSensorList(I)Ljava/util/List;", (vm, o, s, a) -> {
            int reqType = a != null ? a.getIntArg(0) : -1;
            DvmClass sensorCls = vm.resolveClass("android/hardware/Sensor");
            List<DvmObject<?>> out = new ArrayList<>();
            for (SensorDescriptor info : SensorPhysicsProfile.buildSensors(ctx.profile())) {
                if (reqType == -1 || reqType == info.type()) {
                    out.add(sensorCls.newObject(info));
                }
            }
            return JniDispatchResult.handled(vm.resolveClass("java/util/ArrayList").newObject(out));
        });
        r.onObjectMethod(NAME, "android/hardware/SensorManager->getDefaultSensor(I)Landroid/hardware/Sensor;", (vm, o, s, a) -> {
            int reqType = a != null ? a.getIntArg(0) : 1;
            for (SensorDescriptor info : SensorPhysicsProfile.buildSensors(ctx.profile())) {
                if (info.type() == reqType) {
                    return JniDispatchResult.handled(vm.resolveClass("android/hardware/Sensor").newObject(info));
                }
            }
            return JniDispatchResult.handled(null);
        });
        r.onObjectMethod(NAME, "android/hardware/Sensor->getName()Ljava/lang/String;", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(new StringObject((VM) vm, info != null ? info.name() : ""));
        });
        r.onObjectMethod(NAME, "android/hardware/Sensor->getVendor()Ljava/lang/String;", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(new StringObject((VM) vm, info != null ? info.vendor() : "AOSP"));
        });
        r.onObjectMethod(NAME, "android/hardware/Sensor->getStringType()Ljava/lang/String;", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(new StringObject((VM) vm, info != null ? SensorPhysicsProfile.stringTypeFor(info.type()) : ""));
        });
        r.onIntMethod(NAME, "android/hardware/Sensor->getType()I", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(info != null ? info.type() : 0);
        });
        r.onIntMethod(NAME, "android/hardware/Sensor->getVersion()I", (vm, o, s, a) -> JniDispatchResult.handled(1));
        r.onIntMethod(NAME, "android/hardware/Sensor->getMinDelay()I", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(info != null ? info.minDelayUs() : 2500);
        });
        r.onIntMethod(NAME, "android/hardware/Sensor->getFifoMaxEventCount()I", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(info != null ? info.fifoMax() : 10000);
        });
        r.onFloatMethod(NAME, "android/hardware/Sensor->getMaximumRange()F", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(info != null ? info.maxRange() : 0.0f);
        });
        r.onFloatMethod(NAME, "android/hardware/Sensor->getResolution()F", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(info != null ? info.resolution() : 0.0f);
        });
        r.onFloatMethod(NAME, "android/hardware/Sensor->getPower()F", (vm, o, s, a) -> {
            SensorDescriptor info = asSensor(o);
            return JniDispatchResult.handled(info != null ? info.powerMa() : 0.0f);
        });
    }

    private static void registerStatFs(ModularJniRouter r, JniMockContext ctx) {
        r.onNewObject(NAME, "android/os/StatFs-><init>(Ljava/lang/String;)V", (vm, c, s, a) -> {
            String path = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "/data";
            return JniDispatchResult.handled(vm.resolveClass("android/os/StatFs").newObject(path));
        });
        r.onLongMethod(NAME, "android/os/StatFs->getBlockSizeLong()J", (vm, o, s, a) -> JniDispatchResult.handled(STATFS_BLOCK_SIZE));
        r.onIntMethod(NAME, "android/os/StatFs->getBlockSize()I", (vm, o, s, a) -> JniDispatchResult.handled((int) STATFS_BLOCK_SIZE));
        r.onLongMethod(NAME, "android/os/StatFs->getTotalBytes()J", (vm, o, s, a) -> JniDispatchResult.handled(statFsTotalBytes(ctx.profile(), o)));
        r.onLongMethod(NAME, "android/os/StatFs->getAvailableBytes()J", (vm, o, s, a) -> JniDispatchResult.handled(statFsAvailBytes(ctx.profile(), o)));
        r.onLongMethod(NAME, "android/os/StatFs->getFreeBytes()J", (vm, o, s, a) -> JniDispatchResult.handled(statFsAvailBytes(ctx.profile(), o)));
        r.onLongMethod(NAME, "android/os/StatFs->getBlockCountLong()J", (vm, o, s, a) -> JniDispatchResult.handled(statFsTotalBytes(ctx.profile(), o) / STATFS_BLOCK_SIZE));
        r.onLongMethod(NAME, "android/os/StatFs->getAvailableBlocksLong()J", (vm, o, s, a) -> JniDispatchResult.handled(statFsAvailBytes(ctx.profile(), o) / STATFS_BLOCK_SIZE));
        r.onLongMethod(NAME, "android/os/StatFs->getFreeBlocksLong()J", (vm, o, s, a) -> JniDispatchResult.handled(statFsAvailBytes(ctx.profile(), o) / STATFS_BLOCK_SIZE));
        r.onIntMethod(NAME, "android/os/StatFs->getBlockCount()I", (vm, o, s, a) -> JniDispatchResult.handled((int) Math.min(Integer.MAX_VALUE, statFsTotalBytes(ctx.profile(), o) / STATFS_BLOCK_SIZE)));
        r.onIntMethod(NAME, "android/os/StatFs->getAvailableBlocks()I", (vm, o, s, a) -> JniDispatchResult.handled((int) Math.min(Integer.MAX_VALUE, statFsAvailBytes(ctx.profile(), o) / STATFS_BLOCK_SIZE)));
    }

    private static void registerDisplayAndGles(ModularJniRouter r, JniMockContext ctx) {
        r.onObjectMethod(NAME, "android/view/WindowManager->getDefaultDisplay()Landroid/view/Display;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/view/Display").newObject(ctx.profile())));
        r.onFloatMethod(NAME, "android/view/Display->getRefreshRate()F",
                (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().effectiveRefreshRate()));
        r.onVoidMethodMatching(NAME, sig -> "android/view/Display->getRealMetrics(Landroid/util/DisplayMetrics;)V".equals(sig)
                        || "android/view/Display->getMetrics(Landroid/util/DisplayMetrics;)V".equals(sig),
                (vm, c, s, a) -> JniDispatchResult.handled(null));
        r.onStaticObjectMethod(NAME, "android/opengl/GLES20->glGetString(I)Ljava/lang/String;", (vm, c, s, a) -> {
            int pname = a != null ? a.getIntArg(0) : 0;
            DeviceProfileConfig p = ctx.profile();
            String val = switch (pname) {
                case GL_VENDOR -> p.effectiveGlVendor();
                case GL_RENDERER -> p.effectiveGlRenderer();
                case GL_VERSION -> p.effectiveGlVersion();
                default -> "";
            };
            return JniDispatchResult.handled(new StringObject((VM) vm, val));
        });
    }

    private static long statFsTotalBytes(DeviceProfileConfig p, DvmObject<?> o) {
        String path = o != null && o.getValue() instanceof String s ? s : "/data";
        if (path.startsWith("/system") || path.startsWith("/vendor") || path.startsWith("/product")) {
            return 6_442_450_944L;
        }
        return p.effectiveStorageTotalBytes();
    }

    private static long statFsAvailBytes(DeviceProfileConfig p, DvmObject<?> o) {
        String path = o != null && o.getValue() instanceof String s ? s : "/data";
        if (path.startsWith("/system") || path.startsWith("/vendor") || path.startsWith("/product")) {
            return 0L;
        }
        return p.effectiveStorageAvailBytes();
    }

    private static SensorDescriptor asSensor(DvmObject<?> o) {
        return (o != null && o.getValue() instanceof SensorDescriptor s) ? s : null;
    }
}
