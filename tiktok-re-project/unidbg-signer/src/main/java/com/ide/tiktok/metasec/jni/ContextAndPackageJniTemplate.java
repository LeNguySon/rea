package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.io.File;
import java.util.Arrays;
import java.util.Map;

/**
 * Reusable JNI Mock Template for ActivityThread, Context, PackageManager, PackageInfo,
 * ApplicationInfo, Signature, Resources, DisplayMetrics, ContentResolver, and java.io.File.
 */
public final class ContextAndPackageJniTemplate implements JniMockTemplate {
    private static final String NAME = "ContextAndPackageJniTemplate";

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public void register(ModularJniRouter r, JniMockContext ctx) {
        // ActivityThread
        r.onStaticObjectMethod(NAME, "android/app/ActivityThread->currentActivityThread()Landroid/app/ActivityThread;",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/app/ActivityThread", new DvmClass[0]).newObject(null)));
        r.onStaticObjectMethod(NAME, "android/app/ActivityThread->currentApplication()Landroid/app/Application;",
                (vm, c, s, a) -> JniDispatchResult.handled(ctx.appContext()));
        r.onStaticObjectMethod(NAME, "android/app/ActivityThread->currentPackageName()Ljava/lang/String;",
                (vm, c, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().packageName)));

        // PackageInfo & ApplicationInfo fields
        r.onObjectField(NAME, "android/content/pm/PackageInfo->packageName:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().packageName)));
        r.onObjectField(NAME, "android/content/pm/ApplicationInfo->packageName:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().packageName)));
        r.onObjectField(NAME, "android/content/pm/PackageInfo->versionName:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().appVersion)));
        r.onObjectField(NAME, "android/content/pm/PackageInfo->signatures:[Landroid/content/pm/Signature;", (vm, o, s) -> {
            DvmClass sigCls = vm.resolveClass("android/content/pm/Signature", new DvmClass[0]);
            DvmObject<?> sigObj = sigCls.newObject(ctx.profile().apkSignatureBytes());
            return JniDispatchResult.handled(new ArrayObject(sigObj));
        });
        r.onObjectField(NAME, "android/content/pm/PackageInfo->applicationInfo:Landroid/content/pm/ApplicationInfo;",
                (vm, o, s) -> JniDispatchResult.handled(vm.resolveClass("android/content/pm/ApplicationInfo", new DvmClass[0]).newObject(ctx.profile())));
        r.onObjectField(NAME, "android/content/pm/ApplicationInfo->sourceDir:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().androidBaseApkPath())));
        r.onObjectField(NAME, "android/content/pm/ApplicationInfo->publicSourceDir:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().androidBaseApkPath())));
        r.onObjectField(NAME, "android/content/pm/ApplicationInfo->dataDir:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().androidDataDir())));
        r.onObjectField(NAME, "android/content/pm/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;",
                (vm, o, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().androidNativeLibDir())));

        r.onIntField(NAME, "android/content/pm/PackageInfo->versionCode:I", (vm, o, s) -> JniDispatchResult.handled((int) ctx.profile().versionCode));
        r.onIntField(NAME, "android/content/pm/ApplicationInfo->targetSdkVersion:I", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().sdkInt));
        r.onIntField(NAME, "android/content/pm/ApplicationInfo->flags:I", (vm, o, s) -> JniDispatchResult.handled(0x00408004));
        r.onLongField(NAME, "android/content/pm/PackageInfo->firstInstallTime:J", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().effectiveFirstInstallTimeMs()));
        r.onLongField(NAME, "android/content/pm/PackageInfo->lastUpdateTime:J", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().effectiveLastUpdateTimeMs()));

        // DisplayMetrics fields
        r.onIntField(NAME, "android/util/DisplayMetrics->widthPixels:I", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().widthPixels));
        r.onIntField(NAME, "android/util/DisplayMetrics->heightPixels:I", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().heightPixels));
        r.onIntField(NAME, "android/util/DisplayMetrics->densityDpi:I", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().densityDpi));
        r.onFloatField(NAME, "android/util/DisplayMetrics->density:F", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().density));
        r.onFloatField(NAME, "android/util/DisplayMetrics->scaledDensity:F", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().density));
        r.onFloatField(NAME, "android/util/DisplayMetrics->xdpi:F", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().xdpi));
        r.onFloatField(NAME, "android/util/DisplayMetrics->ydpi:F", (vm, o, s) -> JniDispatchResult.handled(ctx.profile().ydpi));

        // PackageManager & Signature methods
        r.onObjectMethod(NAME, "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
                (vm, o, s, a) -> {
                    DvmObject<?> pObj = a != null ? a.getObjectArg(0) : null;
                    String pkg = pObj == null || pObj.getValue() == null ? "" : String.valueOf(pObj.getValue());
                    if (!isAllowedPackageQuery(ctx.profile(), pkg)) {
                        return JniDispatchResult.handled(null);
                    }
                    return JniDispatchResult.handled(vm.resolveClass("android/content/pm/PackageInfo", new DvmClass[0]).newObject(ctx.profile()));
                });
        r.onObjectMethod(NAME, "android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;",
                (vm, o, s, a) -> {
                    DvmObject<?> pObj = a != null ? a.getObjectArg(0) : null;
                    String pkg = pObj == null || pObj.getValue() == null ? "" : String.valueOf(pObj.getValue());
                    if (!isAllowedPackageQuery(ctx.profile(), pkg)) {
                        return JniDispatchResult.handled(null);
                    }
                    return JniDispatchResult.handled(vm.resolveClass("android/content/pm/ApplicationInfo", new DvmClass[0]).newObject(ctx.profile()));
                });
        r.onBooleanMethod(NAME, "android/content/pm/PackageManager->hasSystemFeature(Ljava/lang/String;)Z", (vm, o, s, a) -> {
            DvmObject<?> fObj = a != null ? a.getObjectArg(0) : null;
            String feat = fObj == null ? "" : String.valueOf(fObj.getValue());
            boolean has = feat.contains("camera") || feat.contains("telephony") || feat.contains("wifi")
                    || feat.contains("bluetooth") || feat.contains("sensor") || feat.contains("opengles")
                    || feat.contains("vulkan") || feat.contains("location") || feat.contains("fingerprint")
                    || feat.contains("nfc");
            return JniDispatchResult.handled(has);
        });
        r.onObjectMethod(NAME, "android/content/pm/Signature->toByteArray()[B",
                (vm, o, s, a) -> JniDispatchResult.handled(new ByteArray((VM) vm, ctx.profile().apkSignatureBytes())));
        r.onObjectMethod(NAME, "android/content/pm/Signature->toCharsString()Ljava/lang/String;",
                (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().apkSignatureHex)));
        r.onIntMethod(NAME, "android/content/pm/Signature->hashCode()I",
                (vm, o, s, a) -> JniDispatchResult.handled(Arrays.hashCode(ctx.profile().apkSignatureBytes())));

        // java.io.File helper
        r.onBooleanMethod(NAME, "java/io/File->exists()Z", (vm, o, s, a) -> {
            Object val = o != null ? o.getValue() : null;
            if (val instanceof File f) {
                return JniDispatchResult.handled(f.exists());
            }
            if (val instanceof String path) {
                return JniDispatchResult.handled(isAllowedVirtualPath(ctx.profile(), path));
            }
            return JniDispatchResult.handled(false);
        });

        // Context / ContextWrapper / Application suffix-matched methods
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getPackageManager()Landroid/content/pm/PackageManager;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/content/pm/PackageManager", new DvmClass[0]).newObject(ctx.profile())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getContentResolver()Landroid/content/ContentResolver;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/content/ContentResolver", new DvmClass[0]).newObject(ctx.profile())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getResources()Landroid/content/res/Resources;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/content/res/Resources", new DvmClass[0]).newObject(ctx.profile())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getDisplayMetrics()Landroid/util/DisplayMetrics;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/util/DisplayMetrics", new DvmClass[0]).newObject(ctx.profile())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getClassLoader()Ljava/lang/ClassLoader;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/lang/ClassLoader", new DvmClass[0]).newObject(null)));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getPackageName()Ljava/lang/String;"),
                (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().packageName)));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getAbsolutePath()Ljava/lang/String;"),
                (vm, o, s, a) -> {
                    Object val = o != null ? o.getValue() : null;
                    String p = (val instanceof String path && !path.isEmpty()) ? path : ctx.profile().androidDataDir();
                    return JniDispatchResult.handled(new StringObject((VM) vm, p));
                });
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getApplicationContext()Landroid/content/Context;")
                        || sig.endsWith("->getApplicationContext()Landroid/app/Application;"),
                (vm, o, s, a) -> JniDispatchResult.handled(ctx.appContext()));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getFilesDir()Ljava/io/File;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/io/File", new DvmClass[0]).newObject(ctx.profile().androidFilesDir())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getCacheDir()Ljava/io/File;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/io/File", new DvmClass[0]).newObject(ctx.profile().androidCacheDir())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getDataDir()Ljava/io/File;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/io/File", new DvmClass[0]).newObject(ctx.profile().androidDataDir())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getPackageCodePath()Ljava/lang/String;")
                        || sig.endsWith("->getPackageResourcePath()Ljava/lang/String;"),
                (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().androidBaseApkPath())));
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getApplicationInfo()Landroid/content/pm/ApplicationInfo;"),
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/content/pm/ApplicationInfo", new DvmClass[0]).newObject(ctx.profile())));

        registerPackageFeatures(r);
        registerIntentAndBattery(r, ctx);
    }

    private static void registerPackageFeatures(ModularJniRouter r) {
        Map<String, String> features = Map.ofEntries(
                Map.entry("FEATURE_STRONGBOX_KEYSTORE", "android.hardware.strongbox_keystore"),
                Map.entry("FEATURE_CAMERA", "android.hardware.camera"),
                Map.entry("FEATURE_CAMERA_ANY", "android.hardware.camera.any"),
                Map.entry("FEATURE_CAMERA_FRONT", "android.hardware.camera.front"),
                Map.entry("FEATURE_TELEPHONY", "android.hardware.telephony"),
                Map.entry("FEATURE_WIFI", "android.hardware.wifi"),
                Map.entry("FEATURE_BLUETOOTH", "android.hardware.bluetooth"),
                Map.entry("FEATURE_BLUETOOTH_LE", "android.hardware.bluetooth_le"),
                Map.entry("FEATURE_FINGERPRINT", "android.hardware.fingerprint"),
                Map.entry("FEATURE_NFC", "android.hardware.nfc"),
                Map.entry("FEATURE_LOCATION", "android.hardware.location"),
                Map.entry("FEATURE_LOCATION_GPS", "android.hardware.location.gps"),
                Map.entry("FEATURE_SENSOR_ACCELEROMETER", "android.hardware.sensor.accelerometer"),
                Map.entry("FEATURE_SENSOR_GYROSCOPE", "android.hardware.sensor.gyroscope"),
                Map.entry("FEATURE_SENSOR_COMPASS", "android.hardware.sensor.compass")
        );
        for (Map.Entry<String, String> f : features.entrySet()) {
            r.onStaticObjectField(NAME, "android/content/pm/PackageManager->" + f.getKey() + ":Ljava/lang/String;",
                    (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, f.getValue())));
        }
    }

    private static void registerIntentAndBattery(ModularJniRouter r, JniMockContext ctx) {
        r.onNewObject(NAME, "android/content/IntentFilter-><init>(Ljava/lang/String;)V", (vm, c, s, a) -> {
            String action = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            return JniDispatchResult.handled(vm.resolveClass("android/content/IntentFilter").newObject(action));
        });
        r.onNewObject(NAME, "android/content/IntentFilter-><init>()V",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/content/IntentFilter").newObject("")));
        r.onStaticObjectField(NAME, "android/content/Intent->ACTION_BATTERY_CHANGED:Ljava/lang/String;",
                (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, "android.intent.action.BATTERY_CHANGED")));
        Map<String, String> batteryExtras = Map.of(
                "EXTRA_LEVEL", "level",
                "EXTRA_SCALE", "scale",
                "EXTRA_STATUS", "status",
                "EXTRA_PLUGGED", "plugged",
                "EXTRA_TEMPERATURE", "temperature",
                "EXTRA_VOLTAGE", "voltage",
                "EXTRA_HEALTH", "health",
                "EXTRA_PRESENT", "present"
        );
        for (Map.Entry<String, String> be : batteryExtras.entrySet()) {
            r.onStaticObjectField(NAME, "android/os/BatteryManager->" + be.getKey() + ":Ljava/lang/String;",
                    (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, be.getValue())));
        }
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->registerReceiver(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;)Landroid/content/Intent;")
                        || sig.endsWith("->registerReceiver(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;I)Landroid/content/Intent;")
                        || sig.endsWith("->registerReceiver(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;Ljava/lang/String;Landroid/os/Handler;)Landroid/content/Intent;"),
                (vm, o, s, a) -> {
                    DvmObject<?> filterObj = a != null ? a.getObjectArg(1) : null;
                    String action = filterObj != null && filterObj.getValue() != null ? String.valueOf(filterObj.getValue()) : "";
                    if (action.contains("BATTERY_CHANGED") || "android.intent.action.BATTERY_CHANGED".equals(action)) {
                        return JniDispatchResult.handled(vm.resolveClass("android/content/Intent").newObject("android.intent.action.BATTERY_CHANGED"));
                    }
                    return JniDispatchResult.handled(null);
                });
        r.onVoidMethodMatching(NAME, sig -> sig.endsWith("->unregisterReceiver(Landroid/content/BroadcastReceiver;)V"),
                (vm, c, s, a) -> JniDispatchResult.handled(null));
        r.onIntMethod(NAME, "android/content/Intent->getIntExtra(Ljava/lang/String;I)I", (vm, o, s, a) -> {
            String k = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            int defVal = a != null ? a.getIntArg(1) : 0;
            return JniDispatchResult.handled(resolveBatteryInt(ctx.profile(), k, defVal));
        });
        r.onBooleanMethod(NAME, "android/content/Intent->getBooleanExtra(Ljava/lang/String;Z)Z", (vm, o, s, a) -> {
            String k = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            boolean defVal = a != null && a.getIntArg(1) != 0;
            return JniDispatchResult.handled("present".equals(k) || defVal);
        });
        r.onObjectMethod(NAME, "android/content/Intent->getStringExtra(Ljava/lang/String;)Ljava/lang/String;",
                (vm, o, s, a) -> JniDispatchResult.handled(null));
        r.onObjectMethod(NAME, "android/content/Intent->getAction()Ljava/lang/String;",
                (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm,
                        o != null && o.getValue() != null ? String.valueOf(o.getValue()) : "android.intent.action.BATTERY_CHANGED")));
        r.onObjectMethod(NAME, "android/content/Intent->getExtras()Landroid/os/Bundle;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/os/Bundle").newObject(o != null ? o.getValue() : "battery")));

        for (String bSig : new String[] {
                "android/os/Bundle->getInt(Ljava/lang/String;)I",
                "android/os/Bundle->getInt(Ljava/lang/String;I)I"
        }) {
            r.onIntMethod(NAME, bSig, (vm, o, s, a) -> {
                String k = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
                int defVal = bSig.endsWith(";I)I") && a != null ? a.getIntArg(1) : 0;
                return JniDispatchResult.handled(resolveBatteryInt(ctx.profile(), k, defVal));
            });
        }
        r.onBooleanMethod(NAME, "android/os/Bundle->containsKey(Ljava/lang/String;)Z",
                (vm, o, s, a) -> {
                    DvmObject<?> kObj = a != null ? a.getObjectArg(0) : null;
                    String key = kObj == null || kObj.getValue() == null ? "" : String.valueOf(kObj.getValue());
                    Object bVal = o != null ? o.getValue() : null;
                    if (bVal instanceof java.util.Map<?, ?> map) {
                        return JniDispatchResult.handled(map.containsKey(key));
                    }
                    if ("battery".equals(bVal) || "android.intent.action.BATTERY_CHANGED".equals(bVal)) {
                        return JniDispatchResult.handled(hasBatteryExtraKey(key));
                    }
                    return JniDispatchResult.handled(false);
                });
        r.onBooleanMethod(NAME, "android/os/Bundle->isEmpty()Z",
                (vm, o, s, a) -> JniDispatchResult.handled(false));
        r.onBooleanMethodMatching(NAME, sig -> "android/os/Bundle->getBoolean(Ljava/lang/String;)Z".equals(sig)
                        || "android/os/Bundle->getBoolean(Ljava/lang/String;Z)Z".equals(sig),
                (vm, o, s, a) -> {
                    String k = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
                    boolean defVal = s.endsWith(";Z)Z") && a != null && a.getIntArg(1) != 0;
                    return JniDispatchResult.handled("present".equals(k) || defVal);
                });
        r.onObjectMethod(NAME, "android/os/Bundle->getString(Ljava/lang/String;)Ljava/lang/String;",
                (vm, o, s, a) -> JniDispatchResult.handled(null));
        r.onObjectMethod(NAME, "android/os/Bundle->get(Ljava/lang/String;)Ljava/lang/Object;", (vm, o, s, a) -> {
            String k = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            if ("present".equals(k)) {
                return JniDispatchResult.handled(DvmBoolean.valueOf((VM) vm, true));
            }
            int v = resolveBatteryInt(ctx.profile(), k, Integer.MIN_VALUE);
            if (v != Integer.MIN_VALUE) {
                return JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, v));
            }
            return JniDispatchResult.handled(null);
        });
        r.onStaticObjectMethod(NAME, "android/net/Uri->parse(Ljava/lang/String;)Landroid/net/Uri;", (vm, c, s, a) -> {
            String u = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            return JniDispatchResult.handled(vm.resolveClass("android/net/Uri").newObject(u));
        });
        r.onObjectMethod(NAME, "android/content/ContentResolver->call(Landroid/net/Uri;Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;)Landroid/os/Bundle;",
                (vm, o, s, a) -> JniDispatchResult.handled(null));
        r.onObjectMethod(NAME, "android/content/ContentResolver->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;",
                (vm, o, s, a) -> JniDispatchResult.handled(null));
    }

    private static boolean hasBatteryExtraKey(String key) {
        return switch (key) {
            case "level", "scale", "status", "plugged", "temperature", "voltage", "health", "present" -> true;
            default -> false;
        };
    }

    private static boolean isAllowedPackageQuery(DeviceProfileConfig p, String pkg) {
        if (pkg == null || pkg.isEmpty()) {
            return false;
        }
        if (p != null && pkg.equals(p.packageName)) {
            return true;
        }
        return "com.google.android.gms".equals(pkg)
                || "com.android.vending".equals(pkg)
                || "com.android.webview".equals(pkg)
                || "com.google.android.webview".equals(pkg);
    }

    private static boolean isAllowedVirtualPath(DeviceProfileConfig p, String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        String low = path.toLowerCase(java.util.Locale.ROOT);
        if (low.contains("magisk") || low.contains("kernelsu") || low.contains("apatch")
                || low.contains("susfs") || low.contains("shamiko") || low.contains("zygisk")
                || low.contains("xposed") || low.contains("lsposed") || low.contains("riru")
                || low.contains("frida") || low.contains("dobby") || low.contains("rootcloak")
                || low.contains("tricky_store") || low.contains("trickystore")
                || low.contains("va.exposed") || low.contains("virtualapp")
                || low.contains("autojs") || low.contains("supersu") || low.contains("substrate")
                || low.contains("busybox") || low.startsWith("/su") || low.startsWith("/sbin/")
                || low.startsWith("/data/adb") || low.startsWith("/data/misc/user/0/cacerts-added")) {
            return false;
        }
        if (p == null) {
            return false;
        }
        return path.equals(p.androidDataDir())
                || path.startsWith(p.androidDataDir() + "/")
                || path.equals(p.androidApkDir())
                || path.startsWith(p.androidApkDir() + "/")
                || path.equals(p.androidBaseApkPath())
                || path.equals("/system/bin/app_process64")
                || path.equals("/system/lib64/libc.so");
    }

    private static int resolveBatteryInt(DeviceProfileConfig p, String key, int defVal) {
        return switch (key) {
            case "level" -> p.effectiveBatteryLevel();
            case "scale" -> 100;
            case "status" -> 3;
            case "plugged" -> 0;
            case "temperature" -> p.effectiveBatteryTemperatureDeciC();
            case "voltage" -> p.effectiveBatteryVoltageMv();
            case "health" -> 2;
            case "present" -> 1;
            default -> defVal;
        };
    }
}
