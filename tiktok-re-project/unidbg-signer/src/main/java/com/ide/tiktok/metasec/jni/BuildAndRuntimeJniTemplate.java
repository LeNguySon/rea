package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;
import com.ide.tiktok.metasec.AndroidSystemPropertyResolver;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * Reusable JNI Mock Template for android.os.Build, Build.VERSION, Process,
 * monotonically advancing SystemClock, Debug, java.lang.System, Thread, StackTraceElement, and boxed primitives.
 */
public final class BuildAndRuntimeJniTemplate implements JniMockTemplate {
    private static final String NAME = "BuildAndRuntimeJniTemplate";

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public void register(ModularJniRouter r, JniMockContext ctx) {
        // android.os.Build & Build$VERSION static fields
        r.onStaticObjectField(NAME, "android/os/Build->BRAND:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().brand)));
        r.onStaticObjectField(NAME, "android/os/Build->MANUFACTURER:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().manufacturer)));
        r.onStaticObjectField(NAME, "android/os/Build->MODEL:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().model)));
        r.onStaticObjectField(NAME, "android/os/Build->DEVICE:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().device)));
        r.onStaticObjectField(NAME, "android/os/Build->PRODUCT:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().product)));
        r.onStaticObjectField(NAME, "android/os/Build->HARDWARE:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().hardware)));
        r.onStaticObjectField(NAME, "android/os/Build->BOARD:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().board)));
        r.onStaticObjectField(NAME, "android/os/Build->FINGERPRINT:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().fingerprint)));
        r.onStaticObjectField(NAME, "android/os/Build->DISPLAY:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().display)));
        r.onStaticObjectField(NAME, "android/os/Build->ID:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().buildId)));
        r.onStaticObjectField(NAME, "android/os/Build->HOST:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().buildHost)));
        r.onStaticObjectField(NAME, "android/os/Build->TAGS:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().buildTags)));
        r.onStaticObjectField(NAME, "android/os/Build->TYPE:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().buildType)));
        r.onStaticObjectField(NAME, "android/os/Build->USER:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().buildUser)));
        r.onStaticObjectField(NAME, "android/os/Build->SERIAL:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().effectiveHardwareSerial())));
        r.onStaticObjectMethod(NAME, "android/os/Build->getSerial()Ljava/lang/String;", (vm, c, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().effectiveHardwareSerial())));
        r.onStaticObjectField(NAME, "android/os/Build->CPU_ABI:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().hostAbi)));
        r.onStaticObjectField(NAME, "android/os/Build->SUPPORTED_ABIS:[Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new ArrayObject(new StringObject((VM) vm, ctx.profile().hostAbi))));
        r.onStaticObjectField(NAME, "android/os/Build->SUPPORTED_64_BIT_ABIS:[Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new ArrayObject(new StringObject((VM) vm, ctx.profile().hostAbi))));
        r.onStaticObjectField(NAME, "android/os/Build$VERSION->RELEASE:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().osRelease)));
        r.onStaticObjectField(NAME, "android/os/Build$VERSION->CODENAME:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, "REL")));
        r.onStaticObjectField(NAME, "android/os/Build$VERSION->SECURITY_PATCH:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().securityPatch)));
        r.onStaticObjectField(NAME, "android/os/Build$VERSION->INCREMENTAL:Ljava/lang/String;", (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().effectiveIncremental())));
        r.onStaticIntField(NAME, "android/os/Build$VERSION->SDK_INT:I", (vm, c, s) -> JniDispatchResult.handled(ctx.profile().sdkInt));

        // android.os.Process, Debug & monotonically advancing SystemClock
        r.onStaticIntMethod(NAME, "android/os/Process->myPid()I", (vm, c, s, a) -> JniDispatchResult.handled(ctx.profile().effectivePid()));
        r.onStaticIntMethod(NAME, "android/os/Process->myTid()I", (vm, c, s, a) -> JniDispatchResult.handled(ctx.profile().effectivePid()));
        r.onStaticIntMethod(NAME, "android/os/Process->myUid()I", (vm, c, s, a) -> JniDispatchResult.handled(ctx.profile().effectiveUid()));

        r.onStaticLongMethod(NAME, "android/os/Process->getStartElapsedRealtime()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.processStartElapsedRealtimeMillis()));
        r.onStaticLongMethod(NAME, "android/os/Process->getStartUptimeMillis()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.processStartElapsedRealtimeMillis()));
        r.onStaticLongMethod(NAME, "android/os/Process->getStartRequestedElapsedRealtime()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.processStartElapsedRealtimeMillis()));
        r.onStaticLongMethod(NAME, "android/os/Process->getStartRequestedUptimeMillis()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.processStartElapsedRealtimeMillis()));
        r.onStaticLongMethod(NAME, "android/os/SystemClock->elapsedRealtime()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.elapsedRealtimeMillis()));
        r.onStaticLongMethod(NAME, "android/os/SystemClock->uptimeMillis()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.elapsedRealtimeMillis()));
        r.onStaticLongMethod(NAME, "android/os/SystemClock->elapsedRealtimeNanos()J", (vm, c, s, a) -> JniDispatchResult.handled(ctx.elapsedRealtimeNanos()));

        r.onStaticBooleanMethod(NAME, "android/os/Process->is64Bit()Z", (vm, c, s, a) -> JniDispatchResult.handled(true));
        r.onStaticBooleanMethod(NAME, "android/os/Process->isApplicationUid(I)Z", (vm, c, s, a) -> JniDispatchResult.handled(true));
        r.onStaticBooleanMethod(NAME, "android/os/Process->isIsolated()Z", (vm, c, s, a) -> JniDispatchResult.handled(false));
        r.onStaticBooleanMethod(NAME, "android/os/Debug->isDebuggerConnected()Z", (vm, c, s, a) -> JniDispatchResult.handled(false));
        r.onStaticBooleanMethod(NAME, "android/os/Debug->waitingForDebugger()Z", (vm, c, s, a) -> JniDispatchResult.handled(false));

        // java.lang.System, Thread, StackTraceElement & boxed primitives
        r.onStaticObjectMethod(NAME, "java/lang/Thread->currentThread()Ljava/lang/Thread;",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/lang/Thread", new DvmClass[0]).newObject(Thread.currentThread())));
        r.onStaticObjectMethod(NAME, "java/lang/Boolean->valueOf(Z)Ljava/lang/Boolean;",
                (vm, c, s, a) -> JniDispatchResult.handled(DvmBoolean.valueOf((VM) vm, a.getIntArg(0) != 0)));
        r.onStaticObjectMethod(NAME, "java/lang/Integer->valueOf(I)Ljava/lang/Integer;",
                (vm, c, s, a) -> JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, a.getIntArg(0))));
        r.onStaticObjectMethod(NAME, "java/lang/Long->valueOf(J)Ljava/lang/Long;",
                (vm, c, s, a) -> JniDispatchResult.handled(DvmLong.valueOf((VM) vm, a.getLongArg(0))));
        r.onBooleanMethod(NAME, "java/lang/Boolean->booleanValue()Z",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && Boolean.TRUE.equals(o.getValue())));
        r.onIntMethod(NAME, "java/lang/Integer->intValue()I",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Number n ? n.intValue() : 0));
        r.onIntMethod(NAME, "java/lang/Number->intValue()I",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Number n ? n.intValue() : 0));
        r.onLongMethod(NAME, "java/lang/Long->longValue()J",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Number n ? n.longValue() : 0L));
        r.onLongMethod(NAME, "java/lang/Number->longValue()J",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Number n ? n.longValue() : 0L));
        r.onFloatMethod(NAME, "java/lang/Float->floatValue()F",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Number n ? n.floatValue() : 0.0f));
        r.onFloatMethod(NAME, "java/lang/Number->floatValue()F",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Number n ? n.floatValue() : 0.0f));
        r.onStaticObjectMethod(NAME, "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", (vm, c, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            DvmObject<?> keyObj = a.getObjectArg(0);
            String k = keyObj == null ? "" : String.valueOf(keyObj.getValue());
            String v = switch (k) {
                case "http.agent" -> p.dalvikHttpAgent();
                case "os.name" -> "Linux";
                case "os.arch" -> p.cpuArch;
                case "os.version" -> p.kernelVersion;
                case "java.vm.version" -> "2.1.0";
                case "http.proxyHost", "https.proxyHost", "http.proxyPort", "https.proxyPort" -> null;
                case "file.separator" -> "/";
                case "path.separator" -> ":";
                case "line.separator" -> "\n";
                case "user.home" -> "";
                case "user.dir" -> "/";
                case "user.name" -> p.effectiveUserName();
                case "java.io.tmpdir" -> p.androidCacheDir();
                case "java.vm.name" -> "Dalvik";
                case "java.specification.version" -> "0.9";
                default -> null;
            };
            return JniDispatchResult.handled(v == null ? null : new StringObject((VM) vm, v));
        });

        r.onObjectMethod(NAME, "java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;", (vm, obj, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            DvmClass ste = vm.resolveClass("java/lang/StackTraceElement", new DvmClass[0]);
            long callSeq = ctx.nextThreadStackSeq();
            if (((p.effectivePid() + callSeq) & 1L) != 0L) {
                return JniDispatchResult.handled(new ArrayObject(new DvmObject<?>[]{
                        ste.newObject("dalvik.system.VMStack#getThreadStackTrace"),
                        ste.newObject("java.lang.Thread#getStackTrace"),
                        ste.newObject("ms.bd.o.k#b"),
                        ste.newObject("ms.bd.o.k#a")
                }));
            }
            return JniDispatchResult.handled(new ArrayObject(new DvmObject<?>[]{
                    ste.newObject("dalvik.system.VMStack#getThreadStackTrace"),
                    ste.newObject("java.lang.Thread#getStackTrace"),
                    ste.newObject("ms.bd.o.k#a")
            }));
        });
        r.onObjectMethod(NAME, "java/lang/Thread->getName()Ljava/lang/String;", (vm, obj, s, a) -> {
            long seq = ctx.nextThreadNameSeq();
            String tName = (seq & 1L) == 0L ? "main" : "AsyncTask #" + (1 + (seq % 4));
            return JniDispatchResult.handled(new StringObject((VM) vm, tName));
        });
        r.onObjectMethod(NAME, "java/lang/StackTraceElement->getClassName()Ljava/lang/String;", (vm, obj, s, a) -> {
            String raw = String.valueOf(obj == null ? "" : obj.getValue());
            int hash = raw.indexOf('#');
            return JniDispatchResult.handled(new StringObject((VM) vm, hash >= 0 ? raw.substring(0, hash) : raw));
        });
        r.onObjectMethod(NAME, "java/lang/StackTraceElement->getMethodName()Ljava/lang/String;", (vm, obj, s, a) -> {
            String raw = String.valueOf(obj == null ? "" : obj.getValue());
            int hash = raw.indexOf('#');
            return JniDispatchResult.handled(new StringObject((VM) vm, hash >= 0 ? raw.substring(hash + 1) : "invoke"));
        });
        r.onObjectMethod(NAME, "java/lang/StackTraceElement->getFileName()Ljava/lang/String;",
                (vm, obj, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, "SourceFile")));

        registerTimeAndSysProps(r, ctx);
        registerReflectionAndCollections(r, ctx);
    }

    private static void registerTimeAndSysProps(ModularJniRouter r, JniMockContext ctx) {
        r.onStaticLongMethod(NAME, "java/lang/System->currentTimeMillis()J",
                (vm, c, s, a) -> JniDispatchResult.handled(ctx.currentTimeMillis()));
        r.onStaticLongMethod(NAME, "java/lang/System->nanoTime()J",
                (vm, c, s, a) -> JniDispatchResult.handled(ctx.elapsedRealtimeNanos()));
        r.onStaticLongMethod(NAME, "android/os/SystemClock->currentThreadTimeMillis()J",
                (vm, c, s, a) -> JniDispatchResult.handled(ctx.currentThreadTimeMillis()));
        r.onStaticObjectMethod(NAME, "android/os/SystemProperties->get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", (vm, c, s, a) -> {
            String key = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            String defVal = a != null && a.getObjectArg(1) instanceof StringObject so ? so.getValue() : "";
            String resolved = AndroidSystemPropertyResolver.resolve(ctx.profile(), key, defVal);
            return JniDispatchResult.handled(new StringObject((VM) vm, resolved == null ? defVal : resolved));
        });
        r.onStaticObjectMethod(NAME, "android/os/SystemProperties->get(Ljava/lang/String;)Ljava/lang/String;", (vm, c, s, a) -> {
            String key = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            String resolved = AndroidSystemPropertyResolver.resolve(ctx.profile(), key, "");
            return JniDispatchResult.handled(new StringObject((VM) vm, resolved == null ? "" : resolved));
        });
    }

    private static void registerReflectionAndCollections(ModularJniRouter r, JniMockContext ctx) {
        r.onNewObject(NAME, "java/util/UUID-><init>(JJ)V", (vm, c, s, a) -> {
            UUID uuid = new UUID(a.getLongArg(0), a.getLongArg(1));
            return JniDispatchResult.handled(vm.resolveClass("java/util/UUID").newObject(uuid));
        });
        r.onObjectMethod(NAME, "java/util/UUID->toString()Ljava/lang/String;",
                (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, String.valueOf(o == null ? "" : o.getValue()))));
        r.onLongMethod(NAME, "java/util/UUID->getMostSignificantBits()J",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof UUID u ? u.getMostSignificantBits() : 0L));
        r.onLongMethod(NAME, "java/util/UUID->getLeastSignificantBits()J",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof UUID u ? u.getLeastSignificantBits() : 0L));

        r.onNewObject(NAME, "java/util/Date-><init>()V",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/util/Date").newObject(new Date(ctx.currentTimeMillis()))));
        r.onNewObject(NAME, "java/util/Date-><init>(J)V",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/util/Date").newObject(new Date(a.getLongArg(0)))));
        r.onLongMethod(NAME, "java/util/Date->getTime()J",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof Date d ? d.getTime() : ctx.currentTimeMillis()));

        for (String listCls : new String[] { "java/util/ArrayList", "java/util/List" }) {
            r.onIntMethod(NAME, listCls + "->size()I", (vm, o, s, a) -> {
                int sz = o != null && o.getValue() instanceof List<?> lst ? lst.size() : 0;
                return JniDispatchResult.handled(sz);
            });
            r.onObjectMethod(NAME, listCls + "->get(I)Ljava/lang/Object;", (vm, o, s, a) -> {
                int idx = a != null ? a.getIntArg(0) : 0;
                Object item = (o != null && o.getValue() instanceof List<?> lst && idx >= 0 && idx < lst.size()) ? lst.get(idx) : null;
                return JniDispatchResult.handled(item instanceof DvmObject<?> d ? d : null);
            });
        }

        r.onLongField(NAME, "java/lang/reflect/Executable->artMethod:J",
                (vm, o, s) -> JniDispatchResult.handled(syntheticArtMethodPtr(ctx, o)));
        r.onLongField(NAME, "java/lang/reflect/Method->artMethod:J",
                (vm, o, s) -> JniDispatchResult.handled(syntheticArtMethodPtr(ctx, o)));
        r.onStaticObjectMethod(NAME, "java/lang/Class->forName(Ljava/lang/String;)Ljava/lang/Class;", (vm, c, s, a) -> {
            String cls = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            if (cls.startsWith("android.") || cls.startsWith("java.") || cls.startsWith("dalvik.")) {
                return JniDispatchResult.handled(vm.resolveClass(cls.replace('.', '/')));
            }
            return JniDispatchResult.handled(null);
        });
        r.onObjectMethod(NAME, "java/lang/Class->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", (vm, o, s, a) -> {
            String mName = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            if (mName == null || mName.isEmpty()) {
                return JniDispatchResult.handled(null);
            }
            String clsName = o != null && o.getObjectType() != null ? o.getObjectType().getClassName() : "";
            return JniDispatchResult.handled(vm.resolveClass("java/lang/reflect/Method").newObject(clsName + "#" + mName));
        });
        r.onObjectMethod(NAME, "java/lang/Class->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", (vm, o, s, a) -> {
            String mName = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            if (mName == null || mName.isEmpty()) {
                return JniDispatchResult.handled(null);
            }
            String clsName = o != null && o.getObjectType() != null ? o.getObjectType().getClassName() : "";
            return JniDispatchResult.handled(vm.resolveClass("java/lang/reflect/Method").newObject(clsName + "#" + mName));
        });
        r.onVoidMethodMatching(NAME, sig -> "java/lang/reflect/Method->setAccessible(Z)V".equals(sig),
                (vm, c, s, a) -> JniDispatchResult.handled(null));
        r.onObjectMethod(NAME, "java/lang/reflect/Method->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                (vm, o, s, a) -> JniDispatchResult.handled(null));
    }

    private static long syntheticArtMethodPtr(JniMockContext ctx, DvmObject<?> mObj) {
        if (ctx != null && mObj != null && mObj.getValue() != null) {
            long realPtr = ctx.lookupArtMethodPtr(mObj.getValue());
            if (realPtr != 0L) {
                return realPtr;
            }
        }
        DeviceProfileConfig p = ctx != null ? ctx.profile() : null;
        long base = 0x7010_0000L + ((long) (p != null ? p.effectivePid() : 1000) << 4);
        long tag = mObj != null && mObj.getValue() != null ? (mObj.getValue().toString().hashCode() & 0xFFFFL) : 0x10L;
        return base + (tag << 2);
    }
}
