package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmMethod;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.VaList;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.ide.tiktok.metasec.UnidbgAuditTraceLogger;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Reusable Modular JNI Handler Registry & Router extending AbstractJni.
 * - Replaces monolithic switch-case blocks inside worker engines.
 * - Eliminates dual-maintenance isStubbed*() predicates via JniDispatchResult.
 * - Tracks live per-template JNI hits, super-delegations, and ALL UnsupportedOperationException misses
 *   across all 26 JNI overrides for GET /health & audit verification.
 */
public final class ModularJniRouter extends AbstractJni {
    private static final int MAX_RECORDED_UNHANDLED = 32;

    @FunctionalInterface
    public interface StaticFieldHandler<T> {
        JniDispatchResult<T> handle(BaseVM vm, DvmClass dvmClass, String signature);
    }

    @FunctionalInterface
    public interface InstanceFieldHandler<T> {
        JniDispatchResult<T> handle(BaseVM vm, DvmObject<?> dvmObject, String signature);
    }

    @FunctionalInterface
    public interface StaticMethodHandler<T> {
        JniDispatchResult<T> handle(BaseVM vm, DvmClass dvmClass, String signature, VarArg args);
    }

    @FunctionalInterface
    public interface InstanceMethodHandler<T> {
        JniDispatchResult<T> handle(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg args);
    }

    private record NamedHandler<H>(String templateName, H handler) {}
    private record PredicateHandler<H>(String templateName, Predicate<String> matcher, H handler) {}

    private final JniMockContext ctx;
    private final List<String> registeredTemplates = new ArrayList<>();
    private final Map<String, AtomicLong> hitsByTemplate = new ConcurrentHashMap<>();
    private final AtomicLong totalHits = new AtomicLong(0);
    private final AtomicLong superDelegatedCount = new AtomicLong(0);
    private final AtomicLong unhandledErrorCount = new AtomicLong(0);
    private final List<String> unhandledSignatures = new CopyOnWriteArrayList<>();
    private volatile UnidbgAuditTraceLogger auditLogger;

    private final Map<String, NamedHandler<StaticFieldHandler<DvmObject<?>>>> staticObjFields = new LinkedHashMap<>();
    private final Map<String, NamedHandler<StaticFieldHandler<Integer>>> staticIntFields = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceFieldHandler<DvmObject<?>>>> objFields = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceFieldHandler<Integer>>> intFields = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceFieldHandler<Long>>> longFields = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceFieldHandler<Float>>> floatFields = new LinkedHashMap<>();

    private final Map<String, NamedHandler<StaticMethodHandler<DvmObject<?>>>> staticObjMethods = new LinkedHashMap<>();
    private final List<PredicateHandler<StaticMethodHandler<DvmObject<?>>>> staticObjPredicates = new ArrayList<>();
    private final Map<String, NamedHandler<StaticMethodHandler<Integer>>> staticIntMethods = new LinkedHashMap<>();
    private final List<PredicateHandler<StaticMethodHandler<Integer>>> staticIntPredicates = new ArrayList<>();
    private final Map<String, NamedHandler<StaticMethodHandler<Long>>> staticLongMethods = new LinkedHashMap<>();
    private final Map<String, NamedHandler<StaticMethodHandler<Boolean>>> staticBoolMethods = new LinkedHashMap<>();
    private final List<PredicateHandler<StaticMethodHandler<Void>>> voidPredicates = new ArrayList<>();

    private final Map<String, NamedHandler<InstanceMethodHandler<DvmObject<?>>>> objMethods = new LinkedHashMap<>();
    private final List<PredicateHandler<InstanceMethodHandler<DvmObject<?>>>> objMethodPredicates = new ArrayList<>();
    private final Map<String, NamedHandler<InstanceMethodHandler<Integer>>> intMethods = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceMethodHandler<Long>>> longMethods = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceMethodHandler<Float>>> floatMethods = new LinkedHashMap<>();
    private final Map<String, NamedHandler<InstanceMethodHandler<Boolean>>> boolMethods = new LinkedHashMap<>();
    private final List<PredicateHandler<InstanceMethodHandler<Boolean>>> boolMethodPredicates = new ArrayList<>();
    private final Map<String, NamedHandler<StaticMethodHandler<DvmObject<?>>>> newObjMethods = new LinkedHashMap<>();

    public ModularJniRouter(JniMockContext ctx) {
        this.ctx = ctx;
    }

    public ModularJniRouter install(JniMockTemplate template) {
        this.registeredTemplates.add(template.name());
        this.hitsByTemplate.computeIfAbsent(template.name(), k -> new AtomicLong(0));
        template.register(this, this.ctx);
        return this;
    }

    public void setAuditLogger(UnidbgAuditTraceLogger logger) {
        this.auditLogger = logger;
    }

    public boolean auditTransportCapability(BaseVM vm, int transportType) {
        final String sig = "android/net/NetworkCapabilities->hasTransport(I)Z";
        NamedHandler<InstanceMethodHandler<Boolean>> nh = this.boolMethods.get(sig);
        if (nh == null) {
            return false;
        }
        DvmObject<?> ncObj = vm.resolveClass("android/net/NetworkCapabilities")
                .newObject(Integer.valueOf(transportType));
        JniDispatchResult<Boolean> res = nh.handler().handle(vm, ncObj, sig, null);
        boolean val = res.isHandled() && Boolean.TRUE.equals(res.getValue());
        if (res.isHandled()) {
            emitJniIfEnabled("callBooleanMethod", sig, transportType, val, null);
        }
        return val;
    }

    private static Object safeJniValue(DvmObject<?> obj) {
        if (obj == null) {
            return null;
        }
        Object v = obj.getValue();
        if (v == null || v instanceof Boolean || v instanceof Number) {
            return v;
        }
        if (v instanceof String s) {
            return s;
        }
        return obj.getObjectType() != null ? obj.getObjectType().getClassName() : v.getClass().getSimpleName();
    }

    private void emitJniIfEnabled(String op, String signature, Integer arg0, Object value, String error) {
        emitJniIfEnabled(op, signature, arg0, null, value, error);
    }

    private void emitJniIfEnabled(
            String op, String signature, Integer arg0, Map<String, Object> extra, Object value, String error) {
        UnidbgAuditTraceLogger log = this.auditLogger;
        if (log != null) {
            log.emitJni(op, signature, arg0, extra, value, error);
        }
    }

    private Map<String, Object> extractSettingsKeyExtra(String signature, VarArg args) {
        if (this.auditLogger == null || args == null || signature == null) {
            return null;
        }
        if (!signature.contains("Settings$") || !signature.contains("->getInt(")
                || !signature.contains("Ljava/lang/String;")) {
            return null;
        }
        try {
            DvmObject<?> keyObj = args.getObjectArg(1);
            if (keyObj != null && keyObj.getValue() instanceof String key && !key.isEmpty()) {
                return Map.of("arg1", key);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private Map<String, Object> extractPackageCertShaExtra(String signature) {
        if (this.auditLogger == null || signature == null || !signature.contains("getPackageInfo")) {
            return null;
        }
        try {
            String hex = this.ctx.profile().apkSignatureHex;
            if (hex != null && !hex.isBlank()) {
                byte[] der = HexFormat.of().parseHex(hex.trim());
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(der);
                return Map.of("cert_sha256", HexFormat.of().formatHex(digest));
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private Integer extractTransportArg0(String signature, VarArg args) {
        if (this.auditLogger == null || args == null || signature == null
                || !signature.contains("hasTransport(I)")) {
            return null;
        }
        try {
            return args.getIntArg(0);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void recordHit(String templateName) {
        this.totalHits.incrementAndGet();
        this.hitsByTemplate.computeIfAbsent(templateName, k -> new AtomicLong(0)).incrementAndGet();
    }

    private void recordUnhandled(String signature) {
        this.unhandledErrorCount.incrementAndGet();
        if (signature != null && this.unhandledSignatures.size() < MAX_RECORDED_UNHANDLED && !this.unhandledSignatures.contains(signature)) {
            this.unhandledSignatures.add(signature);
        }
        emitJniIfEnabled("unhandled", signature, null, null, "UnsupportedOperationException: unhandled");
    }

    private <R> R delegateToSuper(String signature, Supplier<R> call) {
        this.superDelegatedCount.incrementAndGet();
        try {
            return call.get();
        } catch (UnsupportedOperationException e) {
            this.recordUnhandled(signature);
            throw e;
        }
    }

    private void delegateVoidToSuper(String signature, Runnable call) {
        this.superDelegatedCount.incrementAndGet();
        try {
            call.run();
        } catch (UnsupportedOperationException e) {
            this.recordUnhandled(signature);
            throw e;
        }
    }

    public void onStaticObjectField(String template, String sig, StaticFieldHandler<DvmObject<?>> h) {
        this.staticObjFields.put(sig, new NamedHandler<>(template, h));
    }

    public void onStaticIntField(String template, String sig, StaticFieldHandler<Integer> h) {
        this.staticIntFields.put(sig, new NamedHandler<>(template, h));
    }

    public void onObjectField(String template, String sig, InstanceFieldHandler<DvmObject<?>> h) {
        this.objFields.put(sig, new NamedHandler<>(template, h));
    }

    public void onIntField(String template, String sig, InstanceFieldHandler<Integer> h) {
        this.intFields.put(sig, new NamedHandler<>(template, h));
    }

    public void onLongField(String template, String sig, InstanceFieldHandler<Long> h) {
        this.longFields.put(sig, new NamedHandler<>(template, h));
    }

    public void onFloatField(String template, String sig, InstanceFieldHandler<Float> h) {
        this.floatFields.put(sig, new NamedHandler<>(template, h));
    }

    public void onStaticObjectMethod(String template, String sig, StaticMethodHandler<DvmObject<?>> h) {
        this.staticObjMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onStaticObjectMethodMatching(String template, Predicate<String> m, StaticMethodHandler<DvmObject<?>> h) {
        this.staticObjPredicates.add(new PredicateHandler<>(template, m, h));
    }

    public void onStaticIntMethod(String template, String sig, StaticMethodHandler<Integer> h) {
        this.staticIntMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onStaticIntMethodMatching(String template, Predicate<String> m, StaticMethodHandler<Integer> h) {
        this.staticIntPredicates.add(new PredicateHandler<>(template, m, h));
    }

    public void onStaticLongMethod(String template, String sig, StaticMethodHandler<Long> h) {
        this.staticLongMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onStaticBooleanMethod(String template, String sig, StaticMethodHandler<Boolean> h) {
        this.staticBoolMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onVoidMethodMatching(String template, Predicate<String> m, StaticMethodHandler<Void> h) {
        this.voidPredicates.add(new PredicateHandler<>(template, m, h));
    }

    public void onObjectMethod(String template, String sig, InstanceMethodHandler<DvmObject<?>> h) {
        this.objMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onObjectMethodMatching(String template, Predicate<String> m, InstanceMethodHandler<DvmObject<?>> h) {
        this.objMethodPredicates.add(new PredicateHandler<>(template, m, h));
    }

    public void onIntMethod(String template, String sig, InstanceMethodHandler<Integer> h) {
        this.intMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onLongMethod(String template, String sig, InstanceMethodHandler<Long> h) {
        this.longMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onFloatMethod(String template, String sig, InstanceMethodHandler<Float> h) {
        this.floatMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onBooleanMethod(String template, String sig, InstanceMethodHandler<Boolean> h) {
        this.boolMethods.put(sig, new NamedHandler<>(template, h));
    }

    public void onBooleanMethodMatching(String template, Predicate<String> m, InstanceMethodHandler<Boolean> h) {
        this.boolMethodPredicates.add(new PredicateHandler<>(template, m, h));
    }

    public void onNewObject(String template, String sig, StaticMethodHandler<DvmObject<?>> h) {
        this.newObjMethods.put(sig, new NamedHandler<>(template, h));
    }

    public static void ensureClassHierarchies(VM vm) {
        DvmClass objCls = vm.resolveClass("java/lang/Object");
        DvmClass accObjCls = vm.resolveClass("java/lang/reflect/AccessibleObject", objCls);
        DvmClass execCls = vm.resolveClass("java/lang/reflect/Executable", accObjCls);
        vm.resolveClass("java/lang/reflect/Method", execCls);
        DvmClass camMetaCls = vm.resolveClass("android/hardware/camera2/CameraMetadata", objCls);
        vm.resolveClass("android/hardware/camera2/CameraCharacteristics", camMetaCls);
        DvmClass algSpecCls = vm.resolveClass("java/security/spec/AlgorithmParameterSpec", objCls);
        vm.resolveClass("java/security/spec/ECGenParameterSpec", algSpecCls);
        vm.resolveClass("android/security/keystore/KeyGenParameterSpec", algSpecCls);
        DvmClass keyCls = vm.resolveClass("java/security/Key", objCls);
        vm.resolveClass("java/security/PublicKey", keyCls);
        vm.resolveClass("java/security/PrivateKey", keyCls);
        DvmClass certCls = vm.resolveClass("java/security/cert/Certificate", objCls);
        vm.resolveClass("java/security/cert/X509Certificate", certCls);
        DvmClass listCls = vm.resolveClass("java/util/List", objCls);
        vm.resolveClass("java/util/ArrayList", listCls);
        vm.resolveClass("android/hardware/Sensor", objCls);
        vm.resolveClass("android/hardware/SensorManager", objCls);
        vm.resolveClass("android/os/StatFs", objCls);
        vm.resolveClass("android/view/Display", objCls);
    }

    public Map<String, Object> telemetrySnapshot() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("router", "ModularJniRouter");
        m.put("registered_templates", new ArrayList<>(this.registeredTemplates));
        m.put("total_jni_hits", this.totalHits.get());
        m.put("super_delegated_count", this.superDelegatedCount.get());
        m.put("unhandled_count", this.unhandledErrorCount.get());
        m.put("unhandled_signatures", new ArrayList<>(this.unhandledSignatures));
        Map<String, Long> byTemplate = new LinkedHashMap<>();
        for (String t : this.registeredTemplates) {
            AtomicLong c = this.hitsByTemplate.get(t);
            byTemplate.put(t, c != null ? c.get() : 0L);
        }
        m.put("hits_by_template", byTemplate);
        m.put("system_clock_elapsed_ms", this.ctx.elapsedRealtimeMillis());
        m.put("process_start_elapsed_ms", this.ctx.processStartElapsedRealtimeMillis());
        return m;
    }

    @Override
    public DvmObject<?> toReflectedMethod(BaseVM vm, DvmClass dvmClass, String signature) {
        this.recordHit("MetaSecBridgeJniTemplate");
        ensureClassHierarchies(vm);
        return vm.resolveClass("java/lang/reflect/Method").newObject(signature);
    }

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature) {
        NamedHandler<StaticFieldHandler<DvmObject<?>>> nh = this.staticObjFields.get(signature);
        if (nh != null) {
            JniDispatchResult<DvmObject<?>> res = nh.handler().handle(vm, dvmClass, signature);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.getStaticObjectField(vm, dvmClass, signature));
    }

    @Override
    public int getStaticIntField(BaseVM vm, DvmClass dvmClass, String signature) {
        NamedHandler<StaticFieldHandler<Integer>> nh = this.staticIntFields.get(signature);
        if (nh != null) {
            JniDispatchResult<Integer> res = nh.handler().handle(vm, dvmClass, signature);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.getStaticIntField(vm, dvmClass, signature));
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        NamedHandler<InstanceFieldHandler<DvmObject<?>>> nh = this.objFields.get(signature);
        if (nh != null) {
            JniDispatchResult<DvmObject<?>> res = nh.handler().handle(vm, dvmObject, signature);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.getObjectField(vm, dvmObject, signature));
    }

    @Override
    public int getIntField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        NamedHandler<InstanceFieldHandler<Integer>> nh = this.intFields.get(signature);
        if (nh != null) {
            JniDispatchResult<Integer> res = nh.handler().handle(vm, dvmObject, signature);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.getIntField(vm, dvmObject, signature));
    }

    @Override
    public long getLongField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        NamedHandler<InstanceFieldHandler<Long>> nh = this.longFields.get(signature);
        if (nh != null) {
            JniDispatchResult<Long> res = nh.handler().handle(vm, dvmObject, signature);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.getLongField(vm, dvmObject, signature));
    }

    @Override
    public float getFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        NamedHandler<InstanceFieldHandler<Float>> nh = this.floatFields.get(signature);
        if (nh != null) {
            JniDispatchResult<Float> res = nh.handler().handle(vm, dvmObject, signature);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.getFloatField(vm, dvmObject, signature));
    }

    private boolean dispatchVoid(BaseVM vm, DvmClass cls, String signature, VarArg args) {
        for (PredicateHandler<StaticMethodHandler<Void>> ph : this.voidPredicates) {
            if (ph.matcher().test(signature)) {
                JniDispatchResult<Void> res = ph.handler().handle(vm, cls, signature, args);
                if (res.isHandled()) {
                    this.recordHit(ph.templateName());
                    return true;
                }
            }
        }
        return false;
    }

    @Override
    public void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (this.dispatchVoid(vm, dvmClass, signature, varArg)) {
            return;
        }
        this.delegateVoidToSuper(signature, () -> super.callStaticVoidMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (this.dispatchVoid(vm, dvmClass, signature, (VarArg) vaList)) {
            return;
        }
        this.delegateVoidToSuper(signature, () -> super.callStaticVoidMethodV(vm, dvmClass, signature, vaList));
    }

    @Override
    public void callVoidMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (this.dispatchVoid(vm, dvmObject != null ? dvmObject.getObjectType() : null, signature, varArg)) {
            return;
        }
        this.delegateVoidToSuper(signature, () -> super.callVoidMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public void callVoidMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (this.dispatchVoid(vm, dvmObject != null ? dvmObject.getObjectType() : null, signature, (VarArg) vaList)) {
            return;
        }
        this.delegateVoidToSuper(signature, () -> super.callVoidMethodV(vm, dvmObject, signature, vaList));
    }

    private JniDispatchResult<DvmObject<?>> dispatchStaticObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg args) {
        NamedHandler<StaticMethodHandler<DvmObject<?>>> nh = this.staticObjMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<DvmObject<?>> res = nh.handler().handle(vm, dvmClass, signature, args);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                emitJniIfEnabled("callStaticObjectMethod", signature, null, safeJniValue(res.getValue()), null);
                return res;
            }
        }
        for (PredicateHandler<StaticMethodHandler<DvmObject<?>>> ph : this.staticObjPredicates) {
            if (ph.matcher().test(signature)) {
                JniDispatchResult<DvmObject<?>> res = ph.handler().handle(vm, dvmClass, signature, args);
                if (res.isHandled()) {
                    this.recordHit(ph.templateName());
                    emitJniIfEnabled("callStaticObjectMethod", signature, null, safeJniValue(res.getValue()), null);
                    return res;
                }
            }
        }
        return JniDispatchResult.unhandled();
    }

    @Override
    public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        JniDispatchResult<DvmObject<?>> res = this.dispatchStaticObject(vm, dvmClass, signature, varArg);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callStaticObjectMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        JniDispatchResult<DvmObject<?>> res = this.dispatchStaticObject(vm, dvmClass, signature, (VarArg) vaList);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callStaticObjectMethodV(vm, dvmClass, signature, vaList));
    }

    private JniDispatchResult<Integer> dispatchStaticInt(BaseVM vm, DvmClass dvmClass, String signature, VarArg args) {
        Map<String, Object> extra = extractSettingsKeyExtra(signature, args);
        NamedHandler<StaticMethodHandler<Integer>> nh = this.staticIntMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Integer> res = nh.handler().handle(vm, dvmClass, signature, args);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                emitJniIfEnabled("callStaticIntMethod", signature, null, extra, res.getValue(), null);
                return res;
            }
        }
        for (PredicateHandler<StaticMethodHandler<Integer>> ph : this.staticIntPredicates) {
            if (ph.matcher().test(signature)) {
                JniDispatchResult<Integer> res = ph.handler().handle(vm, dvmClass, signature, args);
                if (res.isHandled()) {
                    this.recordHit(ph.templateName());
                    emitJniIfEnabled("callStaticIntMethod", signature, null, extra, res.getValue(), null);
                    return res;
                }
            }
        }
        return JniDispatchResult.unhandled();
    }

    @Override
    public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        JniDispatchResult<Integer> res = this.dispatchStaticInt(vm, dvmClass, signature, varArg);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callStaticIntMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        JniDispatchResult<Integer> res = this.dispatchStaticInt(vm, dvmClass, signature, (VarArg) vaList);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callStaticIntMethodV(vm, dvmClass, signature, vaList));
    }

    @Override
    public long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        NamedHandler<StaticMethodHandler<Long>> nh = this.staticLongMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Long> res = nh.handler().handle(vm, dvmClass, signature, varArg);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callStaticLongMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        NamedHandler<StaticMethodHandler<Long>> nh = this.staticLongMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Long> res = nh.handler().handle(vm, dvmClass, signature, (VarArg) vaList);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callStaticLongMethodV(vm, dvmClass, signature, vaList));
    }

    @Override
    public boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        NamedHandler<StaticMethodHandler<Boolean>> nh = this.staticBoolMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Boolean> res = nh.handler().handle(vm, dvmClass, signature, varArg);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callStaticBooleanMethod(vm, dvmClass, signature, varArg));
    }

    @Override
    public boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        NamedHandler<StaticMethodHandler<Boolean>> nh = this.staticBoolMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Boolean> res = nh.handler().handle(vm, dvmClass, signature, (VarArg) vaList);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callStaticBooleanMethodV(vm, dvmClass, signature, vaList));
    }

    private JniDispatchResult<DvmObject<?>> dispatchObjectMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg args) {
        Map<String, Object> extra = extractPackageCertShaExtra(signature);
        NamedHandler<InstanceMethodHandler<DvmObject<?>>> nh = this.objMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<DvmObject<?>> res = nh.handler().handle(vm, dvmObject, signature, args);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                emitJniIfEnabled("callObjectMethod", signature, null, extra, safeJniValue(res.getValue()), null);
                return res;
            }
        }
        for (PredicateHandler<InstanceMethodHandler<DvmObject<?>>> ph : this.objMethodPredicates) {
            if (ph.matcher().test(signature)) {
                JniDispatchResult<DvmObject<?>> res = ph.handler().handle(vm, dvmObject, signature, args);
                if (res.isHandled()) {
                    this.recordHit(ph.templateName());
                    emitJniIfEnabled("callObjectMethod", signature, null, extra, safeJniValue(res.getValue()), null);
                    return res;
                }
            }
        }
        return JniDispatchResult.unhandled();
    }

    @Override
    public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        JniDispatchResult<DvmObject<?>> res = this.dispatchObjectMethod(vm, dvmObject, signature, varArg);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callObjectMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        JniDispatchResult<DvmObject<?>> res = this.dispatchObjectMethod(vm, dvmObject, signature, (VarArg) vaList);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callObjectMethodV(vm, dvmObject, signature, vaList));
    }

    @Override
    public int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        NamedHandler<InstanceMethodHandler<Integer>> nh = this.intMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Integer> res = nh.handler().handle(vm, dvmObject, signature, varArg);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callIntMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        NamedHandler<InstanceMethodHandler<Integer>> nh = this.intMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Integer> res = nh.handler().handle(vm, dvmObject, signature, (VarArg) vaList);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callIntMethodV(vm, dvmObject, signature, vaList));
    }

    @Override
    public long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        NamedHandler<InstanceMethodHandler<Long>> nh = this.longMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Long> res = nh.handler().handle(vm, dvmObject, signature, varArg);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callLongMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        NamedHandler<InstanceMethodHandler<Long>> nh = this.longMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Long> res = nh.handler().handle(vm, dvmObject, signature, (VarArg) vaList);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callLongMethodV(vm, dvmObject, signature, vaList));
    }

    @Override
    public float callFloatMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        NamedHandler<InstanceMethodHandler<Float>> nh = this.floatMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Float> res = nh.handler().handle(vm, dvmObject, signature, (VarArg) vaList);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.callFloatMethodV(vm, dvmObject, signature, vaList));
    }

    private JniDispatchResult<Boolean> dispatchBoolMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg args) {
        Integer arg0 = extractTransportArg0(signature, args);
        NamedHandler<InstanceMethodHandler<Boolean>> nh = this.boolMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<Boolean> res = nh.handler().handle(vm, dvmObject, signature, args);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                emitJniIfEnabled("callBooleanMethod", signature, arg0, res.getValue(), null);
                return res;
            }
        }
        for (PredicateHandler<InstanceMethodHandler<Boolean>> ph : this.boolMethodPredicates) {
            if (ph.matcher().test(signature)) {
                JniDispatchResult<Boolean> res = ph.handler().handle(vm, dvmObject, signature, args);
                if (res.isHandled()) {
                    this.recordHit(ph.templateName());
                    emitJniIfEnabled("callBooleanMethod", signature, arg0, res.getValue(), null);
                    return res;
                }
            }
        }
        return JniDispatchResult.unhandled();
    }

    @Override
    public boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        JniDispatchResult<Boolean> res = this.dispatchBoolMethod(vm, dvmObject, signature, varArg);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callBooleanMethod(vm, dvmObject, signature, varArg));
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        JniDispatchResult<Boolean> res = this.dispatchBoolMethod(vm, dvmObject, signature, (VarArg) vaList);
        if (res.isHandled()) {
            return res.getValue();
        }
        return this.delegateToSuper(signature, () -> super.callBooleanMethodV(vm, dvmObject, signature, vaList));
    }

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        NamedHandler<StaticMethodHandler<DvmObject<?>>> nh = this.newObjMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<DvmObject<?>> res = nh.handler().handle(vm, dvmClass, signature, varArg);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.newObject(vm, dvmClass, signature, varArg));
    }

    @Override
    public DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        NamedHandler<StaticMethodHandler<DvmObject<?>>> nh = this.newObjMethods.get(signature);
        if (nh != null) {
            JniDispatchResult<DvmObject<?>> res = nh.handler().handle(vm, dvmClass, signature, (VarArg) vaList);
            if (res.isHandled()) {
                this.recordHit(nh.templateName());
                return res.getValue();
            }
        }
        return this.delegateToSuper(signature, () -> super.newObjectV(vm, dvmClass, signature, vaList));
    }

    @Override
    public DvmObject<?> toReflectedMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod) {
        return vm.resolveClass("java/lang/reflect/Method").newObject(dvmMethod);
    }
}
