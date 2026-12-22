package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmObject;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Shared dynamic context passed to all Modular JNI Mock Templates.
 * Guarantees stateless per-request DeviceProfileConfig rotation and monotonic SystemClock advancement.
 */
public final class JniMockContext {
    private static final long PROCESS_START_WALL_MS = System.currentTimeMillis();
    private static final long PROCESS_START_NANO = System.nanoTime();

    public record HttpRelayResponse(int statusCode, byte[] body) {}

    @FunctionalInterface
    public interface HttpRelayCallback {
        HttpRelayResponse post(String url, byte[] body, String requestTag);
    }

    private final Supplier<DeviceProfileConfig> profileSupplier;
    private final Path workDir;
    private final Supplier<DvmObject<?>> appContextSupplier;
    private final Map<String, String> prefStore;
    private final AtomicLong sessionHandle;
    private final AtomicLong threadTimeCalls = new AtomicLong(0L);
    private final HttpRelayCallback httpRelayCallback;

    public JniMockContext(
            Supplier<DeviceProfileConfig> profileSupplier,
            Path workDir,
            Supplier<DvmObject<?>> appContextSupplier,
            Map<String, String> prefStore,
            AtomicLong sessionHandle
    ) {
        this(profileSupplier, workDir, appContextSupplier, prefStore, sessionHandle, null);
    }

    public JniMockContext(
            Supplier<DeviceProfileConfig> profileSupplier,
            Path workDir,
            Supplier<DvmObject<?>> appContextSupplier,
            Map<String, String> prefStore,
            AtomicLong sessionHandle,
            HttpRelayCallback httpRelayCallback
    ) {
        this.profileSupplier = profileSupplier;
        this.workDir = workDir;
        this.appContextSupplier = appContextSupplier;
        this.prefStore = prefStore;
        this.sessionHandle = sessionHandle;
        this.httpRelayCallback = httpRelayCallback;
    }

    public DeviceProfileConfig profile() {
        return this.profileSupplier.get();
    }

    public Path workDir() {
        return this.workDir;
    }

    public DvmObject<?> appContext() {
        return this.appContextSupplier != null ? this.appContextSupplier.get() : null;
    }

    public Map<String, String> prefStore() {
        return this.prefStore;
    }

    public AtomicLong sessionHandle() {
        return this.sessionHandle;
    }

    public HttpRelayCallback httpRelayCallback() {
        return this.httpRelayCallback;
    }

    public long currentTimeMillis() {
        DeviceProfileConfig p = this.profile();
        if (p != null && p.requestTimestampMs > 0L) {
            return p.requestTimestampMs < 10_000_000_000L
                    ? p.requestTimestampMs * 1000L
                    : p.requestTimestampMs;
        }
        return System.currentTimeMillis();
    }

    public long currentThreadTimeMillis() {
        long calls = this.threadTimeCalls.incrementAndGet();
        DeviceProfileConfig p = this.profile();
        long base = p != null ? p.effectiveThreadTimeBaseMs() : 18L;
        return base + calls * 2L;
    }

    public long elapsedRealtimeMillis() {
        DeviceProfileConfig p = this.profile();
        long bootMs = p != null ? p.effectiveBootUptimeMs() : 1_845_200L;
        long deltaMs = Math.max(0L, System.currentTimeMillis() - PROCESS_START_WALL_MS);
        return bootMs + deltaMs;
    }

    public long elapsedRealtimeNanos() {
        DeviceProfileConfig p = this.profile();
        long bootMs = p != null ? p.effectiveBootUptimeMs() : 1_845_200L;
        long deltaNs = Math.max(0L, System.nanoTime() - PROCESS_START_NANO);
        return (bootMs * 1_000_000L) + deltaNs;
    }

    public long processStartElapsedRealtimeMillis() {
        DeviceProfileConfig p = this.profile();
        long procMs = p != null ? p.effectiveProcessStartMs() : 12_450L;
        return Math.min(procMs, this.elapsedRealtimeMillis() - 500L);
    }
}
