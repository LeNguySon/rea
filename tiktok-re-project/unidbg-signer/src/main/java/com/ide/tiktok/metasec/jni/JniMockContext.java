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
    private static final long BASE_BOOT_UPTIME_MS = 1_845_200L;
    private static final long BASE_PROCESS_START_MS = 12_450L;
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

    /** Monotonically advancing SystemClock.elapsedRealtime() / uptimeMillis() avoiding frozen-clock detection. */
    public long elapsedRealtimeMillis() {
        long deltaMs = Math.max(0L, System.currentTimeMillis() - PROCESS_START_WALL_MS);
        return BASE_BOOT_UPTIME_MS + deltaMs;
    }

    /** Monotonically advancing SystemClock.elapsedRealtimeNanos() with sub-millisecond nanoTime resolution. */
    public long elapsedRealtimeNanos() {
        long deltaNs = Math.max(0L, System.nanoTime() - PROCESS_START_NANO);
        return (BASE_BOOT_UPTIME_MS * 1_000_000L) + deltaNs;
    }

    /** Consistent Process.getStartElapsedRealtime() strictly earlier than elapsedRealtimeMillis(). */
    public long processStartElapsedRealtimeMillis() {
        return BASE_PROCESS_START_MS;
    }
}
