package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.virtualmodule.android.AndroidModule;
import com.github.unidbg.virtualmodule.android.JniGraphics;
import com.github.unidbg.virtualmodule.android.MediaNdkModule;
import com.ide.tiktok.metasec.jni.BuildAndRuntimeJniTemplate;
import com.ide.tiktok.metasec.jni.ContextAndPackageJniTemplate;
import com.ide.tiktok.metasec.jni.HardwareSensorsAndDisplayJniTemplate;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.MetaSecBridgeJniTemplate;
import com.ide.tiktok.metasec.jni.ModularJniRouter;
import com.ide.tiktok.metasec.jni.SystemServicesJniTemplate;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Supplier;

public final class SdiHandshakeManager implements AutoCloseable {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String WORKER_EVENT_PREFIX = "@@SDI_EVT@@";
    private static final int MAX_CONCURRENT_SESSIONS = Math.max(1, Integer.getInteger("metasec.sdi.maxSessions", 4));
    private static final long SESSION_TTL_MS = Long.getLong("metasec.sdi.ttlMs", 45_000L);
    private static final long STEP_WAIT_MS = Long.getLong("metasec.sdi.stepWaitMs", 20_000L);
    private static final long FINAL_DRAIN_WAIT_MS = Long.getLong("metasec.sdi.finalDrainMs", 1_500L);
    private static final int MAX_RELAY_STEPS = 10;
    static final int MAX_RESPONSE_BYTES = 262_144;
    static final int MAX_RESPONSE_B64_LEN = 384 * 1024;

    public static final class BusyException extends RuntimeException {
        public BusyException(String message) {
            super(message);
        }
    }

    public static final class NotFoundException extends RuntimeException {
        public NotFoundException(String message) {
            super(message);
        }
    }

    private final Supplier<DeviceProfileConfig> defaultProfileSupplier;
    private final Function<DeviceProfileConfig, String> tokenResolver;
    private final ConcurrentHashMap<String, HandshakeSession> sessions = new ConcurrentHashMap<>();
    private final ScheduledExecutorService reaper;

    public SdiHandshakeManager(Supplier<DeviceProfileConfig> defaultProfileSupplier) {
        this(defaultProfileSupplier, null);
    }

    public SdiHandshakeManager(
            Supplier<DeviceProfileConfig> defaultProfileSupplier,
            Function<DeviceProfileConfig, String> tokenResolver
    ) {
        this.defaultProfileSupplier = defaultProfileSupplier != null ? defaultProfileSupplier : DeviceProfileConfig::loadDefault;
        this.tokenResolver = tokenResolver;
        this.reaper = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "sdi-handshake-reaper");
            t.setDaemon(true);
            return t;
        });
        this.reaper.scheduleAtFixedRate(this::reapExpired, 5L, 5L, TimeUnit.SECONDS);
    }

    public Map<String, Object> start(DeviceProfileConfig requestProfile, String did, String iid, boolean includeRiReport) {
        reapExpired();
        if (sessions.size() >= MAX_CONCURRENT_SESSIONS) {
            throw new BusyException("SDI handshake capacity full");
        }
        DeviceProfileConfig profile = requestProfile != null ? requestProfile.copy() : defaultProfileSupplier.get().copy();
        if (did != null && !did.isEmpty()) {
            profile.deviceId = did;
        }
        if (iid != null && !iid.isEmpty()) {
            profile.installId = iid;
        }
        profile.secDeviceToken = "";
        String id = UUID.randomUUID().toString();
        HandshakeSession session = new HandshakeSession(id, profile, includeRiReport, tokenResolver);
        if (sessions.size() >= MAX_CONCURRENT_SESSIONS || sessions.putIfAbsent(id, session) != null) {
            throw new BusyException("SDI handshake capacity full");
        }
        session.startWorker();
        return awaitNextResult(session);
    }

    public Map<String, Object> continueStep(String handshakeId, int statusCode, byte[] responseBody) {
        if (handshakeId == null || handshakeId.isBlank()) {
            throw new IllegalArgumentException("handshake_id is required");
        }
        if (statusCode < 100 || statusCode > 599) {
            throw new IllegalArgumentException("status_code must be within 100..599");
        }
        if (responseBody != null && responseBody.length > MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException("response body exceeds 256 KiB limit");
        }
        HandshakeSession session = sessions.get(handshakeId);
        if (session == null || session.isExpired()) {
            if (session != null) {
                removeAndCancel(handshakeId, session);
            }
            throw new NotFoundException("handshake session not found or expired");
        }
        session.touch();
        if (!session.isAlive()) {
            removeAndCancel(handshakeId, session);
            return session.buildDoneResponse();
        }
        session.nextRequestSlot = new CompletableFuture<>();
        if (!session.sendResponseToWorker(statusCode, responseBody == null ? new byte[0] : responseBody)) {
            removeAndCancel(handshakeId, session);
            return session.buildDoneResponse();
        }
        return awaitNextResult(session);
    }

    public int activeSessionCount() {
        return sessions.size();
    }

    private Map<String, Object> awaitNextResult(HandshakeSession session) {
        long waitMs = STEP_WAIT_MS;
        boolean readyToFinish = !session.rawSdiPref.isEmpty()
                && (!session.includeRiReport || session.riReportSent.get());
        if (readyToFinish) {
            waitMs = FINAL_DRAIN_WAIT_MS;
        }
        try {
            StepEvent evt = session.nextRequestSlot.get(waitMs, TimeUnit.MILLISECONDS);
            if (evt == null || evt.done) {
                removeAndCancel(session.id, session);
                return session.buildDoneResponse();
            }
            return session.buildStepResponse(evt.stepName, evt.relayRequest);
        } catch (TimeoutException te) {
            if (!readyToFinish) {
                session.workerError = "step_timeout";
            }
            removeAndCancel(session.id, session);
            return session.buildDoneResponse();
        } catch (Exception e) {
            if (session.workerError.isEmpty()) {
                session.workerError = sanitizeWorkerDiagLine(e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            removeAndCancel(session.id, session);
            return session.buildDoneResponse();
        }
    }

    private void reapExpired() {
        long now = System.currentTimeMillis();
        for (Map.Entry<String, HandshakeSession> entry : sessions.entrySet()) {
            if (now - entry.getValue().lastActivityMs.get() > SESSION_TTL_MS) {
                removeAndCancel(entry.getKey(), entry.getValue());
            }
        }
    }

    private void removeAndCancel(String id, HandshakeSession session) {
        sessions.remove(id, session);
        session.cancel();
    }

    @Override
    public void close() {
        reaper.shutdownNow();
        for (Map.Entry<String, HandshakeSession> entry : sessions.entrySet()) {
            removeAndCancel(entry.getKey(), entry.getValue());
        }
    }

    private static String extractPath(String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        try {
            String p = URI.create(url).getPath();
            return p == null ? "" : p;
        } catch (Exception ignored) {
            int q = url.indexOf('?');
            String base = q >= 0 ? url.substring(0, q) : url;
            int scheme = base.indexOf("://");
            int slash = scheme >= 0 ? base.indexOf('/', scheme + 3) : base.indexOf('/');
            return slash >= 0 ? base.substring(slash) : "";
        }
    }

    static String resolveWorkerBackend(String osName, String configuredBackend) {
        String cfg = configuredBackend == null ? "" : configuredBackend.trim().toLowerCase(java.util.Locale.ROOT);
        if ("dynarmic".equals(cfg) || "unicorn2".equals(cfg)) {
            return cfg;
        }
        return "unicorn2";
    }

    static List<String> buildWorkerCommandArgs(
            String javaExe,
            int javaFeatureVersion,
            Path workDir,
            String workerBackend,
            String cp) {
        String workTmp = workDir.toString();
        List<String> cmdArgs = new java.util.ArrayList<>();
        cmdArgs.add(javaExe);
        if (javaFeatureVersion >= 21) {
            cmdArgs.add("--enable-native-access=ALL-UNNAMED");
        }
        cmdArgs.add("-Xmx256m");
        cmdArgs.add("-XX:-CreateCoredumpOnCrash");
        cmdArgs.add("-XX:ErrorFile=" + workDir.resolve("hs_err_sdi.log"));
        cmdArgs.add("-Dmetasec.sdi.backend=" + workerBackend);
        cmdArgs.add("-Djava.io.tmpdir=" + workTmp);
        cmdArgs.add("-Djna.tmpdir=" + workTmp);
        cmdArgs.add("-cp");
        cmdArgs.add(cp);
        cmdArgs.add(SdiHandshakeManager.class.getName());
        cmdArgs.add("--worker");
        return cmdArgs;
    }

    private static final java.util.regex.Pattern SENSITIVE_DIAG_KV_PATTERN = java.util.regex.Pattern.compile(
            "(?i)(\"?(?:cookie|sessionid|x-tt-token|authorization|raw_sdi|secret|password|sec_device_token|sdi_token|mstoken)\"?\\s*[:=]\\s*)(?:bearer\\s+)?(\"[^\"]*\"|[^\\s,;]+)");

    static boolean isWorkerDiagLine(String line) {
        if (line == null || line.isEmpty()) {
            return false;
        }
        return line.contains("MemoryWrite")
                || line.contains("FATAL")
                || line.contains("Exception")
                || line.contains("EXCEPTION")
                || line.contains("Error")
                || line.contains("debugger break");
    }

    static String sanitizeWorkerDiagLine(String line) {
        if (line == null) {
            return "";
        }
        String redacted = SENSITIVE_DIAG_KV_PATTERN.matcher(line).replaceAll("$1[REDACTED]");
        if (redacted.length() > 320) {
            return redacted.substring(0, 320) + "...";
        }
        return redacted;
    }

    static int resolveWorkerSdk(DeviceProfileConfig profile) {
        if (profile != null && profile.sdkInt >= 23) {
            return profile.sdkInt;
        }
        return 33;
    }

    private static boolean isValidSecToken(String val) {
        if (val == null) {
            return false;
        }
        String t = val.trim();
        if (t.isEmpty() || t.length() > 512) {
            return false;
        }
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isHexCipher64(String val) {
        if (val == null || val.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = val.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static void deleteTreeQuietly(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        for (int attempt = 0; attempt < 3; attempt++) {
            try (var walk = Files.walk(root, new FileVisitOption[0])) {
                walk.sorted(Comparator.reverseOrder())
                        .forEach(p -> {
                            try {
                                Files.deleteIfExists(p);
                            } catch (Exception ignored) {
                            }
                        });
            } catch (Exception ignored) {
            }
            if (!Files.exists(root)) {
                return;
            }
            try {
                Thread.sleep(25L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private record RelayRequest(String method, String url, String path, String requestTag, String bodyB64) {
        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("method", method);
            m.put("url", url);
            m.put("path", path);
            m.put("request_tag", requestTag);
            m.put("body_b64", bodyB64);
            return m;
        }
    }

    private record StepEvent(boolean done, String stepName, RelayRequest relayRequest) {}

    private static final class HandshakeAbortedException extends RuntimeException {}

    private static final class HandshakeSession {
        final String id;
        final DeviceProfileConfig profile;
        final boolean includeRiReport;
        final Function<DeviceProfileConfig, String> tokenResolver;
        final AtomicLong lastActivityMs = new AtomicLong(System.currentTimeMillis());
        final AtomicInteger stepsCompleted = new AtomicInteger(0);
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        final AtomicBoolean riReportSent = new AtomicBoolean(false);
        volatile String rawSdiPref = "";
        volatile String resolvedSecToken = "";
        volatile String workerError = "";
        volatile CompletableFuture<StepEvent> nextRequestSlot = new CompletableFuture<>();
        private Path workDir;
        private Process process;
        private BufferedWriter childStdin;
        private Thread readerThread;

        HandshakeSession(
                String id,
                DeviceProfileConfig profile,
                boolean includeRiReport,
                Function<DeviceProfileConfig, String> tokenResolver
        ) {
            this.id = id;
            this.profile = profile;
            this.includeRiReport = includeRiReport;
            this.tokenResolver = tokenResolver;
        }

        void touch() {
            lastActivityMs.set(System.currentTimeMillis());
        }

        boolean isExpired() {
            return System.currentTimeMillis() - lastActivityMs.get() > SESSION_TTL_MS;
        }

        boolean isAlive() {
            Process p = process;
            return p != null && p.isAlive() && !cancelled.get();
        }

        void startWorker() {
            try {
                workDir = Files.createTempDirectory("sdi-hs-");
                String workTmp = workDir.toString();
                String javaExe = ProcessHandle.current().info().command().orElse("java");
                String cp = System.getProperty("java.class.path", "app.jar");
                String workerBackend = resolveWorkerBackend(
                        System.getProperty("os.name", ""),
                        System.getProperty("metasec.sdi.backend", ""));
                List<String> cmdArgs = buildWorkerCommandArgs(
                        javaExe,
                        Runtime.version().feature(),
                        workDir,
                        workerBackend,
                        cp);
                ProcessBuilder pb = new ProcessBuilder(cmdArgs);
                pb.redirectErrorStream(true);
                Map<String, String> env = pb.environment();
                env.remove("METASEC_INTERNAL_SECRET");
                env.put("TMPDIR", workTmp);
                env.put("TMP", workTmp);
                env.put("TEMP", workTmp);
                process = pb.start();
                childStdin = new BufferedWriter(new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8));
                Map<String, Object> initMsg = new LinkedHashMap<>();
                initMsg.put("work_dir", workDir.toString());
                initMsg.put("include_ri_report", includeRiReport);
                initMsg.put("profile", profile.toJsonObject());
                synchronized (this) {
                    childStdin.write(JSON.writeValueAsString(initMsg));
                    childStdin.newLine();
                    childStdin.flush();
                }
                readerThread = new Thread(this::readWorkerEvents, "sdi-hs-" + id.substring(0, 8));
                readerThread.setDaemon(true);
                readerThread.start();
            } catch (Exception e) {
                System.err.println("[sdi-handshake] worker launch failed: " + e.getMessage());
                nextRequestSlot.complete(new StepEvent(true, "done", null));
                cancel();
            }
        }

        synchronized boolean sendResponseToWorker(int statusCode, byte[] body) {
            if (cancelled.get() || childStdin == null || process == null || !process.isAlive()) {
                return false;
            }
            try {
                Map<String, Object> msg = new LinkedHashMap<>();
                msg.put("status_code", statusCode);
                msg.put("body_b64", Base64.getEncoder().encodeToString(body));
                childStdin.write(JSON.writeValueAsString(msg));
                childStdin.newLine();
                childStdin.flush();
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        private void readWorkerEvents() {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while (!cancelled.get() && (line = br.readLine()) != null) {
                    if (!line.startsWith(WORKER_EVENT_PREFIX)) {
                        if (isWorkerDiagLine(line)) {
                            System.err.println("[sdi-worker] " + sanitizeWorkerDiagLine(line));
                        }
                        continue;
                    }
                    JsonNode evt = JSON.readTree(line.substring(WORKER_EVENT_PREFIX.length()));
                    String rawSdi = evt.path("raw_sdi").asText("");
                    if (isValidSecToken(rawSdi)) {
                        rawSdiPref = rawSdi.trim();
                    }
                    String directTok = evt.path("sec_device_token").asText("");
                    if (isValidSecToken(directTok) && !isHexCipher64(directTok)) {
                        resolvedSecToken = directTok.trim();
                    }
                    if (evt.has("steps_completed")) {
                        stepsCompleted.set(evt.get("steps_completed").asInt(stepsCompleted.get()));
                    }
                    if (evt.has("ri_report_sent") && evt.get("ri_report_sent").asBoolean(false)) {
                        riReportSent.set(true);
                    }
                    String kind = evt.path("type").asText("");
                    if ("step".equals(kind)) {
                        RelayRequest req = new RelayRequest(
                                evt.path("method").asText("POST"),
                                evt.path("url").asText(""),
                                evt.path("path").asText(""),
                                evt.path("request_tag").asText(""),
                                evt.path("body_b64").asText(""));
                        nextRequestSlot.complete(new StepEvent(false, req.path, req));
                    } else if ("done".equals(kind) || "error".equals(kind)) {
                        if ("error".equals(kind)) {
                            String errMsg = evt.path("error").asText("");
                            if (!errMsg.isEmpty()) {
                                workerError = sanitizeWorkerDiagLine(errMsg);
                                System.err.println("[sdi-handshake] worker terminated: " + workerError);
                            }
                        }
                        nextRequestSlot.complete(new StepEvent(true, "done", null));
                        break;
                    }
                }
            } catch (Exception e) {
                if (!cancelled.get()) {
                    System.err.println("[sdi-handshake] reader failed: " + e.getMessage());
                }
            } finally {
                if (!nextRequestSlot.isDone()) {
                    nextRequestSlot.complete(new StepEvent(true, "done", null));
                }
                cleanupProcess();
            }
        }

        private void cleanupProcess() {
            Process p = process;
            if (p != null) {
                try {
                    if (p.isAlive()) {
                        p.waitFor(800L, TimeUnit.MILLISECONDS);
                    }
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                if (p.isAlive()) {
                    p.destroyForcibly();
                    try {
                        p.waitFor(500L, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
            deleteTreeQuietly(workDir);
        }

        void cancel() {
            cancelled.set(true);
            BufferedWriter bw = childStdin;
            if (bw != null) {
                try {
                    bw.close();
                } catch (Exception ignored) {
                }
            }
            Process p = process;
            if (p != null && p.isAlive()) {
                p.destroyForcibly();
            }
            CompletableFuture<StepEvent> nrs = nextRequestSlot;
            if (nrs != null && !nrs.isDone()) {
                nrs.complete(new StepEvent(true, "done", null));
            }
            if (Thread.currentThread() != readerThread) {
                if (p != null) {
                    try {
                        p.waitFor(500L, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
                deleteTreeQuietly(workDir);
            }
        }

        String findSecDeviceToken() {
            String cached = resolvedSecToken;
            if (isValidSecToken(cached)) {
                return cached.trim();
            }
            String raw = rawSdiPref;
            if (raw.isEmpty()) {
                return "";
            }
            if (!isHexCipher64(raw)) {
                return raw;
            }
            DeviceProfileConfig copy = profile.copy();
            copy.secDeviceToken = raw;
            if (tokenResolver != null) {
                String decoded = tokenResolver.apply(copy);
                if (isValidSecToken(decoded)) {
                    String clean = decoded.trim();
                    resolvedSecToken = clean;
                    return clean;
                }
                return "";
            }
            try (MetaSecEngine resolverEngine = new MetaSecEngine(() -> copy)) {
                resolverEngine.applyStatelessRequestProfile(copy, copy.deviceId, copy.installId);
                String decoded = resolverEngine.resolveSecDeviceToken();
                if (isValidSecToken(decoded)) {
                    resolvedSecToken = decoded;
                    return decoded;
                }
            } catch (Exception ignored) {
            }
            return "";
        }

        Map<String, Object> buildStepResponse(String stepName, RelayRequest req) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("handshake_id", id);
            out.put("done", false);
            out.put("step", stepName);
            out.put("request", req.toMap());
            out.put("sec_device_token", findSecDeviceToken());
            out.put("ri_report_sent", riReportSent.get());
            out.put("steps_completed", stepsCompleted.get());
            return out;
        }

        Map<String, Object> buildDoneResponse() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("handshake_id", id);
            out.put("done", true);
            out.put("step", "done");
            out.put("request", null);
            out.put("sec_device_token", findSecDeviceToken());
            out.put("ri_report_sent", riReportSent.get());
            out.put("steps_completed", stepsCompleted.get());
            String err = workerError;
            if (err != null && !err.isEmpty()) {
                out.put("error", err);
            }
            return out;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || !"--worker".equals(args[0])) {
            throw new IllegalArgumentException("Expected --worker");
        }
        new ChildWorker().run();
    }

    private static final class ChildWorker {
        private final Map<String, String> prefStore = new ConcurrentHashMap<>();
        private final AtomicInteger stepsCompleted = new AtomicInteger(0);
        private final AtomicBoolean riReportSent = new AtomicBoolean(false);
        private volatile boolean includeRiReport;
        private volatile BufferedReader stdinReader;
        private volatile String resolvedSecToken = "";

        void run() {
            Path workDir = null;
            boolean safeWorkDir = false;
            try {
                stdinReader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
                String initLine = stdinReader.readLine();
                if (initLine == null || initLine.isBlank()) {
                    return;
                }
                JsonNode init = JSON.readTree(initLine);
                String rawWorkDir = init.path("work_dir").asText("").trim();
                if (rawWorkDir.isEmpty()) {
                    workDir = Files.createTempDirectory("sdi-hs-");
                } else {
                    workDir = Path.of(rawWorkDir).toAbsolutePath().normalize();
                }
                safeWorkDir = isSafeTempWorkDir(workDir);
                Files.createDirectories(workDir);
                includeRiReport = init.path("include_ri_report").asBoolean(false);
                DeviceProfileConfig profile = DeviceProfileConfig.fromJson(init.get("profile"));
                profile.secDeviceToken = "";
                ApkVersionSignatureSpec.Spec sdiSpec = ApkVersionSignatureSpec.forVersion(profile.appVersion);

                File metasec = extractNative(
                        sdiSpec.soResourcePath("libmetasec_ov.so"),
                        workDir.resolve("libmetasec_ov.so"));
                File cxx = extractNative(
                        sdiSpec.soResourcePath("libc++_shared.so"),
                        workDir.resolve("libc++_shared.so"));
                AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(true) {
                    @Override
                    public AndroidEmulator build() {
                        return new AndroidARM64Emulator(this.processName, this.rootDir, this.backendFactories) {
                            @Override
                            protected Memory createMemory(
                                    UnixSyscallHandler<AndroidFileIO> syscallHandler,
                                    String[] envs) {
                                return new AslrRuntimeSupport.AslrAndroidElfLoader(this, syscallHandler);
                            }

                            @Override
                            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                                ResilientARM64SyscallHandler h = new ResilientARM64SyscallHandler(svcMemory, profile);
                                h.setEnableThreadDispatcher(true);
                                return h;
                            }

                            @Override
                            protected Debugger createConsoleDebugger() {
                                return createFailFastDebugger();
                            }
                        };
                    }
                };
                String osName = System.getProperty("os.name", "");
                String requestedBackend = System.getProperty("metasec.sdi.backend", "");
                String effectiveBackend = resolveWorkerBackend(osName, requestedBackend);
                if ("dynarmic".equals(effectiveBackend)) {
                    if (!MetaSecEngine.tryAddBackendFactory(builder, "com.github.unidbg.arm.backend.DynarmicFactory")) {
                        MetaSecEngine.tryAddBackendFactory(builder, "com.github.unidbg.arm.backend.Unicorn2Factory");
                    }
                } else {
                    MetaSecEngine.tryAddBackendFactory(builder, "com.github.unidbg.arm.backend.Unicorn2Factory");
                }
                builder.setProcessName(profile.packageName);
                AndroidEmulator emu = builder.build();
                Memory memory = emu.getMemory();
                memory.setLibraryResolver(new AslrRuntimeSupport.SdkAlignedAndroidResolver(resolveWorkerSdk(profile)));
                emu.getSyscallHandler().addIOResolver(
                        SandboxVfsResolver.createAndroidFilesIoResolver(workDir, () -> profile, null));
                SandboxVfsResolver vfs = new SandboxVfsResolver(profile);
                emu.getSyscallHandler().addIOResolver(vfs);
                vfs.installSystemPropertyHook(emu);
                VM vm = emu.createDalvikVM();
                ModularJniRouter.ensureClassHierarchies(vm);
                DvmObject<?> appCtx = vm.resolveClass(
                        "android/app/Application",
                        vm.resolveClass("android/content/ContextWrapper",
                                vm.resolveClass("android/content/Context")))
                        .newObject(null);
                AtomicLong handleRef = new AtomicLong(0L);
                final Path wd = workDir;
                JniMockContext jniCtx = new JniMockContext(
                        () -> profile,
                        wd,
                        () -> appCtx,
                        prefStore,
                        handleRef,
                        this::onHttpRelay);
                ModularJniRouter router = new ModularJniRouter(jniCtx)
                        .install(new BuildAndRuntimeJniTemplate())
                        .install(new ContextAndPackageJniTemplate())
                        .install(new SystemServicesJniTemplate())
                        .install(new HardwareSensorsAndDisplayJniTemplate())
                        .install(new MetaSecBridgeJniTemplate());
                vm.setJni(router);
                vm.setVerbose(Boolean.getBoolean("metasec.verbose"));
                NativeMemoryGuard sdiGuard = new NativeMemoryGuard(emu, vm);
                new AndroidModule(emu, vm).register(memory);
                new MediaNdkModule(emu, vm).register(memory);
                new JniGraphics(emu, vm).register(memory);
                NpthDlVirtualModule npth = new NpthDlVirtualModule(emu, vm);
                npth.register(memory);
                vfs.setNpthDlModule(npth);
                NpthDlVirtualModule.installArtMethodBridge(emu, vm, () -> profile, jniCtx);
                DvmClass k = vm.resolveClass("ms/bd/o/k");
                DvmClass a0 = vm.resolveClass("ms/bd/o/a0", k);
                vm.resolveClass("com/bytedance/mobsec/metasec/ov/MS", a0);
                DvmClass b0 = vm.resolveClass("ms/bd/o/b0");
                vm.resolveClass("com/bytedance/mobsec/metasec/ov/MSB", b0);
                vm.loadLibrary(cxx, false);
                DalvikModule dm = vm.loadLibrary(metasec, true);
                Module mod = dm.getModule();
                vfs.setLoadedModuleRange(mod.base, mod.size);
                if ("48.4.2".equals(sdiSpec.appVersion()) && mod != null) {
                    long signModePatchAddr = mod.base + 0x5f920L;
                    byte[] origInsn = emu.getBackend().mem_read(signModePatchAddr, 4);
                    if (origInsn.length == 4
                            && (origInsn[0] & 0xFF) == 0x01
                            && (origInsn[1] & 0xFF) == 0x27
                            && (origInsn[2] & 0xFF) == 0x80
                            && (origInsn[3] & 0xFF) == 0x52) {
                        emu.getBackend().mem_write(
                                signModePatchAddr,
                                new byte[] {0x21, 0x2E, (byte) 0x80, 0x52});
                    }
                }
                dm.callJNI_OnLoad(emu);

                callNative(emu, vm, k, MetaSecEngine.OP_SDK_INIT, 0, 0L, null, appCtx);
                callNative(emu, vm, k, MetaSecEngine.OP_APP_REGISTER, 0, 0L, buildConfigJson(profile), null);
                if (handleRef.get() == 0L) {
                    DvmObject<?> got = callNative(emu, vm, k, MetaSecEngine.OP_APP_GET, 0, 0L, profile.appId, null);
                    if (got instanceof DvmLong dl) {
                        handleRef.set(dl.getValue());
                    }
                }
                long h = handleRef.get();
                if (h != 0L) {
                    callNative(emu, vm, k, MetaSecEngine.OP_SET_DEVICE_ID, 0, h, profile.deviceId, appCtx);
                    callNative(emu, vm, k, MetaSecEngine.OP_SET_INSTALL_ID, 0, h, profile.installId, appCtx);
                    int mode = DeviceProfileConfig.isValidCollectMode(profile.collectMode) ? profile.collectMode : 504;
                    callNative(emu, vm, k, MetaSecEngine.OP_SET_COLLECT_MODE, mode, h, null, null);
                    if (profile.msSettingsAndroid != null && !profile.msSettingsAndroid.isEmpty()) {
                        callNative(
                                emu,
                                vm,
                                k,
                                MetaSecEngine.OP_UPDATE_MS_SETTINGS,
                                0,
                                h,
                                "ms_settings_android",
                                new StringObject(vm, profile.msSettingsAndroid));
                    }
                    callNative(emu, vm, k, MetaSecEngine.OP_HANDLER_N2, 0, h, "cold_start", appCtx);
                }
                emu.getThreadDispatcher().runThreads(35_000L, TimeUnit.MILLISECONDS);
                if (h != 0L) {
                    try {
                        DvmObject<?> tokObj = callNative(emu, vm, k, MetaSecEngine.OP_GET_SEC_DEVICE_TOKEN, 0, h, null, null);
                        if (tokObj instanceof StringObject so && isValidSecToken(so.getValue())) {
                            resolvedSecToken = so.getValue().trim();
                        }
                    } catch (Throwable ignored) {
                    }
                }
                emitDone();
            } catch (HandshakeAbortedException ignored) {
                emitDone();
            } catch (Throwable err) {
                Throwable root = err;
                while (root.getCause() != null && root.getCause() != root) {
                    root = root.getCause();
                }
                String detail = err.getClass().getSimpleName() + ": " + err.getMessage();
                if (root != err) {
                    detail += " (cause: " + root.getClass().getSimpleName() + ": " + root.getMessage() + ")";
                }
                emitError(detail);
            } finally {
                if (safeWorkDir) {
                    deleteTreeQuietly(workDir);
                }
                System.out.flush();
                System.err.flush();
                Runtime.getRuntime().halt(0);
            }
        }

        private static boolean isSafeTempWorkDir(Path dir) {
            if (dir == null || dir.getNameCount() < 2) {
                return false;
            }
            Path norm = dir.toAbsolutePath().normalize();
            String tmpProp = System.getProperty("java.io.tmpdir", "").trim();
            if (tmpProp.isEmpty()) {
                return false;
            }
            Path sysTmp = Path.of(tmpProp).toAbsolutePath().normalize();
            String leaf = norm.getFileName() != null ? norm.getFileName().toString() : "";
            return norm.startsWith(sysTmp) && !norm.equals(sysTmp) && leaf.startsWith("sdi-hs-");
        }

        private JniMockContext.HttpRelayResponse onHttpRelay(String url, byte[] body, String reqTag) {
            String path = extractPath(url);
            boolean shouldRelay = "/ms/get_seed".equals(path)
                    || "/sdi/get_token".equals(path)
                    || "/common_config/v1/info".equals(path)
                    || "/ms/dyn/task".equals(path)
                    || "/ms/dyn/report".equals(path)
                    || (includeRiReport && "/ri/report".equals(path));
            if (!shouldRelay) {
                if (!includeRiReport && "/ri/report".equals(path) && !findRawSdiPref().isEmpty()) {
                    emitDone();
                    throw new HandshakeAbortedException();
                }
                return new JniMockContext.HttpRelayResponse(200, new byte[0]);
            }
            int stepNo = stepsCompleted.incrementAndGet();
            if (stepNo > MAX_RELAY_STEPS) {
                return new JniMockContext.HttpRelayResponse(200, new byte[0]);
            }
            if ("/ri/report".equals(path) || "/ms/dyn/report".equals(path)) {
                riReportSent.set(true);
            }
            Map<String, Object> evt = new LinkedHashMap<>();
            evt.put("type", "step");
            evt.put("method", "POST");
            evt.put("url", url);
            evt.put("path", path);
            evt.put("request_tag", reqTag == null ? "" : reqTag);
            evt.put("body_b64", Base64.getEncoder().encodeToString(body == null ? new byte[0] : body));
            evt.put("raw_sdi", findRawSdiPref());
            evt.put("ri_report_sent", riReportSent.get());
            evt.put("steps_completed", stepNo);
            emitEvent(evt);
            try {
                String respLine = stdinReader.readLine();
                if (respLine == null) {
                    throw new HandshakeAbortedException();
                }
                JsonNode node = JSON.readTree(respLine);
                int statusCode = node.path("status_code").asInt(500);
                String bodyB64 = node.path("body_b64").asText("");
                byte[] respBytes = bodyB64.isEmpty() ? new byte[0] : Base64.getDecoder().decode(bodyB64);
                return new JniMockContext.HttpRelayResponse(statusCode, respBytes);
            } catch (HandshakeAbortedException abort) {
                throw abort;
            } catch (Exception e) {
                throw new HandshakeAbortedException();
            }
        }

        private String findRawSdiPref() {
            for (Map.Entry<String, String> e : prefStore.entrySet()) {
                String k = e.getKey();
                if (k != null && (k.endsWith("-sdi") || k.endsWith("-sdi_v2")) && isValidSecToken(e.getValue())) {
                    return e.getValue().trim();
                }
            }
            return "";
        }

        private void emitDone() {
            Map<String, Object> evt = new LinkedHashMap<>();
            evt.put("type", "done");
            evt.put("raw_sdi", findRawSdiPref());
            evt.put("sec_device_token", resolvedSecToken);
            evt.put("ri_report_sent", riReportSent.get());
            evt.put("steps_completed", stepsCompleted.get());
            emitEvent(evt);
        }

        private void emitError(String message) {
            Map<String, Object> evt = new LinkedHashMap<>();
            evt.put("type", "error");
            evt.put("error", message == null ? "unknown" : message);
            evt.put("raw_sdi", findRawSdiPref());
            evt.put("sec_device_token", resolvedSecToken);
            evt.put("ri_report_sent", riReportSent.get());
            evt.put("steps_completed", stepsCompleted.get());
            emitEvent(evt);
        }

        private synchronized void emitEvent(Map<String, Object> evt) {
            try {
                System.out.println(WORKER_EVENT_PREFIX + JSON.writeValueAsString(evt));
                System.out.flush();
            } catch (Exception ignored) {
            }
        }

        private static DvmObject<?> callNative(
                AndroidEmulator emu,
                VM vm,
                DvmClass k,
                int op,
                int i2,
                long handle,
                String str,
                DvmObject<?> obj
        ) {
            return k.callStaticJniMethodObject(
                    emu,
                    "a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;",
                    new Object[] { op, i2, handle, str == null ? null : new StringObject(vm, str), obj });
        }

        private static String buildConfigJson(DeviceProfileConfig p) {
            ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(p.appVersion);
            String did = p.deviceId == null ? "" : p.deviceId;
            String iid = p.installId == null ? "" : p.installId;
            String ch = p.channel == null ? "googleplay" : p.channel;
            String aid = p.appId == null ? "1233" : p.appId;
            String ver = (p.sdkVersionStr != null && p.sdkVersionStr.contains("-alpha."))
                    ? p.sdkVersionStr
                    : spec.appRegisterSdkVer();
            String msSettings = (p.msSettingsAndroid != null && !p.msSettingsAndroid.isEmpty())
                    ? p.msSettingsAndroid
                    : spec.defaultMsSettings();
            java.util.List<Object> cfg = java.util.Arrays.asList(
                    aid,
                    "",
                    "",
                    spec.metasecLicense(),
                    ver,
                    ch,
                    did,
                    "",
                    iid,
                    "",
                    "0",
                    "1",
                    "5",
                    java.util.Arrays.asList(),
                    java.util.Arrays.asList("ms_settings_android", msSettings));
            try {
                return JSON.writeValueAsString(cfg);
            } catch (Exception e) {
                throw new IllegalStateException("failed to serialize SDI config JSON", e);
            }
        }

        private static Debugger createFailFastDebugger() {
            return (Debugger) Proxy.newProxyInstance(
                    Debugger.class.getClassLoader(),
                    new Class<?>[] { Debugger.class },
                    (proxy, method, args) -> {
                        String name = method.getName();
                        if ("debug".equals(name)) {
                            String detail = (args != null && args.length > 0 && args[0] != null)
                                    ? String.valueOf(args[0])
                                    : "native fault";
                            throw new IllegalStateException("SDI native debugger break suppressed: " + detail);
                        }
                        if ("toString".equals(name)) {
                            return "FailFastSdiDebugger";
                        }
                        if ("hashCode".equals(name)) {
                            return System.identityHashCode(proxy);
                        }
                        if ("equals".equals(name)) {
                            return proxy == (args != null && args.length > 0 ? args[0] : null);
                        }
                        Class<?> ret = method.getReturnType();
                        if (ret == boolean.class) {
                            return false;
                        }
                        if (ret == int.class) {
                            return 0;
                        }
                        if (ret == long.class) {
                            return 0L;
                        }
                        return null;
                    });
        }

        private static File extractNative(String resourcePath, Path dest) throws Exception {
            try (InputStream in = MetaSecEngine.class.getClassLoader().getResourceAsStream(resourcePath)) {
                if (in == null) {
                    throw new IllegalStateException("missing classpath resource: " + resourcePath);
                }
                Files.copy(in, dest, StandardCopyOption.REPLACE_EXISTING);
            }
            return dest.toFile();
        }
    }
}
