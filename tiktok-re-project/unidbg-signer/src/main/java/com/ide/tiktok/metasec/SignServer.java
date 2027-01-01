package com.ide.tiktok.metasec;

import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.undertow.Undertow;
import io.undertow.UndertowOptions;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.BlockingHandler;
import io.undertow.util.HeaderValues;
import io.undertow.util.Headers;
import io.undertow.util.HttpString;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeoutException;

public final class SignServer {
    public static final String CONTRACT_VERSION = "1.0";
    private static final int SUPPORTED_CONTRACT_MAJOR = 1;
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
    private static final int MAX_BODY_BYTES = 2 * 1024 * 1024;
    private static final HttpString HEADER_INTERNAL_SECRET = new HttpString("X-Internal-Secret");
    private static final HttpString HEADER_RETRY_AFTER = new HttpString("Retry-After");
    private static final HttpString HEADER_CONTRACT_VERSION = new HttpString("X-Signing-Contract-Version");
    private static final HttpString HEADER_CONTENT_ENCODING = new HttpString("Content-Encoding");

    private static volatile DeviceProfileConfig defaultProfile = DeviceProfileConfig.loadDefault();
    private static volatile String internalSecret = resolveInternalSecret();
    private static volatile boolean cachedReady = false;
    private static volatile long cachedSessionHandle = 0L;
    private static volatile Map<String, Object> cachedWorkerTelemetry = Map.of();
    private static volatile String cachedEncryptorBackendClass = "disabled";
    private static final Map<String, Boolean> READY_BY_VERSION = new java.util.concurrent.ConcurrentHashMap<>();

    private static void updateCachedHealth(MetaSecWorker engine) {
        if (engine == null) {
            return;
        }
        cachedReady = engine.isReady();
        cachedSessionHandle = engine.getSessionHandle();
        cachedWorkerTelemetry = new LinkedHashMap<>(engine.telemetrySnapshot());
        DeviceProfileConfig prof = engine.getActiveProfile();
        if (prof != null && prof.appVersion != null && !prof.appVersion.isBlank()) {
            READY_BY_VERSION.put(prof.appVersion.trim(), engine.isReady());
        }
    }

    private static void markEngineHealthy(MetaSecWorker engine) {
        if (engine != null && engine.isReady()) {
            updateCachedHealth(engine);
        }
    }

    static boolean is4842SessionHydrationEnabled() {
        String raw = System.getProperty(
                "metasec.4842.sessionHydration",
                System.getenv().getOrDefault("METASEC_4842_SESSION_HYDRATION", "true"));
        return !"false".equalsIgnoreCase(raw == null ? "true" : raw.trim());
    }

    private static DeviceProfileConfig profileForVersion(DeviceProfileConfig base, String appVersion) {
        DeviceProfileConfig copy = (base != null ? base : DeviceProfileConfig.loadDefault()).copy();
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(appVersion);
        if (!spec.appVersion().equals(copy.appVersion)) {
            copy.appVersion = spec.appVersion();
            copy.versionCode = spec.versionCode();
            copy.manifestVersionCode = spec.manifestVersionCode();
            copy.sdkVersionStr = spec.sdkVersionStr();
        }
        return copy;
    }

    private static UnidbgWorkerPool<MetaSecWorker> metaSecPoolFor(
            Map<String, UnidbgWorkerPool<MetaSecWorker>> pools,
            String appVersion
    ) {
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(appVersion);
        UnidbgWorkerPool<MetaSecWorker> pool = pools != null ? pools.get(spec.appVersion()) : null;
        if (pool == null) {
            throw new ApkVersionSignatureSpec.UnsupportedApkVersionException(
                    spec.appVersion(),
                    "No MetaSec worker pool initialized for " + spec.appVersion());
        }
        return pool;
    }

    private static UnidbgWorkerPool<EncryptorEngine> encryptorPoolFor(
            Map<String, UnidbgWorkerPool<EncryptorEngine>> pools,
            String appVersion
    ) {
        if (pools == null || pools.isEmpty()) {
            return null;
        }
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(appVersion);
        return pools.get(spec.appVersion());
    }

    private static boolean allPoolsReady(Map<String, UnidbgWorkerPool<MetaSecWorker>> pools) {
        if (pools == null || pools.isEmpty()) {
            return false;
        }
        for (String ver : pools.keySet()) {
            if (!Boolean.TRUE.equals(READY_BY_VERSION.get(ver))) {
                return false;
            }
        }
        return true;
    }

    private static boolean useSignWorkerSubprocess(String requestedBackend) {
        String cfg = System.getProperty(
                "metasec.workerProcess",
                System.getenv().getOrDefault("METASEC_WORKER_PROCESS", "auto"))
                .trim()
                .toLowerCase(Locale.ROOT);
        if ("true".equals(cfg)) {
            return true;
        }
        if ("false".equals(cfg)) {
            return false;
        }
        boolean isWin = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        return isWin && !"dynarmic".equals(requestedBackend);
    }

    private static boolean isMutableProfileEnabled() {
        return Boolean.getBoolean("metasec.enableMutableProfile")
                || "true".equalsIgnoreCase(System.getenv("METASEC_ENABLE_MUTABLE_PROFILE"));
    }

    private static String resolveInternalSecret() {
        String s = System.getProperty("metasec.internalSecret",
                System.getenv().getOrDefault("METASEC_INTERNAL_SECRET", ""));
        return s == null ? "" : s.trim();
    }

    public static String resolveDefaultMetasecBackend(String osName) {
        String configured = System.getProperty(
                "metasec.backend",
                System.getenv().getOrDefault("METASEC_BACKEND", "")
        );
        if (configured != null && !configured.trim().isEmpty()) {
            return configured.trim().toLowerCase(Locale.ROOT);
        }
        String normOs = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        return normOs.contains("win") ? "unicorn2" : "dynarmic";
    }

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getProperty("metasec.port", args.length > 0 ? args[0] : "5099"));
        int minIdle = Integer.getInteger("metasec.pool.minIdle", 1);
        int maxActive = Integer.getInteger("metasec.pool.maxActive", 4);
        long borrowTimeoutMs = Long.getLong("metasec.pool.borrowTimeoutMs", 8000L);
        String metasecBackend = resolveDefaultMetasecBackend(System.getProperty("os.name", ""));
        final String requestedMetasecBackend = metasecBackend;
        final boolean tryMetasecDynarmicFirst = "dynarmic".equals(requestedMetasecBackend) || "auto".equals(requestedMetasecBackend);

        String encryptorBackend = System.getProperty("encryptor.backend",
                System.getenv().getOrDefault("ENCRYPTOR_BACKEND", "dynarmic")).trim().toLowerCase(Locale.ROOT);
        if (encryptorBackend.isEmpty()) {
            encryptorBackend = "dynarmic";
        }
        final String requestedEncryptorBackend = encryptorBackend;
        final boolean tryEncryptorDynarmicFirst = "dynarmic".equals(requestedEncryptorBackend) || "auto".equals(requestedEncryptorBackend);

        if ((internalSecret == null || internalSecret.isEmpty())
                && !"true".equalsIgnoreCase(System.getenv("METASEC_ALLOW_INSECURE_NO_SECRET"))) {
            throw new IllegalStateException(
                    "METASEC_INTERNAL_SECRET must be configured (set METASEC_ALLOW_INSECURE_NO_SECRET=true for local dev)");
        }

        final boolean subprocessWorker = useSignWorkerSubprocess(requestedMetasecBackend);
        final List<String> verifiedVersions = ApkVersionSignatureSpec.supportedVerifiedVersions();
        System.out.println("[metasec] booting UnidbgWorkerPool versions=" + verifiedVersions
                + " (metasec_backend=" + requestedMetasecBackend
                + ", encryptor_backend=" + requestedEncryptorBackend
                + ", worker_process=" + subprocessWorker
                + ", minIdle=" + minIdle + ", maxActive=" + maxActive + ")...");
        final Map<String, UnidbgWorkerPool<MetaSecWorker>> metaSecPools = new LinkedHashMap<>();
        for (String ver : verifiedVersions) {
            final String poolVer = ver;
            final Map<String, long[]> sharedSessionProgress = SERVER_SHARED_PROGRESS.computeIfAbsent(
                    poolVer, k -> MetaSecEngine.createBoundedSessionProgressMap());
            final int verMinIdle = ApkVersionSignatureSpec.DEFAULT_APK_VERSION.equals(poolVer)
                    ? Math.max(1, minIdle)
                    : 0;
            UnidbgWorkerPool<MetaSecWorker> versionPool = new UnidbgWorkerPool<>(
                    "metasec-ov-" + poolVer,
                    verMinIdle,
                    maxActive,
                    borrowTimeoutMs,
                    () -> {
                        MetaSecWorker eng;
                        DeviceProfileConfig verBase = profileForVersion(defaultProfile, poolVer);
                        if (subprocessWorker) {
                            eng = new SubprocessMetaSecWorker(() -> verBase, requestedMetasecBackend, poolVer);
                        } else if (tryMetasecDynarmicFirst) {
                            try {
                                eng = new MetaSecEngine(() -> verBase, "dynarmic", poolVer, sharedSessionProgress);
                            } catch (Throwable dynErr) {
                                System.out.println("[metasec] dynarmic init/warmup failed (" + dynErr + "); falling back to unicorn2");
                                eng = new MetaSecEngine(() -> verBase, "unicorn2", poolVer, sharedSessionProgress);
                            }
                        } else {
                            eng = new MetaSecEngine(() -> verBase, requestedMetasecBackend, poolVer, sharedSessionProgress);
                        }
                        updateCachedHealth(eng);
                        return eng;
                    },
                    MetaSecWorker::resetAfterRequest,
                    MetaSecWorker::getBoundSessionIdentityKey
            );
            metaSecPools.put(poolVer, versionPool);
        }

        final Map<String, UnidbgWorkerPool<EncryptorEngine>> encryptorPools = new LinkedHashMap<>();
        for (String ver : verifiedVersions) {
            final String poolVer = ver;
            final int verEncMinIdle = ApkVersionSignatureSpec.DEFAULT_APK_VERSION.equals(poolVer)
                    ? Math.max(1, Math.min(minIdle, 2))
                    : 0;
            try {
                UnidbgWorkerPool<EncryptorEngine> verEncPool = new UnidbgWorkerPool<>(
                        "libencryptor-" + poolVer,
                        verEncMinIdle,
                        maxActive,
                        borrowTimeoutMs,
                        () -> {
                            EncryptorEngine enc;
                            if (tryEncryptorDynarmicFirst) {
                                try {
                                    enc = new EncryptorEngine("dynarmic", poolVer);
                                } catch (Throwable dynErr) {
                                    System.out.println("[encryptor] dynarmic init/warmup failed (" + dynErr + "); falling back to unicorn2");
                                    enc = new EncryptorEngine("unicorn2", poolVer);
                                }
                            } else {
                                enc = new EncryptorEngine(requestedEncryptorBackend, poolVer);
                            }
                            cachedEncryptorBackendClass = enc.getBackendClassName();
                            return enc;
                        },
                        EncryptorEngine::resetAfterRequest
                );
                encryptorPools.put(poolVer, verEncPool);
            } catch (Throwable t) {
                System.out.println("[encryptor] warning for " + poolVer + ": disabled (" + t + ")");
            }
        }
        final SdiHandshakeManager sdiManager = new SdiHandshakeManager(
                () -> defaultProfile,
                cfg -> resolveTokenViaPool(metaSecPools, cfg));

        String bind = System.getProperty("metasec.bind", "127.0.0.1").trim();
        if (bind.isEmpty()) {
            bind = "127.0.0.1";
        }

        int workerThreads = Math.max(8, maxActive * 2);
        BlockingHandler blockingApiHandler = new BlockingHandler(ex -> route(ex, metaSecPools, encryptorPools, sdiManager));
        Undertow server = Undertow.builder()
                .addHttpListener(port, bind)
                .setServerOption(UndertowOptions.ENABLE_HTTP2, true)
                .setServerOption(UndertowOptions.IDLE_TIMEOUT, 60_000)
                .setServerOption(UndertowOptions.NO_REQUEST_TIMEOUT, 30_000)
                .setIoThreads(Math.max(2, Runtime.getRuntime().availableProcessors()))
                .setWorkerThreads(workerThreads)
                .setHandler(ex -> {
                    if ("/health".equals(ex.getRequestPath())) {
                        handleHealth(ex, metaSecPools, encryptorPools);
                        return;
                    }
                    blockingApiHandler.handleRequest(ex);
                })
                .build();
        server.start();

        System.out.println("[metasec] Undertow Unidbg Pipeline listening on http://" + bind + ":" + port);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.stop();
            sdiManager.close();
            for (UnidbgWorkerPool<MetaSecWorker> p : metaSecPools.values()) {
                p.close();
            }
            for (UnidbgWorkerPool<EncryptorEngine> p : encryptorPools.values()) {
                p.close();
            }
        }));
    }

    private static void route(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> metaSecPools,
            Map<String, UnidbgWorkerPool<EncryptorEngine>> encPools,
            SdiHandshakeManager sdiManager
    ) throws Exception {
        String path = ex.getRequestPath();
        if ("/health".equals(path)) {
            handleHealth(ex, metaSecPools, encPools);
            return;
        }
        if (!checkInternalSecret(ex)) {
            writeErrorJson(ex, 401, "UNAUTHORIZED", "Unauthorized");
            return;
        }
        try {
            validateRequestHeaders(ex);
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
            return;
        } catch (UnsupportedContentEncodingException encErr) {
            writeErrorJson(ex, 415, "UNSUPPORTED_CONTENT_ENCODING", encErr.getMessage());
            return;
        }
        switch (path) {
            case "/mapping" -> handleMappingReport(ex);
            case "/profile" -> handleProfileEndpoint(ex);
            case "/snapshot/restore" -> handleSnapshotRestore(ex, metaSecPools);
            case "/sign" -> handleSign(ex, metaSecPools);
            case "/batch" -> handleBatch(ex, metaSecPools);
            case "/frame-sign" -> handleFrameSign(ex, metaSecPools);
            case "/ttencrypt" -> handleTtEncrypt(ex, encPools);
            case "/sign-envelope" -> handleSignEnvelope(ex, metaSecPools, encPools);
            case "/sdi/handshake/start" -> handleSdiHandshakeStart(ex, sdiManager);
            case "/sdi/handshake/continue" -> handleSdiHandshakeContinue(ex, sdiManager);
            default -> writeJson(ex, 404, Map.of("ok", false, "success", false, "error", "Not found"));
        }
    }

    private static boolean checkInternalSecret(HttpServerExchange ex) {
        String expected = internalSecret;
        if (expected == null || expected.isEmpty()) {
            return "true".equalsIgnoreCase(System.getenv("METASEC_ALLOW_INSECURE_NO_SECRET"));
        }
        String provided = ex.getRequestHeaders().getFirst(HEADER_INTERNAL_SECRET);
        if (provided == null) {
            return false;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] expDigest = md.digest(expected.getBytes(StandardCharsets.UTF_8));
            md.reset();
            byte[] provDigest = md.digest(provided.getBytes(StandardCharsets.UTF_8));
            return MessageDigest.isEqual(expDigest, provDigest);
        } catch (Exception e) {
            return false;
        }
    }

    private static void handleHealth(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> metaSecPools,
            Map<String, UnidbgWorkerPool<EncryptorEngine>> encPools
    ) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        boolean readyAll = allPoolsReady(metaSecPools);
        body.put("ok", true);
        body.put("ready", readyAll || cachedReady);
        body.put("contract_version", CONTRACT_VERSION);
        body.put("default_apk_version", ApkVersionSignatureSpec.DEFAULT_APK_VERSION);
        body.put("supported_apk_versions", ApkVersionSignatureSpec.supportedVerifiedVersions());
        body.put("ready_by_version", new LinkedHashMap<>(READY_BY_VERSION));
        if (checkInternalSecret(ex)) {
            UnidbgWorkerPool<MetaSecWorker> defaultMetaPool = metaSecPools.get(ApkVersionSignatureSpec.DEFAULT_APK_VERSION);
            UnidbgWorkerPool<EncryptorEngine> defaultEncPool = encPools != null ? encPools.get(ApkVersionSignatureSpec.DEFAULT_APK_VERSION) : null;
            LinkedHashMap<String, Object> metaPoolStats = new LinkedHashMap<>();
            for (Map.Entry<String, UnidbgWorkerPool<MetaSecWorker>> e : metaSecPools.entrySet()) {
                metaPoolStats.put(e.getKey(), e.getValue().stats());
            }
            LinkedHashMap<String, Object> encPoolStats = new LinkedHashMap<>();
            if (encPools != null) {
                for (Map.Entry<String, UnidbgWorkerPool<EncryptorEngine>> e : encPools.entrySet()) {
                    encPoolStats.put(e.getKey(), e.getValue().stats());
                }
            }
            body.put("encryptor_ready", encPools != null && !encPools.isEmpty());
            body.put("encryptor_backend_class", cachedEncryptorBackendClass);
            body.put("session_handle", cachedSessionHandle);
            body.put("stateless_mode", true);
            body.put("batch", true);
            body.put("metasec_pool", defaultMetaPool != null ? defaultMetaPool.stats() : Map.of("enabled", false));
            body.put("metasec_pools", metaPoolStats);
            body.put("encryptor_pool", defaultEncPool != null ? defaultEncPool.stats() : Map.of("enabled", false));
            body.put("encryptor_pools", encPoolStats);
            body.put("worker_telemetry", cachedWorkerTelemetry);
            body.put("active_profile_model", defaultProfile.model);
            body.put("active_profile_fingerprint", defaultProfile.fingerprint);
        }
        writeJson(ex, 200, body);
    }

    private static void handleMappingReport(HttpServerExchange ex) throws IOException {
        Map<String, Object> metasecMap = new LinkedHashMap<>();
        metasecMap.put("library", "libmetasec_ov.so");
        metasecMap.put("architecture", "AArch64 (EM_AARCH64=183, 64-bit)");
        metasecMap.put("size_bytes", 2049056);
        metasecMap.put("elf_entry_vaddr", "0x31620");
        metasecMap.put("jni_onload_vaddr", "0x4e5c0");
        metasecMap.put("jni_onload_file_offset", "0x4e5c0");
        metasecMap.put("jni_onload_size_bytes", 4572);
        metasecMap.put("init_array_count", 145);
        metasecMap.put("init_array_first_last", List.of("0x11eb54", "0x31620", "0x149c70", "0x4e350"));
        metasecMap.put("register_natives_helper_vaddr", "0x17e18c");
        metasecMap.put("string_decrypt_init_vaddrs", List.of("0x17f4d4", "0x17f660"));
        metasecMap.put("opcode_table_init_vaddr", "0x4f7a0");
        metasecMap.put("jni_bridge_class", "ms/bd/o/k");
        metasecMap.put("jni_entry_signature", "a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;");
        metasecMap.put("jni_callback_signature", "b(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;");
        metasecMap.put("opcodes", Map.of(
                "OP_DECRYPT_STR", "0x1000001",
                "OP_SDK_INIT", "0x1000003",
                "OP_REPORT_COLD_START", "0x2000001",
                "OP_SET_DEVICE_ID", "0x2000002",
                "OP_SET_INSTALL_ID", "0x2000003",
                "OP_SET_CHANNEL", "0x2000004",
                "OP_FRAME_SIGN", "0x200000a",
                "OP_SIGN_HTTP", "0x3000001",
                "OP_APP_REGISTER", "0x4000001",
                "OP_APP_GET", "0x4000002"
        ));

        Map<String, Object> encryptorMap = new LinkedHashMap<>();
        encryptorMap.put("library", "libEncryptor.so");
        encryptorMap.put("architecture", "AArch64 (EM_AARCH64=183, 64-bit)");
        encryptorMap.put("size_bytes", 75704);
        encryptorMap.put("elf_entry_vaddr", "0x960");
        encryptorMap.put("jni_onload_vaddr", "0x99c");
        encryptorMap.put("jni_onload_file_offset", "0x99c");
        encryptorMap.put("jni_onload_size_bytes", 124);
        encryptorMap.put("jni_native_method_table_vaddr", "0x22008");
        encryptorMap.put("target_execution_fn_vaddr", "0x7af0");
        encryptorMap.put("jni_class", "com/bytedance/frameworks/encryptor/EncryptorUtil");
        encryptorMap.put("jni_method_signature", "ttEncrypt([BI)[B");

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("ok", true);
        report.put("phase", "Phase 1: Static Analysis & Target Mapping");
        report.put("targets", List.of(metasecMap, encryptorMap));
        writeJson(ex, 200, report);
    }

    private static void handleProfileEndpoint(HttpServerExchange ex) throws IOException {
        String method = ex.getRequestMethod().toString();
        if ("GET".equalsIgnoreCase(method)) {
            writeJson(ex, 200, Map.of("ok", true, "profile", defaultProfile.toJsonObject()));
            return;
        }
        if (!"POST".equalsIgnoreCase(method)) {
            writeJson(ex, 405, Map.of("ok", false, "error", "GET or POST required"));
            return;
        }
        if (!isMutableProfileEnabled()) {
            writeJson(ex, 403, Map.of(
                    "ok", false,
                    "error", "Mutable global profile disabled; pass per-request device_profile instead"
            ));
            return;
        }
        try {
            JsonNode req = parseJsonBody(ex);
            JsonNode profObj = req.has("device_profile") ? req.get("device_profile") : req;
            if (profObj == null || !profObj.isObject()) {
                writeJson(ex, 400, Map.of("ok", false, "error", "device_profile must be a JSON object"));
                return;
            }
            DeviceProfileConfig updated = defaultProfile.copy();
            updated.applyOverrides(profObj);
            defaultProfile = updated;
            LinkedHashMap<String, Object> nextTelemetry = new LinkedHashMap<>(cachedWorkerTelemetry);
            nextTelemetry.put("active_profile_model", updated.model);
            cachedWorkerTelemetry = nextTelemetry;
            writeJson(ex, 200, Map.of("ok", true, "profile", defaultProfile.toJsonObject()));
        } catch (BodyTooLargeException tooLarge) {
            writeJson(ex, 413, Map.of("ok", false, "error", tooLarge.getMessage()));
        } catch (IllegalArgumentException e) {
            writeJson(ex, 400, Map.of("ok", false, "error", e.getMessage()));
        } catch (Exception e) {
            writeJson(ex, 400, Map.of("ok", false, "error", String.valueOf(e)));
        }
    }

    private static void handleSnapshotRestore(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> pools
    ) throws IOException {
        var verDeque = ex.getQueryParameters().get("apk_version");
        String reqVer = (verDeque != null && !verDeque.isEmpty())
                ? verDeque.peekFirst()
                : ApkVersionSignatureSpec.DEFAULT_APK_VERSION;
        UnidbgWorkerPool<MetaSecWorker> pool;
        try {
            pool = metaSecPoolFor(pools, reqVer);
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
            return;
        }
        MetaSecWorker engine = null;
        try {
            engine = pool.borrowObject();
            Map<String, Object> res = engine.restoreCoWSnapshot();
            updateCachedHealth(engine);
            writeJson(ex, 200, res);
        } catch (Exception e) {
            if (isBorrowTimeout(e)) {
                writeBusy(ex, e.getMessage());
            } else {
                writeJson(ex, 500, Map.of("ok", false, "error", String.valueOf(e)));
            }
        } finally {
            if (engine != null) {
                pool.returnObject(engine);
            }
        }
    }

    private static boolean hasControlChars(String s) {
        if (s == null) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }

    static DeviceProfileConfig parseSignRequestProfileForTest(JsonNode req) throws Exception {
        return parseSignRequest(req, CONTRACT_VERSION).reqProfile;
    }

    private static ParsedSignRequest parseSignRequest(JsonNode req, String headerContractVer) throws Exception {
        validateContractVersion(headerContractVer, textOrNull(req, "contract_version"));
        String resolvedApkVer = resolveAndValidateApkVersion(req);
        String params = textOrDefault(req, "params", "");
        String data = textOrNull(req, "data");
        if (data == null) {
            data = textOrNull(req, "body");
        }
        if (data == null) {
            data = "";
        }
        String cookie = textOrDefault(req, "cookie", "");
        String parsedUrl = textOrNull(req, "url");
        if (parsedUrl == null || parsedUrl.isEmpty()) {
            String host = textOrNull(req, "host");
            if (host == null || host.isBlank()) {
                throw new IllegalArgumentException("sign request requires url or host");
            }
            String path = textOrDefault(req, "path", "/");
            parsedUrl = host.contains("://") ? host : "https://" + host;
            if (!path.startsWith("/")) {
                path = "/" + path;
            }
            parsedUrl = params.startsWith("?")
                    ? parsedUrl + path + params
                    : (!params.isEmpty() ? parsedUrl + path + "?" + params : parsedUrl + path);
        }

        String parsedDid = textOrNull(req, "device_id");
        String parsedIid = textOrNull(req, "install_id");
        if (parsedIid == null || parsedIid.isEmpty()) {
            parsedIid = textOrNull(req, "iid");
        }
        if ((parsedDid == null || parsedDid.isEmpty() || parsedIid == null || parsedIid.isEmpty()) && !params.isEmpty()) {
            String fromParams = params.startsWith("?") ? params.substring(1) : params;
            for (String part : fromParams.split("&")) {
                int eq = part.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String k = part.substring(0, eq);
                String v = part.substring(eq + 1);
                if ((parsedDid == null || parsedDid.isEmpty()) && ("device_id".equals(k) || "device-id".equals(k))) {
                    parsedDid = v;
                } else if ((parsedIid == null || parsedIid.isEmpty()) && ("iid".equals(k) || "install_id".equals(k))) {
                    parsedIid = v;
                }
            }
        }
        if ((parsedDid != null && (parsedDid.length() > 64 || hasControlChars(parsedDid)))
                || (parsedIid != null && (parsedIid.length() > 64 || hasControlChars(parsedIid)))
                || hasControlChars(parsedUrl)
                || hasControlChars(cookie)) {
            throw new IllegalArgumentException("sign request contains invalid control characters or oversized ids");
        }

        DeviceProfileConfig reqProfile = profileForVersion(defaultProfile, resolvedApkVer);
        JsonNode dpNode = req.get("device_profile");
        boolean explicitHydrationFlag = dpNode != null && dpNode.isObject()
                && (dpNode.has("offlineSessionFixture4842") || dpNode.has("offline_session_fixture_4842"));
        if (dpNode != null && dpNode.isObject()) {
            reqProfile.applyOverrides(dpNode);
        }
        if (resolvedApkVer != null && !resolvedApkVer.isEmpty()) {
            reqProfile.appVersion = resolvedApkVer;
        }
        if ("48.4.2".equals(reqProfile.appVersion)
                && !explicitHydrationFlag
                && is4842SessionHydrationEnabled()) {
            reqProfile.offlineSessionFixture4842 = true;
        }
        String topSecTok = textOrNull(req, "sec_device_token");
        if (topSecTok == null || topSecTok.isEmpty()) {
            topSecTok = textOrNull(req, "secDeviceToken");
        }
        if (topSecTok != null) {
            String trimmedSec = topSecTok.trim();
            if (trimmedSec.length() > 512) {
                throw new IllegalArgumentException("sec_device_token exceeds 512-byte limit");
            }
            for (int i = 0; i < trimmedSec.length(); i++) {
                char ch = trimmedSec.charAt(i);
                if (ch < 0x20 || ch > 0x7E) {
                    throw new IllegalArgumentException("sec_device_token contains invalid control characters");
                }
            }
            if (!trimmedSec.isEmpty()) {
                reqProfile.secDeviceToken = trimmedSec;
            }
        }

        ArrayList<String> flat = new ArrayList<>();
        if (!cookie.isEmpty()) {
            flat.add("cookie");
            flat.add(cookie);
        }
        String ua = textOrNull(req, "user_agent");
        if (ua != null && !ua.isEmpty()) {
            flat.add("user-agent");
            flat.add(ua);
        }
        JsonNode extraHeaders = req.get("headers");
        long explicitTicketMs = 0L;
        if (extraHeaders != null && extraHeaders.isObject()) {
            var ticketIt = extraHeaders.fields();
            while (ticketIt.hasNext()) {
                var e = ticketIt.next();
                if (e.getKey() != null && "x-ss-req-ticket".equalsIgnoreCase(e.getKey().trim())) {
                    String rawTk = e.getValue() == null || e.getValue().isNull() ? "" : e.getValue().asText().trim();
                    if (!rawTk.isEmpty() && rawTk.chars().allMatch(Character::isDigit)) {
                        try {
                            long parsedTk = Long.parseLong(rawTk);
                            if (parsedTk > 0L) {
                                explicitTicketMs = parsedTk < 10_000_000_000L ? parsedTk * 1000L : parsedTk;
                            }
                        } catch (NumberFormatException ignored) {
                        }
                    }
                    break;
                }
            }
        }
        String timestamp = textOrNull(req, "timestamp");
        if (timestamp != null && !timestamp.isEmpty()) {
            long tsVal;
            try {
                tsVal = Long.parseLong(timestamp.trim());
            } catch (NumberFormatException nfe) {
                throw new IllegalArgumentException("invalid numeric timestamp: " + timestamp);
            }
            long fallbackTicketMs = tsVal < 10_000_000_000L ? tsVal * 1000L : tsVal;
            long ticketMs = explicitTicketMs > 0L ? explicitTicketMs : fallbackTicketMs;
            flat.add("x-ss-req-ticket");
            flat.add(String.valueOf(ticketMs));
            if (reqProfile.requestTimestampMs <= 0L) {
                reqProfile.requestTimestampMs = ticketMs;
            }
        } else if (explicitTicketMs > 0L) {
            flat.add("x-ss-req-ticket");
            flat.add(String.valueOf(explicitTicketMs));
            if (reqProfile.requestTimestampMs <= 0L) {
                reqProfile.requestTimestampMs = explicitTicketMs;
            }
        }

        String parsedStub = textOrNull(req, "stub");
        String dataB64 = textOrNull(req, "data_b64");
        if (parsedStub == null || parsedStub.isEmpty()) {
            if (dataB64 != null && !dataB64.isEmpty()) {
                try {
                    parsedStub = md5Hex(Base64.getDecoder().decode(dataB64));
                } catch (IllegalArgumentException b64Err) {
                    throw new IllegalArgumentException("invalid base64 in data_b64");
                }
            } else if (!data.isEmpty()) {
                parsedStub = md5Hex(data.getBytes(StandardCharsets.UTF_8));
            }
        }
        if (parsedStub != null && !parsedStub.isEmpty()) {
            flat.add("x-ss-stub");
            flat.add(parsedStub.toUpperCase(Locale.ROOT));
        }
        if (extraHeaders != null && extraHeaders.isObject()) {
            java.util.HashSet<String> seen = new java.util.HashSet<>();
            for (int i = 0; i < flat.size(); i += 2) {
                seen.add(flat.get(i).toLowerCase(Locale.ROOT));
            }
            int added = 0;
            var it = extraHeaders.fields();
            while (it.hasNext() && added < 32) {
                var entry = it.next();
                String hk = entry.getKey() == null ? "" : entry.getKey().trim().toLowerCase(Locale.ROOT);
                String hv = entry.getValue() == null || entry.getValue().isNull() ? "" : entry.getValue().asText();
                if (hk.isEmpty() || hk.length() > 128 || hv.length() > 4096 || hasControlChars(hk) || hasControlChars(hv)) {
                    continue;
                }
                if (seen.add(hk)) {
                    flat.add(hk);
                    flat.add(hv);
                    added++;
                }
            }
        }
        return new ParsedSignRequest(parsedUrl, parsedDid, parsedIid, parsedStub, reqProfile, flat.toArray(new String[0]));
    }

    private static void handleSign(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> pools
    ) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "error", "POST required"));
            return;
        }
        final ParsedSignRequest parsed;
        final UnidbgWorkerPool<MetaSecWorker> pool;
        try {
            JsonNode req = parseJsonBody(ex);
            parsed = parseSignRequest(req, firstContractVersionHeader(ex));
            pool = metaSecPoolFor(pools, parsed.reqProfile.appVersion);
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
            return;
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
            return;
        } catch (ApkVersionConflictException conflict) {
            writeErrorJson(ex, 400, "APK_VERSION_CONFLICT", conflict.getMessage());
            return;
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
            return;
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
            return;
        } catch (IllegalArgumentException badReq) {
            writeErrorJson(ex, 400, "SIGN_FAILED", "Invalid sign request parameters");
            return;
        } catch (Exception parseErr) {
            writeErrorJson(ex, 400, "INVALID_JSON", "Malformed request payload");
            return;
        }

        MetaSecWorker engine = null;
        boolean invalidate = false;
        try {
            String sessionKey = MetaSecEngine.computeSessionIdentityKey(parsed.reqProfile, parsed.did, parsed.iid);
            engine = pool.borrowObject(sessionKey);
            LinkedHashMap<String, Object> respBody = signParsedWithEngine(engine, parsed);
            markEngineHealthy(engine);
            writeJson(ex, 200, respBody);
        } catch (Exception e) {
            if (isBorrowTimeout(e)) {
                writeBusy(ex, e.getMessage());
                return;
            }
            invalidate = true;
            System.err.println("[metasec] request error: " + e.getClass().getSimpleName());
            LinkedHashMap<String, Object> err = new LinkedHashMap<>();
            err.put("success", false);
            err.put("ok", false);
            err.put("error", "Internal signing engine error");
            writeJson(ex, 500, err);
        } finally {
            if (engine != null) {
                if (invalidate) {
                    pool.invalidateObject(engine);
                } else {
                    pool.returnObject(engine);
                }
            }
        }
    }

    private static final Map<String, Map<String, long[]>> SERVER_SHARED_PROGRESS =
            new java.util.concurrent.ConcurrentHashMap<>();

    private static void coordinateSubprocessProgress(
            MetaSecWorker engine,
            ParsedSignRequest parsed,
            String sessionKey
    ) {
        if (!(engine instanceof SubprocessMetaSecWorker) || parsed == null || parsed.reqProfile == null) {
            return;
        }
        DeviceProfileConfig p = parsed.reqProfile;
        if (p.signSeq > 0L) {
            return;
        }
        String ver = (p.appVersion != null && !p.appVersion.isBlank())
                ? p.appVersion.trim()
                : ApkVersionSignatureSpec.DEFAULT_APK_VERSION;
        Map<String, long[]> ledger = SERVER_SHARED_PROGRESS.computeIfAbsent(
                ver, k -> MetaSecEngine.createBoundedSessionProgressMap());
        long refMs = p.requestTimestampMs > 0L ? p.requestTimestampMs : System.currentTimeMillis();
        long fallbackCold = p.coldStartSec > 0L ? p.coldStartSec : p.effectiveInitTsSec(refMs);
        long[] claimed = MetaSecEngine.claimBoundedProgress(ledger, sessionKey, 0L, fallbackCold);
        p.signSeq = claimed[0];
        if (p.coldStartSec <= 0L && claimed[1] > 0L) {
            p.coldStartSec = claimed[1];
        }
    }

    private static LinkedHashMap<String, Object> signParsedWithEngine(
            MetaSecWorker engine,
            ParsedSignRequest parsed
    ) {
        String sessionKey = MetaSecEngine.computeSessionIdentityKey(parsed.reqProfile, parsed.did, parsed.iid);
        coordinateSubprocessProgress(engine, parsed, sessionKey);
        engine.applyStatelessRequestProfile(parsed.reqProfile, parsed.did, parsed.iid);
        Map<String, String> signed = engine.sign(parsed.url, parsed.flatHeaders);
        LinkedHashMap<String, String> result = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : signed.entrySet()) {
            result.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
        }
        if (parsed.stubHex != null && !parsed.stubHex.isEmpty() && !result.containsKey("x-ss-stub")) {
            result.put("x-ss-stub", parsed.stubHex.toUpperCase(Locale.ROOT));
        }
        LinkedHashMap<String, Object> itemBody = new LinkedHashMap<>();
        boolean ok = !result.isEmpty();
        itemBody.put("success", ok);
        itemBody.put("ok", ok);
        itemBody.put("result", result);
        itemBody.put("stateless_profile_model", engine.getActiveProfile().model);
        return itemBody;
    }

    private static void handleBatch(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> pools
    ) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "error", "POST required"));
            return;
        }
        final List<ParsedSignRequest> parsedItems;
        try {
            String hdrVer = firstContractVersionHeader(ex);
            JsonNode req = parseJsonBody(ex);
            validateContractVersion(hdrVer, textOrNull(req, "contract_version"));
            JsonNode itemsNode = req.get("items");
            if (itemsNode == null || !itemsNode.isArray() || itemsNode.isEmpty() || itemsNode.size() > 20) {
                throw new IllegalArgumentException("items must contain 1..20 entries");
            }
            parsedItems = new ArrayList<>(itemsNode.size());
            for (JsonNode itemNode : itemsNode) {
                if (itemNode == null || !itemNode.isObject()) {
                    throw new IllegalArgumentException("batch item must be a JSON object");
                }
                parsedItems.add(parseSignRequest(itemNode, hdrVer));
            }
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
            return;
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
            return;
        } catch (ApkVersionConflictException conflict) {
            writeErrorJson(ex, 400, "APK_VERSION_CONFLICT", conflict.getMessage());
            return;
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
            return;
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
            return;
        } catch (IllegalArgumentException badReq) {
            writeErrorJson(ex, 400, "SIGN_FAILED", badReq.getMessage());
            return;
        } catch (Exception parseErr) {
            writeErrorJson(ex, 400, "INVALID_JSON", "Malformed batch payload");
            return;
        }

        LinkedHashMap<String, List<Integer>> groups = new LinkedHashMap<>();
        for (int i = 0; i < parsedItems.size(); i++) {
            ParsedSignRequest item = parsedItems.get(i);
            String ver = (item.reqProfile != null && item.reqProfile.appVersion != null)
                    ? item.reqProfile.appVersion
                    : ApkVersionSignatureSpec.DEFAULT_APK_VERSION;
            String key = ver + "::" + MetaSecEngine.computeSessionIdentityKey(item.reqProfile, item.did, item.iid);
            groups.computeIfAbsent(key, unused -> new ArrayList<>()).add(i);
        }

        @SuppressWarnings("unchecked")
        LinkedHashMap<String, Object>[] orderedOut = new LinkedHashMap[parsedItems.size()];
        for (Map.Entry<String, List<Integer>> entry : groups.entrySet()) {
            ParsedSignRequest repItem = parsedItems.get(entry.getValue().get(0));
            final UnidbgWorkerPool<MetaSecWorker> pool;
            try {
                pool = metaSecPoolFor(pools, repItem.reqProfile.appVersion);
            } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
                writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
                return;
            }
            MetaSecWorker engine = null;
            boolean invalidate = false;
            try {
                String groupKey = entry.getKey();
                int sep = groupKey.indexOf("::");
                String sessionKey = sep >= 0 ? groupKey.substring(sep + 2) : groupKey;
                engine = pool.borrowObject(sessionKey);
                for (int idx : entry.getValue()) {
                    orderedOut[idx] = signParsedWithEngine(engine, parsedItems.get(idx));
                }
                markEngineHealthy(engine);
            } catch (Exception e) {
                if (isBorrowTimeout(e)) {
                    writeBusy(ex, e.getMessage());
                    return;
                }
                invalidate = true;
                System.err.println("[metasec] batch error: " + e.getClass().getSimpleName());
                writeJson(ex, 500, Map.of("success", false, "ok", false, "error", "Internal signing engine error"));
                return;
            } finally {
                if (engine != null) {
                    if (invalidate) {
                        pool.invalidateObject(engine);
                    } else {
                        pool.returnObject(engine);
                    }
                }
            }
        }
        writeJson(ex, 200, Map.of(
                "ok", true,
                "success", true,
                "items", Arrays.asList(orderedOut)
        ));
    }

    private static void handleFrameSign(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> pools
    ) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "error", "POST required"));
            return;
        }
        final String data;
        final int mode;
        final String reqDid;
        final String reqIid;
        final DeviceProfileConfig reqProfile;
        final UnidbgWorkerPool<MetaSecWorker> pool;
        try {
            JsonNode req = parseJsonBody(ex);
            validateContractVersion(firstContractVersionHeader(ex), textOrNull(req, "contract_version"));
            String resolvedApkVer = resolveAndValidateApkVersion(req);
            pool = metaSecPoolFor(pools, resolvedApkVer);
            String d = textOrNull(req, "data");
            if (d == null || d.isEmpty()) {
                d = textOrNull(req, "url");
            }
            data = d == null ? "" : d;
            if (data.length() > 65536) {
                throw new IllegalArgumentException("frame-sign data exceeds limit");
            }
            mode = req.has("mode") ? req.get("mode").asInt(0) : 0;
            reqDid = textOrNull(req, "device_id");
            reqIid = textOrNull(req, "iid");
            if ((reqDid != null && (reqDid.length() > 64 || hasControlChars(reqDid)))
                    || (reqIid != null && (reqIid.length() > 64 || hasControlChars(reqIid)))) {
                throw new IllegalArgumentException("invalid device_id or iid");
            }
            reqProfile = profileForVersion(defaultProfile, resolvedApkVer);
            if (req.has("device_profile") && req.get("device_profile").isObject()) {
                reqProfile.applyOverrides(req.get("device_profile"));
            }
            if (resolvedApkVer != null && !resolvedApkVer.isEmpty()) {
                reqProfile.appVersion = resolvedApkVer;
            }
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
            return;
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
            return;
        } catch (ApkVersionConflictException conflict) {
            writeErrorJson(ex, 400, "APK_VERSION_CONFLICT", conflict.getMessage());
            return;
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
            return;
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
            return;
        } catch (Exception parseErr) {
            writeErrorJson(ex, 400, "INVALID_JSON", "Malformed frame-sign payload");
            return;
        }

        MetaSecWorker engine = null;
        boolean invalidate = false;
        try {
            String sessionKey = MetaSecEngine.computeSessionIdentityKey(reqProfile, reqDid, reqIid);
            engine = pool.borrowObject(sessionKey);
            engine.applyStatelessRequestProfile(reqProfile, reqDid, reqIid);
            Map<String, String> signed = engine.frameSign(data, mode);
            markEngineHealthy(engine);

            LinkedHashMap<String, String> result = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : signed.entrySet()) {
                result.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
            }
            LinkedHashMap<String, Object> respBody = new LinkedHashMap<>();
            boolean ok = !result.isEmpty();
            respBody.put("success", ok);
            respBody.put("ok", ok);
            respBody.put("result", result);
            writeJson(ex, 200, respBody);
        } catch (Exception e) {
            if (isBorrowTimeout(e)) {
                writeBusy(ex, e.getMessage());
                return;
            }
            invalidate = true;
            System.err.println("[metasec] request error: " + e.getClass().getSimpleName());
            LinkedHashMap<String, Object> err = new LinkedHashMap<>();
            err.put("success", false);
            err.put("ok", false);
            err.put("error", "Internal signing engine error");
            writeJson(ex, 500, err);
        } finally {
            if (engine != null) {
                if (invalidate) {
                    pool.invalidateObject(engine);
                } else {
                    pool.returnObject(engine);
                }
            }
        }
    }

    private static void handleTtEncrypt(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<EncryptorEngine>> pools
    ) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "error", "POST required"));
            return;
        }
        if (pools == null || pools.isEmpty()) {
            writeJson(ex, 503, Map.of("ok", false, "error", "EncryptorEngine pool unavailable"));
            return;
        }
        final byte[] raw;
        final boolean compress;
        final int sdkInt;
        final UnidbgWorkerPool<EncryptorEngine> pool;
        try {
            JsonNode req = parseJsonBody(ex);
            validateContractVersion(firstContractVersionHeader(ex), textOrNull(req, "contract_version"));
            String resolvedApkVer = resolveAndValidateApkVersion(req);
            pool = encryptorPoolFor(pools, resolvedApkVer);
            if (pool == null) {
                writeJson(ex, 503, Map.of("ok", false, "error", "EncryptorEngine pool unavailable for " + resolvedApkVer));
                return;
            }
            String dataB64 = textOrNull(req, "data_b64");
            if (dataB64 != null && !dataB64.isEmpty()) {
                raw = Base64.getDecoder().decode(dataB64);
            } else {
                String data = textOrNull(req, "data");
                raw = data == null ? new byte[0] : data.getBytes(StandardCharsets.UTF_8);
            }
            compress = !req.has("gzip") || req.get("gzip").asBoolean(true);
            int parsedSdk = defaultProfile.sdkInt;
            if (req.has("sdk_int")) {
                parsedSdk = req.get("sdk_int").asInt(parsedSdk);
            } else if (req.has("os_api")) {
                parsedSdk = req.get("os_api").asInt(parsedSdk);
            } else if (req.has("device_profile") && req.get("device_profile").isObject()) {
                JsonNode dp = req.get("device_profile");
                if (dp.has("sdkInt")) {
                    parsedSdk = dp.get("sdkInt").asInt(parsedSdk);
                } else if (dp.has("os_api")) {
                    parsedSdk = dp.get("os_api").asInt(parsedSdk);
                }
            }
            sdkInt = parsedSdk;
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
            return;
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
            return;
        } catch (ApkVersionConflictException conflict) {
            writeErrorJson(ex, 400, "APK_VERSION_CONFLICT", conflict.getMessage());
            return;
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
            return;
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
            return;
        } catch (Exception parseErr) {
            writeErrorJson(ex, 400, "INVALID_JSON", "Malformed ttencrypt payload");
            return;
        }

        EncryptorEngine encryptor = null;
        boolean invalidate = false;
        try {
            encryptor = pool.borrowObject();
            byte[] encrypted = encryptor.ttEncrypt(raw, compress, sdkInt);

            StringBuilder magic = new StringBuilder();
            for (int i = 0; i < Math.min(encrypted.length, 6); i++) {
                magic.append(String.format("%02x", encrypted[i]));
            }
            LinkedHashMap<String, Object> resp = new LinkedHashMap<>();
            resp.put("ok", true);
            resp.put("encrypted_b64", Base64.getEncoder().encodeToString(encrypted));
            resp.put("stub", md5Hex(encrypted));
            resp.put("length", encrypted.length);
            resp.put("magic", magic.toString());
            writeJson(ex, 200, resp);
        } catch (Exception e) {
            if (isBorrowTimeout(e)) {
                writeBusy(ex, e.getMessage());
                return;
            }
            invalidate = true;
            System.err.println("[metasec] ttencrypt error: " + e.getClass().getSimpleName());
            LinkedHashMap<String, Object> err = new LinkedHashMap<>();
            err.put("ok", false);
            err.put("error", "Internal encryption engine error");
            writeJson(ex, 500, err);
        } finally {
            if (encryptor != null) {
                if (invalidate) {
                    pool.invalidateObject(encryptor);
                } else {
                    pool.returnObject(encryptor);
                }
            }
        }
    }

    private static void handleSignEnvelope(
            HttpServerExchange ex,
            Map<String, UnidbgWorkerPool<MetaSecWorker>> metaSecPools,
            Map<String, UnidbgWorkerPool<EncryptorEngine>> encPools
    ) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "success", false, "error", "POST required"));
            return;
        }
        final JsonNode req;
        final ParsedSignRequest parsed;
        final boolean encryptBody;
        final boolean gzipBody;
        final byte[] rawBody;
        final UnidbgWorkerPool<MetaSecWorker> metaSecPool;
        final UnidbgWorkerPool<EncryptorEngine> encPool;
        try {
            req = parseJsonBody(ex);
            parsed = parseSignRequest(req, firstContractVersionHeader(ex));
            metaSecPool = metaSecPoolFor(metaSecPools, parsed.reqProfile.appVersion);
            encPool = encryptorPoolFor(encPools, parsed.reqProfile.appVersion);
            encryptBody = req.has("encrypt_body") && req.get("encrypt_body").asBoolean(false);
            gzipBody = !req.has("gzip") || req.get("gzip").asBoolean(true);
            String dataB64 = textOrNull(req, "data_b64");
            if (dataB64 != null && !dataB64.isEmpty()) {
                rawBody = Base64.getDecoder().decode(dataB64);
            } else {
                String data = textOrNull(req, "data");
                if (data == null) {
                    data = textOrNull(req, "body");
                }
                rawBody = data == null ? new byte[0] : data.getBytes(StandardCharsets.UTF_8);
            }
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
            return;
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
            return;
        } catch (ApkVersionConflictException conflict) {
            writeErrorJson(ex, 400, "APK_VERSION_CONFLICT", conflict.getMessage());
            return;
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
            return;
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
            return;
        } catch (Exception parseErr) {
            writeErrorJson(ex, 400, "INVALID_JSON", "Malformed envelope payload");
            return;
        }

        String encryptedB64 = "";
        String effectiveStub = parsed.stubHex;
        String[] effectiveHeaders = parsed.flatHeaders;
        if (encryptBody) {
            if (encPool == null) {
                writeJson(ex, 503, Map.of("ok", false, "success", false, "error", "EncryptorEngine pool unavailable"));
                return;
            }
            EncryptorEngine encryptor = null;
            boolean encInvalidate = false;
            try {
                encryptor = encPool.borrowObject();
                byte[] encrypted = encryptor.ttEncrypt(rawBody, gzipBody, parsed.reqProfile.sdkInt);
                encryptedB64 = Base64.getEncoder().encodeToString(encrypted);
                effectiveStub = md5Hex(encrypted);
                effectiveHeaders = replaceOrAppendStub(parsed.flatHeaders, effectiveStub);
            } catch (Exception e) {
                if (isBorrowTimeout(e)) {
                    writeBusy(ex, e.getMessage());
                    return;
                }
                encInvalidate = true;
                writeJson(ex, 500, Map.of("ok", false, "success", false, "error", "Internal encryption engine error"));
                return;
            } finally {
                if (encryptor != null) {
                    if (encInvalidate) {
                        encPool.invalidateObject(encryptor);
                    } else {
                        encPool.returnObject(encryptor);
                    }
                }
            }
        }

        MetaSecWorker engine = null;
        boolean invalidate = false;
        try {
            String sessionKey = MetaSecEngine.computeSessionIdentityKey(parsed.reqProfile, parsed.did, parsed.iid);
            engine = metaSecPool.borrowObject(sessionKey);
            coordinateSubprocessProgress(engine, parsed, sessionKey);
            engine.applyStatelessRequestProfile(parsed.reqProfile, parsed.did, parsed.iid);
            Map<String, String> signed = engine.sign(parsed.url, effectiveHeaders);
            markEngineHealthy(engine);
            LinkedHashMap<String, String> result = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : signed.entrySet()) {
                result.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
            }
            if (effectiveStub != null && !effectiveStub.isEmpty() && !result.containsKey("x-ss-stub")) {
                result.put("x-ss-stub", effectiveStub.toUpperCase(Locale.ROOT));
            }
            LinkedHashMap<String, Object> respBody = new LinkedHashMap<>();
            boolean ok = !result.isEmpty();
            respBody.put("success", ok);
            respBody.put("ok", ok);
            respBody.put("encrypted_b64", encryptedB64);
            respBody.put("stub", effectiveStub == null ? "" : effectiveStub.toUpperCase(Locale.ROOT));
            respBody.put("result", result);
            writeJson(ex, 200, respBody);
        } catch (Exception e) {
            if (isBorrowTimeout(e)) {
                writeBusy(ex, e.getMessage());
                return;
            }
            invalidate = true;
            writeJson(ex, 500, Map.of("ok", false, "success", false, "error", "Internal signing engine error"));
        } finally {
            if (engine != null) {
                if (invalidate) {
                    metaSecPool.invalidateObject(engine);
                } else {
                    metaSecPool.returnObject(engine);
                }
            }
        }
    }

    private static void handleSdiHandshakeStart(HttpServerExchange ex, SdiHandshakeManager sdiManager) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "error", "POST required"));
            return;
        }
        try {
            JsonNode req = parseJsonBody(ex);
            validateContractVersion(firstContractVersionHeader(ex), textOrNull(req, "contract_version"));
            String resolvedApkVer = resolveAndValidateApkVersion(req);
            String did = textOrDefault(req, "device_id", "");
            String iid = textOrDefault(req, "iid", textOrDefault(req, "install_id", ""));
            if (did.length() > 64 || iid.length() > 64 || hasControlChars(did) || hasControlChars(iid)) {
                writeErrorJson(ex, 400, "INVALID_SDI_REQUEST", "Invalid device_id or iid");
                return;
            }
            boolean includeRiReport = req.has("include_ri_report") && req.get("include_ri_report").asBoolean(false);
            DeviceProfileConfig reqProfile = profileForVersion(defaultProfile, resolvedApkVer);
            if (req.has("device_profile") && req.get("device_profile").isObject()) {
                reqProfile.applyOverrides(req.get("device_profile"));
            }
            if (resolvedApkVer != null && !resolvedApkVer.isEmpty()) {
                reqProfile.appVersion = resolvedApkVer;
            }
            Map<String, Object> res = sdiManager.start(reqProfile, did, iid, includeRiReport);
            writeJson(ex, 200, res);
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
        } catch (ApkVersionConflictException conflict) {
            writeErrorJson(ex, 400, "APK_VERSION_CONFLICT", conflict.getMessage());
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            writeErrorJson(ex, 422, "UNSUPPORTED_APK_VERSION", unsup.getMessage());
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
        } catch (SdiHandshakeManager.BusyException busy) {
            writeBusy(ex, busy.getMessage());
        } catch (IllegalArgumentException bad) {
            writeErrorJson(ex, 400, "INVALID_SDI_REQUEST", bad.getMessage());
        } catch (Exception e) {
            writeErrorJson(ex, 500, "INTERNAL_ERROR", "SDI handshake start failed");
        }
    }

    private static void handleSdiHandshakeContinue(HttpServerExchange ex, SdiHandshakeManager sdiManager) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod().toString())) {
            writeJson(ex, 405, Map.of("ok", false, "error", "POST required"));
            return;
        }
        try {
            JsonNode req = parseJsonBody(ex);
            validateContractVersion(firstContractVersionHeader(ex), textOrNull(req, "contract_version"));
            String handshakeId = textOrDefault(req, "handshake_id", "");
            int statusCode = req.has("status_code") ? req.get("status_code").asInt(200) : 200;
            String bodyB64 = textOrDefault(req, "body_b64", "");
            if (bodyB64.length() > SdiHandshakeManager.MAX_RESPONSE_B64_LEN) {
                writeErrorJson(ex, 400, "INVALID_SDI_BODY", "body_b64 exceeds limit");
                return;
            }
            byte[] rawBody = bodyB64.isEmpty() ? new byte[0] : Base64.getDecoder().decode(bodyB64);
            Map<String, Object> res = sdiManager.continueStep(handshakeId, statusCode, rawBody);
            writeJson(ex, 200, res);
        } catch (BodyTooLargeException tooLarge) {
            writeErrorJson(ex, 413, "BODY_TOO_LARGE", tooLarge.getMessage());
        } catch (ContractVersionMismatchException mismatch) {
            writeErrorJson(ex, 400, "CONTRACT_VERSION_MISMATCH", mismatch.getMessage());
        } catch (DuplicateJsonKeyException dup) {
            writeErrorJson(ex, 400, "DUPLICATE_JSON_KEY", dup.getMessage());
        } catch (SdiHandshakeManager.NotFoundException notFound) {
            writeErrorJson(ex, 404, "NOT_FOUND", notFound.getMessage());
        } catch (IllegalArgumentException bad) {
            writeErrorJson(ex, 400, "INVALID_SDI_REQUEST", "Invalid handshake continue payload");
        } catch (Exception e) {
            writeErrorJson(ex, 500, "INTERNAL_ERROR", "SDI handshake continue failed");
        }
    }

    private static String resolveTokenViaPool(
            Map<String, UnidbgWorkerPool<MetaSecWorker>> pools,
            DeviceProfileConfig cfg
    ) {
        if (pools == null || pools.isEmpty() || cfg == null) {
            return "";
        }
        UnidbgWorkerPool<MetaSecWorker> pool;
        try {
            pool = metaSecPoolFor(pools, cfg.appVersion);
        } catch (ApkVersionSignatureSpec.UnsupportedApkVersionException unsup) {
            return "";
        }
        MetaSecWorker engine = null;
        boolean invalidate = false;
        try {
            engine = pool.borrowObject();
            engine.applyStatelessRequestProfile(cfg, cfg.deviceId, cfg.installId);
            String resolved = engine.resolveSecDeviceToken();
            markEngineHealthy(engine);
            return resolved == null ? "" : resolved;
        } catch (Exception e) {
            if (!isBorrowTimeout(e)) {
                invalidate = true;
            }
            return "";
        } finally {
            if (engine != null) {
                if (invalidate) {
                    pool.invalidateObject(engine);
                } else {
                    pool.returnObject(engine);
                }
            }
        }
    }

    private static String[] replaceOrAppendStub(String[] flatHeaders, String stubUpper) {
        ArrayList<String> out = new ArrayList<>();
        boolean replaced = false;
        for (int i = 0; i + 1 < flatHeaders.length; i += 2) {
            if ("x-ss-stub".equalsIgnoreCase(flatHeaders[i])) {
                out.add("x-ss-stub");
                out.add(stubUpper);
                replaced = true;
            } else {
                out.add(flatHeaders[i]);
                out.add(flatHeaders[i + 1]);
            }
        }
        if (!replaced && stubUpper != null && !stubUpper.isEmpty()) {
            out.add("x-ss-stub");
            out.add(stubUpper);
        }
        return out.toArray(new String[0]);
    }

    private static boolean isBorrowTimeout(Throwable t) {
        if (t instanceof TimeoutException) {
            return true;
        }
        String msg = t.getMessage();
        return msg != null && msg.contains("Timeout waiting for Unidbg worker");
    }

    private static void writeBusy(HttpServerExchange ex, String detail) throws IOException {
        ex.getResponseHeaders().put(HEADER_RETRY_AFTER, "1");
        writeJson(ex, 503, Map.of("ok", false, "success", false, "error", detail == null ? "Worker pool busy" : detail));
    }

    private static String md5Hex(byte[] data) throws Exception {
        byte[] dig = MessageDigest.getInstance("MD5").digest(data);
        StringBuilder sb = new StringBuilder(dig.length * 2);
        for (byte b : dig) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    private static String textOrNull(JsonNode node, String field) {
        if (node == null || !node.has(field)) {
            return null;
        }
        JsonNode val = node.get(field);
        return (val == null || val.isNull()) ? null : val.asText();
    }

    private static String textOrDefault(JsonNode node, String field, String fallback) {
        String v = textOrNull(node, field);
        return (v == null || v.isEmpty()) ? fallback : v;
    }

    private static byte[] readAllCapped(InputStream in) throws IOException, BodyTooLargeException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) >= 0) {
            total += n;
            if (total > MAX_BODY_BYTES) {
                throw new BodyTooLargeException("Request body exceeds 2 MiB limit");
            }
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    private static JsonNode parseJsonBody(HttpServerExchange ex)
            throws IOException, BodyTooLargeException, DuplicateJsonKeyException {
        byte[] raw = readAllCapped(ex.getInputStream());
        return parseStrictJsonObject(raw);
    }

    static JsonNode parseStrictJsonObject(byte[] raw) throws IOException, DuplicateJsonKeyException {
        String body = new String(raw, StandardCharsets.UTF_8).trim();
        if (body.isEmpty()) {
            throw new IllegalArgumentException("empty JSON request body");
        }
        try {
            JsonNode obj = MAPPER.readTree(body);
            if (obj == null || !obj.isObject()) {
                throw new IllegalArgumentException("JSON body must be an object");
            }
            return obj;
        } catch (JsonParseException parseErr) {
            String msg = parseErr.getOriginalMessage();
            if (msg != null && msg.toLowerCase(Locale.ROOT).contains("duplicate field")) {
                throw new DuplicateJsonKeyException("Duplicate JSON keys are not permitted");
            }
            throw parseErr;
        }
    }

    private static String firstContractVersionHeader(HttpServerExchange ex) {
        HeaderValues vals = ex.getRequestHeaders().get(HEADER_CONTRACT_VERSION);
        return (vals == null || vals.isEmpty()) ? null : vals.getFirst();
    }

    private static void validateRequestHeaders(HttpServerExchange ex) {
        String enc = ex.getRequestHeaders().getFirst(HEADER_CONTENT_ENCODING);
        if (enc != null && !enc.trim().isEmpty() && !"identity".equalsIgnoreCase(enc.trim())) {
            throw new UnsupportedContentEncodingException("Compressed request bodies are not accepted");
        }
        HeaderValues verVals = ex.getRequestHeaders().get(HEADER_CONTRACT_VERSION);
        if (verVals != null && verVals.size() > 1) {
            throw new ContractVersionMismatchException("Duplicate X-Signing-Contract-Version header");
        }
        if (verVals != null && !verVals.isEmpty()) {
            validateContractVersion(verVals.getFirst(), null);
        }
    }

    static void validateContractVersion(String headerVer, String bodyVer) {
        String h = headerVer == null ? "" : headerVer.trim();
        String b = bodyVer == null ? "" : bodyVer.trim();
        if (!h.isEmpty() && parseContractMajor(h) != SUPPORTED_CONTRACT_MAJOR) {
            throw new ContractVersionMismatchException("Unsupported signing contract major version");
        }
        if (!b.isEmpty() && parseContractMajor(b) != SUPPORTED_CONTRACT_MAJOR) {
            throw new ContractVersionMismatchException("Unsupported signing contract major version");
        }
        if (!h.isEmpty() && !b.isEmpty() && !h.equals(b)) {
            throw new ContractVersionMismatchException("Header and body contract_version mismatch");
        }
    }

    private static int parseContractMajor(String raw) {
        int dot = raw.indexOf('.');
        if (dot <= 0 || dot >= raw.length() - 1 || raw.indexOf('.', dot + 1) >= 0) {
            return -1;
        }
        String majorPart = raw.substring(0, dot);
        String minorPart = raw.substring(dot + 1);
        if (!isAsciiDigits(majorPart) || !isAsciiDigits(minorPart)) {
            return -1;
        }
        try {
            return Integer.parseInt(majorPart);
        } catch (NumberFormatException nfe) {
            return -1;
        }
    }

    private static boolean isAsciiDigits(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static String extractQueryVersionName(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return null;
        }
        String q = rawQuery.trim();
        int qIdx = q.indexOf('?');
        if (qIdx >= 0) {
            q = q.substring(qIdx + 1);
        }
        int hashIdx = q.indexOf('#');
        if (hashIdx >= 0) {
            q = q.substring(0, hashIdx);
        }
        String found = null;
        for (String pair : q.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String k = pair.substring(0, eq).trim();
            if (!"version_name".equals(k)) {
                continue;
            }
            String v = pair.substring(eq + 1).trim();
            if (v.isEmpty()) {
                continue;
            }
            if (found != null && !found.equals(v)) {
                throw new ApkVersionConflictException("Conflicting version_name query declarations");
            }
            found = v;
        }
        return found;
    }

    static String resolveAndValidateApkVersion(JsonNode req) {
        String rootVer = textOrNull(req, "apk_version");
        String resolved = (rootVer != null && !rootVer.trim().isEmpty()) ? rootVer.trim() : null;
        JsonNode dp = req.get("device_profile");
        if (dp != null && dp.isObject()) {
            for (String key : List.of("appVersion", "version_name", "app_version")) {
                String val = textOrNull(dp, key);
                if (val == null || val.trim().isEmpty()) {
                    continue;
                }
                String trimmed = val.trim();
                if (resolved != null && !resolved.equals(trimmed)) {
                    throw new ApkVersionConflictException(
                            "Conflicting apk_version and device_profile.appVersion declarations");
                }
                resolved = trimmed;
            }
        }
        for (String qField : List.of("url", "params")) {
            String rawQ = textOrNull(req, qField);
            if (rawQ == null || rawQ.isBlank()) {
                continue;
            }
            String qVer = extractQueryVersionName(rawQ);
            if (qVer == null || qVer.isEmpty()) {
                continue;
            }
            if (resolved != null && !resolved.equals(qVer)) {
                throw new ApkVersionConflictException(
                        "Conflicting apk_version and url/params version_name declarations");
            }
            resolved = qVer;
        }
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(resolved == null ? "" : resolved);
        return spec.appVersion();
    }

    private static void writeErrorJson(HttpServerExchange ex, int status, String code, String message)
            throws IOException {
        LinkedHashMap<String, Object> err = new LinkedHashMap<>();
        err.put("ok", false);
        err.put("success", false);
        err.put("contract_version", CONTRACT_VERSION);
        err.put("code", code);
        err.put("error", message);
        writeJson(ex, status, err);
    }

    private static void writeJson(HttpServerExchange ex, int code, Object body) throws IOException {
        byte[] bytes = MAPPER.writeValueAsBytes(body);
        ex.setStatusCode(code);
        ex.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json; charset=utf-8");
        ex.getResponseSender().send(ByteBuffer.wrap(bytes));
    }

    static final class BodyTooLargeException extends Exception {
        BodyTooLargeException(String message) {
            super(message);
        }
    }

    static final class DuplicateJsonKeyException extends Exception {
        DuplicateJsonKeyException(String message) {
            super(message);
        }
    }

    static final class ContractVersionMismatchException extends IllegalArgumentException {
        ContractVersionMismatchException(String message) {
            super(message);
        }
    }

    static final class ApkVersionConflictException extends IllegalArgumentException {
        ApkVersionConflictException(String message) {
            super(message);
        }
    }

    static final class UnsupportedContentEncodingException extends IllegalArgumentException {
        UnsupportedContentEncodingException(String message) {
            super(message);
        }
    }

    private static final class ParsedSignRequest {
        final String url;
        final String did;
        final String iid;
        final String stubHex;
        final DeviceProfileConfig reqProfile;
        final String[] flatHeaders;

        ParsedSignRequest(
                String url,
                String did,
                String iid,
                String stubHex,
                DeviceProfileConfig reqProfile,
                String[] flatHeaders
        ) {
            this.url = url;
            this.did = did;
            this.iid = iid;
            this.stubHex = stubHex;
            this.reqProfile = reqProfile;
            this.flatHeaders = flatHeaders;
        }
    }
}
