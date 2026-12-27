package com.ide.tiktok.metasec;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ide.tiktok.metasec.jni.JniMockContext;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

public final class SubprocessMetaSecWorker implements MetaSecWorker {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PREFIX = "__METASEC_SW__";
    private static final TypeReference<Map<String, String>> MAP_STR_STR = new TypeReference<>() {};
    private static final TypeReference<Map<String, Object>> MAP_STR_OBJ = new TypeReference<>() {};
    private static final long BOOT_MAX_BOOTSTRAPS = Long.getLong("metasec.worker.maxBootstraps", 48L);

    private final Supplier<DeviceProfileConfig> defaultProfileSupplier;
    private final String backend;
    private final Path workDir;
    private final Process process;
    private final BufferedWriter childIn;
    private final BufferedReader childOut;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    private volatile DeviceProfileConfig activeProfile;
    private volatile DeviceProfileConfig pendingProfile;
    private volatile String pendingDid;
    private volatile String pendingIid;
    private volatile boolean ready;
    private volatile long sessionHandle;
    private volatile String boundSessionKey = "";
    private volatile Map<String, Object> lastTelemetry = Map.of();

    public SubprocessMetaSecWorker(Supplier<DeviceProfileConfig> defaultProfileSupplier, String requestedBackend)
            throws Exception {
        this(defaultProfileSupplier, requestedBackend, null);
    }

    public SubprocessMetaSecWorker(
            Supplier<DeviceProfileConfig> defaultProfileSupplier,
            String requestedBackend,
            String targetApkVersion
    ) throws Exception {
        this.defaultProfileSupplier = defaultProfileSupplier != null
                ? defaultProfileSupplier
                : DeviceProfileConfig::loadDefault;
        this.backend = requestedBackend == null ? "unicorn2" : requestedBackend.trim().toLowerCase(Locale.ROOT);
        DeviceProfileConfig initProf = this.defaultProfileSupplier.get();
        this.activeProfile = initProf != null ? initProf.copy() : DeviceProfileConfig.loadDefault();
        String effVer = (targetApkVersion != null && !targetApkVersion.isBlank())
                ? targetApkVersion.trim()
                : this.activeProfile.appVersion;
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(effVer);
        this.activeProfile.appVersion = spec.appVersion();
        this.activeProfile.versionCode = spec.versionCode();
        this.activeProfile.manifestVersionCode = spec.manifestVersionCode();
        this.activeProfile.sdkVersionStr = spec.sdkVersionStr();
        this.pendingProfile = this.activeProfile.copy();
        this.workDir = Files.createTempDirectory("metasec-sw-");
        String workTmp = this.workDir.toString();
        String javaExe = ProcessHandle.current().info().command().orElse("java");
        String cp = resolveClasspath();
        ProcessBuilder pb = new ProcessBuilder(
                javaExe,
                "-Xms64m",
                "-Xmx384m",
                "--enable-native-access=ALL-UNNAMED",
                "-XX:-CreateCoredumpOnCrash",
                "-XX:ErrorFile=" + workTmp + File.separator + "hs_err_%p.log",
                "-Djava.io.tmpdir=" + workTmp,
                "-Djna.tmpdir=" + workTmp,
                "-Dmetasec.workDir=" + workTmp,
                "-Dmetasec.processStartWallMs=" + JniMockContext.processStartWallMs(),
                "-Dmetasec.worker.maxBootstraps=" + BOOT_MAX_BOOTSTRAPS,
                "-cp",
                cp,
                SubprocessMetaSecWorker.class.getName(),
                "--sign-worker",
                this.backend
        );
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        env.remove("METASEC_INTERNAL_SECRET");
        env.put("TMPDIR", workTmp);
        env.put("TMP", workTmp);
        env.put("TEMP", workTmp);
        this.process = pb.start();
        try {
            this.childIn = new BufferedWriter(
                    new OutputStreamWriter(this.process.getOutputStream(), StandardCharsets.UTF_8));
            this.childOut = new BufferedReader(
                    new InputStreamReader(this.process.getInputStream(), StandardCharsets.UTF_8));
            Map<String, Object> initCmd = new LinkedHashMap<>();
            initCmd.put("op", "boot");
            initCmd.put("apk_version", this.activeProfile.appVersion);
            initCmd.put("profile", this.activeProfile.toJsonObject());
            JsonNode bootResp = sendCommand(initCmd);
            applyStateFromNode(bootResp);
            if (!this.ready) {
                throw new IllegalStateException("SubprocessMetaSecWorker failed to initialize");
            }
        } catch (Exception initErr) {
            this.close();
            throw initErr;
        }
    }

    private static String resolveClasspath() {
        String cp = System.getProperty("java.class.path", "").trim();
        if (!cp.isEmpty()) {
            return cp;
        }
        try {
            return Path.of(MetaSecEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        } catch (Exception ignored) {
            return "app.jar";
        }
    }

    private synchronized JsonNode sendCommand(Map<String, Object> cmd) throws IOException {
        if (this.closed.get() || !this.process.isAlive()) {
            throw new IllegalStateException("SubprocessMetaSecWorker is not running");
        }
        this.childIn.write(MAPPER.writeValueAsString(cmd));
        this.childIn.newLine();
        this.childIn.flush();
        StringBuilder tail = new StringBuilder();
        String line;
        while ((line = this.childOut.readLine()) != null) {
            if (line.startsWith(PREFIX)) {
                JsonNode node = MAPPER.readTree(line.substring(PREFIX.length()));
                if (!node.path("ok").asBoolean(false)) {
                    throw new IllegalStateException(node.path("error").asText("Worker execution error"));
                }
                return node;
            }
            if (tail.length() < 512) {
                tail.append(line).append('\n');
            }
        }
        throw new IllegalStateException("SubprocessMetaSecWorker exited prematurely: " + tail.toString().trim());
    }

    private void applyStateFromNode(JsonNode node) {
        if (node == null) {
            return;
        }
        if (node.has("ready")) {
            this.ready = node.get("ready").asBoolean(this.ready);
        }
        if (node.has("session_handle")) {
            this.sessionHandle = node.get("session_handle").asLong(this.sessionHandle);
        }
        if (node.has("bound_session_key")) {
            this.boundSessionKey = node.path("bound_session_key").asText("");
        }
        JsonNode tel = node.get("telemetry");
        if (tel != null && tel.isObject()) {
            this.lastTelemetry = MAPPER.convertValue(tel, MAP_STR_OBJ);
        }
    }

    @Override
    public boolean isReady() {
        return !this.closed.get() && this.process.isAlive() && this.ready;
    }

    @Override
    public long getSessionHandle() {
        return this.sessionHandle;
    }

    @Override
    public DeviceProfileConfig getActiveProfile() {
        return this.activeProfile;
    }

    @Override
    public synchronized void applyStatelessRequestProfile(DeviceProfileConfig requestProfile, String reqDid,
            String reqIid) {
        this.pendingProfile = requestProfile != null ? requestProfile.copy() : this.defaultProfileSupplier.get().copy();
        this.pendingDid = reqDid;
        this.pendingIid = reqIid;
        this.activeProfile = this.pendingProfile;
    }

    @Override
    public synchronized Map<String, String> sign(String url, String[] headers) {
        try {
            Map<String, Object> cmd = new LinkedHashMap<>();
            cmd.put("op", "sign");
            cmd.put("url", url == null ? "" : url);
            cmd.put("headers", headers == null ? new String[0] : headers);
            attachPending(cmd);
            JsonNode resp = sendCommand(cmd);
            applyStateFromNode(resp);
            return MAPPER.convertValue(resp.path("result"), MAP_STR_STR);
        } catch (IOException e) {
            throw new IllegalStateException("Subprocess sign failed: " + e.getMessage(), e);
        }
    }

    @Override
    public synchronized Map<String, String> frameSign(String data, int mode) {
        try {
            Map<String, Object> cmd = new LinkedHashMap<>();
            cmd.put("op", "frame_sign");
            cmd.put("data", data == null ? "" : data);
            cmd.put("mode", mode);
            attachPending(cmd);
            JsonNode resp = sendCommand(cmd);
            applyStateFromNode(resp);
            return MAPPER.convertValue(resp.path("result"), MAP_STR_STR);
        } catch (IOException e) {
            throw new IllegalStateException("Subprocess frame-sign failed: " + e.getMessage(), e);
        }
    }

    @Override
    public synchronized String resolveSecDeviceToken() {
        try {
            Map<String, Object> cmd = new LinkedHashMap<>();
            cmd.put("op", "resolve_sec_token");
            attachPending(cmd);
            JsonNode resp = sendCommand(cmd);
            applyStateFromNode(resp);
            return resp.path("token").asText("");
        } catch (IOException e) {
            throw new IllegalStateException("Subprocess sec_device_token lookup failed: " + e.getMessage(), e);
        }
    }

    @Override
    public synchronized Map<String, Object> restoreCoWSnapshot() {
        try {
            Map<String, Object> cmd = new LinkedHashMap<>();
            cmd.put("op", "restore_cow");
            cmd.put("base_profile", this.defaultProfileSupplier.get().toJsonObject());
            JsonNode resp = sendCommand(cmd);
            applyStateFromNode(resp);
            DeviceProfileConfig latest = this.defaultProfileSupplier.get();
            this.activeProfile = latest.copy();
            return MAPPER.convertValue(resp.path("result"), MAP_STR_OBJ);
        } catch (IOException e) {
            throw new IllegalStateException("Subprocess restore_cow failed: " + e.getMessage(), e);
        }
    }

    @Override
    public String getBoundSessionIdentityKey() {
        return this.boundSessionKey;
    }

    @Override
    public Map<String, Object> telemetrySnapshot() {
        return this.lastTelemetry;
    }

    @Override
    public synchronized boolean resetAfterRequest() {
        if (this.closed.get() || !this.process.isAlive()) {
            return false;
        }
        try {
            Map<String, Object> cmd = new LinkedHashMap<>();
            cmd.put("op", "reset");
            cmd.put("base_profile", this.defaultProfileSupplier.get().toJsonObject());
            JsonNode resp = sendCommand(cmd);
            applyStateFromNode(resp);
            this.pendingProfile = this.defaultProfileSupplier.get().copy();
            this.pendingDid = null;
            this.pendingIid = null;
            this.activeProfile = this.pendingProfile;
            return resp.path("reusable").asBoolean(false);
        } catch (Exception e) {
            return false;
        }
    }

    private void attachPending(Map<String, Object> cmd) {
        if (this.pendingProfile != null) {
            cmd.put("profile", this.pendingProfile.toJsonObject());
        }
        if (this.pendingDid != null) {
            cmd.put("did", this.pendingDid);
        }
        if (this.pendingIid != null) {
            cmd.put("iid", this.pendingIid);
        }
    }

    @Override
    public void close() {
        if (!this.closed.compareAndSet(false, true)) {
            return;
        }
        this.ready = false;
        try {
            if (this.childIn != null && this.process.isAlive()) {
                this.childIn.write("{\"op\":\"shutdown\"}\n");
                this.childIn.flush();
                this.process.waitFor(250, TimeUnit.MILLISECONDS);
            }
        } catch (Exception ignored) {
        }
        try {
            this.process.destroyForcibly();
            this.process.waitFor(500, TimeUnit.MILLISECONDS);
        } catch (Exception ignored) {
        }
        try {
            if (this.childIn != null) {
                this.childIn.close();
            }
        } catch (Exception ignored) {
        }
        try {
            if (this.childOut != null) {
                this.childOut.close();
            }
        } catch (Exception ignored) {
        }
        deleteTreeQuietly(this.workDir);
    }

    private static void deleteTreeQuietly(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {
                }
            });
        } catch (Exception ignored) {
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || !"--sign-worker".equals(args[0])) {
            throw new IllegalArgumentException("Expected --sign-worker");
        }
        String reqBackend = args.length > 1 ? args[1] : "unicorn2";
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        final DeviceProfileConfig[] holder = new DeviceProfileConfig[] { DeviceProfileConfig.loadDefault() };
        MetaSecEngine engine = null;
        try {
            String bootLine = in.readLine();
            if (bootLine == null || bootLine.isBlank()) {
                return;
            }
            JsonNode bootNode = MAPPER.readTree(bootLine);
            if (bootNode.has("profile") && bootNode.get("profile").isObject()) {
                holder[0] = DeviceProfileConfig.fromJson(bootNode.get("profile"));
            }
            String bootApkVer = bootNode.has("apk_version") ? bootNode.path("apk_version").asText("") : "";
            String targetVer = !bootApkVer.isBlank() ? bootApkVer : holder[0].appVersion;
            engine = new MetaSecEngine(() -> holder[0], reqBackend, targetVer);
            emitState(engine, Map.of("ok", true));

            String line;
            while ((line = in.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                JsonNode cmd = MAPPER.readTree(line);
                String op = cmd.path("op").asText("");
                if ("shutdown".equals(op)) {
                    break;
                }
                try {
                    Map<String, Object> extra = new LinkedHashMap<>();
                    extra.put("ok", true);
                    switch (op) {
                        case "sign" -> {
                            applyCmdProfile(engine, holder, cmd);
                            List<String> hdrs = new ArrayList<>();
                            if (cmd.has("headers") && cmd.get("headers").isArray()) {
                                for (JsonNode h : cmd.get("headers")) {
                                    hdrs.add(h.asText(""));
                                }
                            }
                            extra.put("result", engine.sign(cmd.path("url").asText(""), hdrs.toArray(new String[0])));
                        }
                        case "frame_sign" -> {
                            applyCmdProfile(engine, holder, cmd);
                            extra.put("result", engine.frameSign(cmd.path("data").asText(""), cmd.path("mode").asInt(0)));
                        }
                        case "resolve_sec_token" -> {
                            applyCmdProfile(engine, holder, cmd);
                            extra.put("token", engine.resolveSecDeviceToken());
                        }
                        case "restore_cow" -> {
                            updateBaseFromCmd(holder, cmd);
                            extra.put("result", engine.restoreCoWSnapshot());
                        }
                        case "reset" -> {
                            updateBaseFromCmd(holder, cmd);
                            extra.put("reusable", engine.resetAfterRequest());
                        }
                        default -> throw new IllegalArgumentException("Unsupported worker op: " + op);
                    }
                    emitState(engine, extra);
                } catch (Throwable opErr) {
                    emitError(opErr);
                }
            }
        } catch (Throwable fatal) {
            emitError(fatal);
        } finally {
            String wdProp = System.getProperty("metasec.workDir", "").trim();
            if (!wdProp.isEmpty()) {
                deleteTreeQuietly(Path.of(wdProp));
            }
            System.out.flush();
            System.err.flush();
            Runtime.getRuntime().halt(0);
        }
    }

    private static void updateBaseFromCmd(DeviceProfileConfig[] holder, JsonNode cmd) {
        if (cmd.has("base_profile") && cmd.get("base_profile").isObject()) {
            holder[0] = DeviceProfileConfig.fromJson(cmd.get("base_profile"));
        }
    }

    private static void applyCmdProfile(MetaSecEngine engine, DeviceProfileConfig[] holder, JsonNode cmd) {
        DeviceProfileConfig reqProf = null;
        if (cmd.has("profile") && cmd.get("profile").isObject()) {
            reqProf = DeviceProfileConfig.fromJson(cmd.get("profile"));
        }
        String did = cmd.has("did") && !cmd.get("did").isNull() ? cmd.get("did").asText() : null;
        String iid = cmd.has("iid") && !cmd.get("iid").isNull() ? cmd.get("iid").asText() : null;
        engine.applyStatelessRequestProfile(reqProf, did, iid);
    }

    private static void emitState(MetaSecEngine engine, Map<String, Object> payload) throws IOException {
        LinkedHashMap<String, Object> out = new LinkedHashMap<>(payload);
        out.put("ready", engine.isReady());
        out.put("session_handle", engine.getSessionHandle());
        out.put("bound_session_key", engine.getBoundSessionIdentityKey());
        out.put("telemetry", engine.telemetrySnapshot());
        System.out.println(PREFIX + MAPPER.writeValueAsString(out));
        System.out.flush();
    }

    private static void emitError(Throwable err) {
        try {
            LinkedHashMap<String, Object> out = new LinkedHashMap<>();
            out.put("ok", false);
            out.put("error", err.getClass().getSimpleName() + ": " + err.getMessage());
            System.out.println(PREFIX + MAPPER.writeValueAsString(out));
            System.out.flush();
        } catch (Exception ignored) {
        }
    }
}
