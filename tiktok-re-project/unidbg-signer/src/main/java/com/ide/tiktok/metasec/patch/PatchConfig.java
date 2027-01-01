package com.ide.tiktok.metasec.patch;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ide.tiktok.metasec.ApkVersionSignatureSpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Declarative Layer-2 patch configuration (JSON) validated fail-closed against apk_version & SO SHA-256.
 * Disabled (0 active rules) unless explicitly provided via -Dmetasec.patch.config or PatchConfig.fromFile().
 */
public final class PatchConfig {
    public enum PatchMode {
        INLINE_ARM64,
        HOOK_REPLACE,
        VIRTUAL_SYMBOL
    }

    public record PatchRule(
            String patchId,
            boolean enabled,
            String category,
            PatchMode mode,
            String hookEngine,
            String symbol,
            Long relativeOffset,
            String expectedBytesHex,
            long returnValue,
            String reason,
            String targetSo
    ) {
        public String targetLabel() {
            if (symbol != null && !symbol.isBlank()) {
                return symbol.trim();
            }
            return relativeOffset != null ? ("0x" + Long.toHexString(relativeOffset)) : "";
        }
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final PatchConfig EMPTY = new PatchConfig("", "", "", List.of());

    private final String apkVersion;
    private final String targetSo;
    private final String soSha256;
    private final List<PatchRule> rules;

    private PatchConfig(String apkVersion, String targetSo, String soSha256, List<PatchRule> rules) {
        this.apkVersion = apkVersion == null ? "" : apkVersion.trim();
        this.targetSo = targetSo == null ? "" : targetSo.trim();
        this.soSha256 = soSha256 == null ? "" : soSha256.trim().toLowerCase(Locale.ROOT);
        this.rules = Collections.unmodifiableList(new ArrayList<>(rules));
    }

    public static PatchConfig empty() {
        return EMPTY;
    }

    public static PatchConfig fromSystemProperty() {
        String raw = System.getProperty("metasec.patch.config", "").trim();
        if (raw.isEmpty()) {
            return EMPTY;
        }
        try {
            return fromFile(Path.of(raw));
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load metasec.patch.config: " + raw, e);
        }
    }

    public static PatchConfig fromFile(Path path) throws IOException {
        if (path == null || !Files.isRegularFile(path)) {
            throw new IllegalStateException("PatchConfig file not found: " + path);
        }
        return fromJson(MAPPER.readTree(Files.readString(path)));
    }

    public static PatchConfig fromJson(JsonNode root) {
        if (root == null || !root.isObject()) {
            throw new IllegalStateException("PatchConfig JSON must be an object");
        }
        String apkVer = txt(root, "apk_version");
        String targetSo = txt(root, "target_so");
        String sha256 = txt(root, "so_sha256");
        List<PatchRule> parsed = new ArrayList<>();
        Set<String> seenIds = new LinkedHashSet<>();
        JsonNode arr = root.get("rules");
        if (arr != null && arr.isArray()) {
            for (JsonNode n : arr) {
                if (!n.isObject()) {
                    throw new IllegalStateException("Each PatchConfig rule must be an object");
                }
                String id = txt(n, "patch_id");
                if (id.isEmpty() || !seenIds.add(id)) {
                    throw new IllegalStateException("Duplicate or empty patch_id: " + id);
                }
                boolean enabled = n.path("enabled").asBoolean(false);
                String cat = txt(n, "category");
                PatchMode mode = parseMode(txt(n, "mode"));
                String engine = txt(n, "hook_engine").isEmpty()
                        ? "arm64_svc" : txt(n, "hook_engine").toLowerCase(Locale.ROOT);
                if (!"arm64_svc".equals(engine) && !"dobby".equals(engine)) {
                    throw new IllegalStateException("Unsupported hook_engine '" + engine + "' in rule '" + id + "'");
                }
                String symbol = nullIfBlank(txt(n, "symbol"));
                Long relOff = parseOffset(n.get("relative_offset"));
                if (symbol == null && relOff == null) {
                    throw new IllegalStateException("Rule '" + id + "' requires symbol or relative_offset");
                }
                String expHex = txt(n, "expected_bytes_hex").replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
                if (!expHex.isEmpty() && (expHex.length() % 2 != 0 || !expHex.matches("^[0-9a-f]+$"))) {
                    throw new IllegalStateException("Invalid expected_bytes_hex in rule '" + id + "'");
                }
                long retVal = n.path("return_value").asLong(0L);
                String reason = txt(n, "reason");
                String ruleSo = txt(n, "target_so").isEmpty() ? targetSo : txt(n, "target_so");
                parsed.add(new PatchRule(id, enabled, cat, mode, engine, symbol, relOff, expHex, retVal, reason, ruleSo));
            }
        }
        return new PatchConfig(apkVer, targetSo, sha256, parsed);
    }

    public List<PatchRule> enabledRulesFor(String libraryName) {
        String lib = libraryName == null ? "" : libraryName.trim();
        List<PatchRule> out = new ArrayList<>();
        for (PatchRule r : this.rules) {
            if (r.enabled() && (r.targetSo().isEmpty() || r.targetSo().equalsIgnoreCase(lib))) {
                out.add(r);
            }
        }
        return out;
    }

    public boolean hasEnabledRulesFor(String libraryName) {
        return !enabledRulesFor(libraryName).isEmpty();
    }

    public String apkVersion() {
        return this.apkVersion;
    }

    public String targetSo() {
        return this.targetSo;
    }

    public String soSha256() {
        return this.soSha256;
    }

    public List<PatchRule> rules() {
        return this.rules;
    }

    /**
     * Fail-closed validation ensuring patch rules match the exact APK version and binary SHA-256.
     * No-op when zero enabled rules apply to libraryName.
     */
    public void validateForBinary(ApkVersionSignatureSpec.Spec spec, String libraryName, Path soFile) {
        if (!hasEnabledRulesFor(libraryName)) {
            return;
        }
        if (spec == null || !this.apkVersion.equals(spec.appVersion())) {
            String cur = spec == null ? "null" : spec.appVersion();
            throw new IllegalStateException(
                    "PatchConfig apk_version mismatch: config=" + this.apkVersion + ", runtime=" + cur);
        }
        if (!this.targetSo.isEmpty() && !this.targetSo.equalsIgnoreCase(libraryName)) {
            throw new IllegalStateException(
                    "PatchConfig target_so mismatch: config=" + this.targetSo + ", runtime=" + libraryName);
        }
        if (this.soSha256.isEmpty()) {
            throw new IllegalStateException("PatchConfig requires non-empty so_sha256 for enabled rules");
        }
        String actualSha = computeSha256Hex(soFile);
        if (!this.soSha256.equalsIgnoreCase(actualSha)) {
            throw new IllegalStateException(
                    "PatchConfig so_sha256 mismatch for " + libraryName
                            + ": expected=" + this.soSha256 + ", actual=" + actualSha);
        }
    }

    public static String computeSha256Hex(Path file) {
        if (file == null || !Files.isRegularFile(file)) {
            throw new IllegalStateException("Target SO file missing for SHA-256 verification: " + file);
        }
        try {
            byte[] data = Files.readAllBytes(file);
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(data);
            return HexFormat.of().formatHex(dig);
        } catch (Exception e) {
            throw new IllegalStateException("Failed computing SHA-256 for " + file, e);
        }
    }

    private static PatchMode parseMode(String raw) {
        String norm = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        return switch (norm) {
            case "INLINE_ARM64" -> PatchMode.INLINE_ARM64;
            case "HOOK_REPLACE" -> PatchMode.HOOK_REPLACE;
            case "VIRTUAL_SYMBOL" -> PatchMode.VIRTUAL_SYMBOL;
            default -> throw new IllegalStateException("Unsupported PatchMode: " + raw);
        };
    }

    private static Long parseOffset(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isNumber()) {
            long val = node.asLong(-1L);
            if (val < 0L) {
                throw new IllegalStateException("Negative relative_offset: " + val);
            }
            return val;
        }
        String s = node.asText("").trim();
        if (s.isEmpty()) {
            return null;
        }
        long val = s.startsWith("0x") || s.startsWith("0X")
                ? Long.parseUnsignedLong(s.substring(2), 16)
                : Long.parseLong(s);
        if (val < 0L) {
            throw new IllegalStateException("Negative relative_offset: " + s);
        }
        return val;
    }

    private static String txt(JsonNode n, String key) {
        JsonNode v = n.get(key);
        return (v == null || v.isNull()) ? "" : v.asText("").trim();
    }

    private static String nullIfBlank(String s) {
        return (s == null || s.isBlank()) ? null : s;
    }
}
