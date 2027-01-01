package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Opt-in, thread-safe structured JSONL audit logger for Unidbg integrity & environment scoring.
 * Shares ref-counted writers per real canonical path across multiple MetaSecEngine instances.
 * Disabled (null, zero runtime overhead) unless system property "metasec.audit.jsonl" is set.
 */
public final class UnidbgAuditTraceLogger implements AutoCloseable {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int MAX_PREVIEW_CHARS = 2048;
    private static final int MAX_PROC_PREVIEW_CHARS = 16384;
    private static final Pattern FORBIDDEN_PROC_RE = Pattern.compile(
            "(?i)(magisk|frida|zygisk|lsposed|xposed|unidbg|unicorn|dynarmic)");
    private static final Pattern PEM_RE = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]{0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----");
    private static final Pattern PEM_PARTIAL_RE = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\\r\\n]+[ \\t]*[A-Za-z0-9+/=]+[ \\t]*)*(?:[\\r\\n]+[ \\t]*)?");
    private static final Pattern JWT_RE = Pattern.compile(
            "eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}");
    private static final Pattern BEARER_RE = Pattern.compile(
            "(?i)\\b(Bearer)\\s+[A-Za-z0-9._~+/=-]{8,}");
    private static final Pattern AUTH_HEADER_RE = Pattern.compile(
            "(?im)(?<![\"'\\w-])((?:(?:proxy-)?authorization[ \\t]*:[ \\t]*(?:(?:bearer|basic|digest|token)[ \\t]+)?)|(?:(?:set-)?cookie[ \\t]*:[ \\t]*))(\\S[^\\r\\n]*)");
    private static final String SECRET_KEYS =
            "sessionid|session_id|sid_tt|x-tt-token|odin_tt|uid_tt|passport_csrf_token"
            + "|x-csrftoken|csrf[_-]?token|api[_-]?key|x-api-key|x-auth-token"
            + "|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret"
            + "|secret|password|passwd|pwd|token|cookie|set-cookie|authorization|proxy-authorization";
    private static final Pattern JSON_SECRET_RE = Pattern.compile(
            "(?i)([\"'](?:" + SECRET_KEYS + ")[\"'][ \\t]*:[ \\t]*[\"'])([^\"'\\r\\n]+)([\"'])");
    private static final Pattern KV_SECRET_RE = Pattern.compile(
            "(?i)(?<![\"'\\w-])((?:" + SECRET_KEYS + ")(?:[ \\t]*=[ \\t]*|[ \\t]*:[ \\t]+)[\"']?)([^\"'`&\\s,;}\\]\\r\\n]+)");
    private static final Pattern SENSITIVE_KEY_RE = Pattern.compile(
            "(?i)(?:cookie|authorization|token|secret|password|passwd|pwd|session|sid_tt|odin_tt|uid_tt|api[_-]?key)");

    private static final Object REGISTRY_LOCK = new Object();
    private static final Map<Path, SharedWriter> SHARED_WRITERS = new ConcurrentHashMap<>();

    private static final class SharedWriter {
        final BufferedWriter writer;
        final Object writeLock = new Object();
        int refCount = 1;

        SharedWriter(BufferedWriter writer) {
            this.writer = writer;
        }
    }

    private final Path canonicalPath;
    private final SharedWriter sharedWriter;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final Supplier<String> sessionIdSupplier;
    private final Supplier<String> profileIdSupplier;

    public UnidbgAuditTraceLogger(
            Path outputJsonl,
            Supplier<String> sessionIdSupplier,
            Supplier<String> profileIdSupplier) throws IOException {
        Path abs = outputJsonl.toAbsolutePath().normalize();
        synchronized (REGISTRY_LOCK) {
            Path realPath = resolveCanonicalLogPath(abs);
            this.canonicalPath = realPath;
            SharedWriter existing = SHARED_WRITERS.get(realPath);
            if (existing != null) {
                existing.refCount++;
                this.sharedWriter = existing;
            } else {
                BufferedWriter bw = Files.newBufferedWriter(
                        realPath,
                        StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.APPEND);
                SharedWriter created = new SharedWriter(bw);
                SHARED_WRITERS.put(realPath, created);
                this.sharedWriter = created;
            }
        }
        this.sessionIdSupplier = sessionIdSupplier;
        this.profileIdSupplier = profileIdSupplier;
    }

    private static Path resolveCanonicalLogPath(Path abs) throws IOException {
        Path cur = abs;
        for (int depth = 0; depth < 8; depth++) {
            Path parent = cur.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            if (Files.exists(cur)) {
                return cur.toRealPath();
            }
            if (Files.isSymbolicLink(cur)) {
                Path target = Files.readSymbolicLink(cur);
                cur = (target.isAbsolute() || parent == null)
                        ? target.normalize()
                        : parent.resolve(target).normalize();
                continue;
            }
            return parent != null ? parent.toRealPath().resolve(cur.getFileName()) : cur;
        }
        throw new IOException("Too many levels of symbolic links for log path: " + abs);
    }

    public static UnidbgAuditTraceLogger fromSystemProperty(
            Supplier<String> sessionIdSupplier,
            Supplier<String> profileIdSupplier) {
        String rawPath = System.getProperty("metasec.audit.jsonl", "").trim();
        if (rawPath.isEmpty()) {
            return null;
        }
        try {
            return new UnidbgAuditTraceLogger(Path.of(rawPath), sessionIdSupplier, profileIdSupplier);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot open metasec.audit.jsonl: " + rawPath, e);
        }
    }

    public static String redactPreview(String raw) {
        return redactPreview(raw, MAX_PREVIEW_CHARS);
    }

    private static String redactPreview(String raw, int limit) {
        if (raw == null) {
            return "";
        }
        String clipped = raw.length() > limit ? raw.substring(0, limit) : raw;
        String s = PEM_RE.matcher(clipped).replaceAll("[REDACTED_PEM]");
        s = PEM_PARTIAL_RE.matcher(s).replaceAll("[REDACTED_PEM]");
        s = JWT_RE.matcher(s).replaceAll("[REDACTED_JWT]");
        s = AUTH_HEADER_RE.matcher(s).replaceAll("$1[REDACTED]");
        s = BEARER_RE.matcher(s).replaceAll("$1 [REDACTED]");
        s = JSON_SECRET_RE.matcher(s).replaceAll("$1[REDACTED]$3");
        return KV_SECRET_RE.matcher(s).replaceAll("$1[REDACTED]");
    }

    public void emit(String source, String op, Map<String, Object> payload) {
        emitInternal(source, op, payload, false);
    }

    private void emitInternal(String source, String op, Map<String, Object> payload, boolean preSanitized) {
        if (this.closed.get()) {
            return;
        }
        Instant now = Instant.now();
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("ts_utc", now.toString());
        record.put("epoch_sec", now.getEpochSecond());
        record.put("thread", Thread.currentThread().getName());
        record.put("session_id", safeStr(this.sessionIdSupplier.get()));
        record.put("profile_id", safeStr(this.profileIdSupplier.get()));
        record.put("source", source);
        record.put("op", op);
        record.put("data", preSanitized ? payload : sanitizeMap(payload));
        final String line;
        try {
            line = MAPPER.writeValueAsString(record);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize Unidbg audit JSONL event", e);
        }
        synchronized (this.sharedWriter.writeLock) {
            if (this.closed.get()) {
                return;
            }
            try {
                this.sharedWriter.writer.write(line);
                this.sharedWriter.writer.newLine();
                this.sharedWriter.writer.flush();
            } catch (IOException e) {
                throw new IllegalStateException("Failed to write Unidbg audit JSONL event", e);
            }
        }
    }

    public void emitIo(String path, int oflags, boolean exists, String contentPreview) {
        emitIo(path, oflags, exists, exists ? 0 : 2, contentPreview);
    }

    public void emitIo(String path, int oflags, boolean exists, int errno, String contentPreview) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("path", redactPreview(path));
        data.put("oflags", oflags);
        data.put("exists", exists);
        data.put("errno", errno);
        if (contentPreview != null && !contentPreview.isEmpty()) {
            boolean isProc = path != null && path.startsWith("/proc/");
            int cap = isProc ? MAX_PROC_PREVIEW_CHARS : MAX_PREVIEW_CHARS;
            String redacted = redactPreview(contentPreview, cap);
            if (isProc && contentPreview.length() > cap) {
                int scanStart = Math.max(0, cap - 32);
                Matcher m = FORBIDDEN_PROC_RE.matcher(contentPreview.substring(scanStart));
                Set<String> hits = new LinkedHashSet<>();
                while (m.find() && hits.size() < 6) {
                    hits.add(m.group(0));
                }
                if (!hits.isEmpty()) {
                    redacted = redacted + "\n[AUDIT_FULLSCAN_HIT]: " + String.join(",", hits);
                }
            }
            data.put("content_preview", redacted);
        }
        emitInternal("io_resolver", "open", data, true);
    }

    public void emitPatch(
            String patchId,
            String mode,
            String targetSo,
            String symbolOrOffset,
            long returnValue,
            String event,
            Map<String, Object> extra) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("patch_id", safeStr(patchId));
        data.put("mode", safeStr(mode));
        data.put("target_so", safeStr(targetSo));
        data.put("symbol_or_offset", safeStr(symbolOrOffset));
        data.put("return_value", returnValue);
        if (extra != null && !extra.isEmpty()) {
            data.putAll(extra);
        }
        emit("patch_manager", safeStr(event), data);
    }

    public void emitProperty(String key, String value) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("key", key);
        if (value == null) {
            data.put("value", null);
        } else if (key != null && SENSITIVE_KEY_RE.matcher(key).find()) {
            data.put("value", "[REDACTED]");
        } else {
            data.put("value", redactPreview(value));
        }
        emit("system_property", "getprop", data);
    }

    public void emitSyscall(String name, Map<String, Object> fields) {
        emit("syscall", name, fields);
    }

    public void emitJni(String op, String signature, Integer arg0, Object returnValue, String error) {
        emitJni(op, signature, arg0, null, returnValue, error);
    }

    public void emitJni(
            String op,
            String signature,
            Integer arg0,
            Map<String, Object> extra,
            Object returnValue,
            String error) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("signature", signature);
        if (arg0 != null) {
            data.put("arg0", arg0);
        }
        if (extra != null && !extra.isEmpty()) {
            data.putAll(extra);
        }
        data.put("return_value", returnValue instanceof String s ? redactPreview(s) : returnValue);
        data.put("error", error == null ? null : redactPreview(error));
        emit("jni", op, data);
    }

    private static Object sanitizeValue(String key, Object value) {
        if (key != null && SENSITIVE_KEY_RE.matcher(key).find() && value != null) {
            return "[REDACTED]";
        }
        if (value instanceof String s) {
            return redactPreview(s);
        }
        if (value instanceof Map<?, ?> m) {
            Map<String, Object> nested = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                String nk = e.getKey() == null ? "" : String.valueOf(e.getKey());
                nested.put(nk, sanitizeValue(nk, e.getValue()));
            }
            return nested;
        }
        if (value instanceof Iterable<?> it) {
            List<Object> list = new ArrayList<>();
            for (Object item : it) {
                list.add(sanitizeValue(key, item));
            }
            return list;
        }
        return value;
    }

    private static Map<String, Object> sanitizeMap(Map<String, Object> src) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (src == null) {
            return out;
        }
        for (Map.Entry<String, Object> e : src.entrySet()) {
            out.put(e.getKey(), sanitizeValue(e.getKey(), e.getValue()));
        }
        return out;
    }

    private static String safeStr(String s) {
        return s == null ? "" : s;
    }

    @Override
    public void close() {
        if (!this.closed.compareAndSet(false, true)) {
            return;
        }
        synchronized (REGISTRY_LOCK) {
            SharedWriter sw = SHARED_WRITERS.get(this.canonicalPath);
            if (sw != this.sharedWriter) {
                return;
            }
            sw.refCount--;
            if (sw.refCount <= 0) {
                SHARED_WRITERS.remove(this.canonicalPath);
                synchronized (sw.writeLock) {
                    try {
                        sw.writer.flush();
                        sw.writer.close();
                    } catch (IOException ignored) {
                    }
                }
            } else {
                synchronized (sw.writeLock) {
                    try {
                        sw.writer.flush();
                    } catch (IOException ignored) {
                    }
                }
            }
        }
    }
}
