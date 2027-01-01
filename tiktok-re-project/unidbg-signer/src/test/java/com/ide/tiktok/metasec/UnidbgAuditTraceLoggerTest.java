package com.ide.tiktok.metasec;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/** Official standalone test suite for UnidbgAuditTraceLogger (Maven/JDK 21 compatible). */
public final class UnidbgAuditTraceLoggerTest {
    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    public static void main(String[] args) throws Exception {
        Path tmpDir = Files.createTempDirectory("unidbg-audit-logger-test-");
        try {
            testSharedWriterRedactionAndBoundaryStraddle(tmpDir);
            testPartialPemTruncationAndLeafSymlinkCanonicalization(tmpDir);
        } finally {
            Files.walk(tmpDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        }
        System.out.println("UNIDBG_AUDIT_TRACE_LOGGER_TEST=PASS");
    }

    private static void testSharedWriterRedactionAndBoundaryStraddle(Path tmpDir) throws Exception {
        Path out = tmpDir.resolve("trace_shared.jsonl");
        try (UnidbgAuditTraceLogger l1 = new UnidbgAuditTraceLogger(out, () -> "s1", () -> "p1");
             UnidbgAuditTraceLogger l2 = new UnidbgAuditTraceLogger(out, () -> "s2", () -> "p1")) {
            l1.emitProperty("cookie", "RAW_PROP_SECRET_1");
            l1.emitProperty("x-tt-token", "RAW_TT_TOK_2");
            Map<String, Object> nested = new LinkedHashMap<>();
            nested.put("sessionid", "RAW_NESTED_SESS_3");
            nested.put("note", "Authorization: Basic dXNlcjpwYXNz\nCookie: a=1; sid=RAW_COOKIE_4\n"
                    + "Bearer abc+def/ghi=jkl\n"
                    + "\"sessionid\":\"RAW_JSON_SESS_5\"\n"
                    + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.RAW_JWT_SIG_6");
            l2.emit("jni", "test", Map.of("nested", nested));

            // Token placed across MAX_PROC_PREVIEW_CHARS (16384) boundary: 16380..'frida-agent-64.so'
            String straddleProc = "a".repeat(16380) + "frida-agent-64.so" + "b".repeat(600);
            l1.emitIo("/proc/self/maps", 0, true, straddleProc);
            l1.emitPatch("patch_test", "HOOK_REPLACE", "libmetasec_ov.so", "0x1200", 0L, "invoked",
                    Map.of("x0", "0x1", "token", "SECRET_PATCH_ARG"));
        }
        String text = Files.readString(out);
        for (String sec : new String[] {
            "RAW_PROP_SECRET_1", "RAW_TT_TOK_2", "RAW_NESTED_SESS_3",
            "dXNlcjpwYXNz", "RAW_COOKIE_4", "abc+def/ghi=jkl",
            "RAW_JSON_SESS_5", "RAW_JWT_SIG_6", "SECRET_PATCH_ARG"
        }) {
            assertTrue(!text.contains(sec), "LEAKED SECRET: " + sec);
        }
        assertTrue(text.contains("AUDIT_FULLSCAN_HIT") && text.contains("frida"),
                "Straddling forbidden token across 16384 boundary must trigger AUDIT_FULLSCAN_HIT");
        assertTrue(Files.deleteIfExists(out), "Log handle must close when refCount reaches 0");
    }

    private static void testPartialPemTruncationAndLeafSymlinkCanonicalization(Path tmpDir) throws Exception {
        String keyMaterial = "MIIEowIBAAKCAQEAtokenLeakChunkZeroOneTwoThreeFourFiveSixSevenEight";
        String partialPem = "-----BEGIN RSA PRIVATE KEY-----\n" + keyMaterial.repeat(40);
        String redacted = UnidbgAuditTraceLogger.redactPreview(partialPem);
        assertTrue(redacted.contains("[REDACTED_PEM]"), "Truncated PEM missing [REDACTED_PEM]");
        assertTrue(!redacted.contains("MIIEowIBAAKCAQEA"), "Truncated PEM leaked key prefix body");
        String shortTailPem = "prefix -----BEGIN PRIVATE KEY-----\nMIIEvQIB\nAb1 suffix";
        String redactedShort = UnidbgAuditTraceLogger.redactPreview(shortTailPem);
        assertTrue(redactedShort.contains("[REDACTED_PEM]") && !redactedShort.contains("Ab1"),
                "Truncated PEM with <8-char base64 tail must not leak 'Ab1': " + redactedShort);
        String indentedPem = "-----BEGIN PRIVATE KEY-----\n  MIIEvQIB\n  Ab1 suffix";
        String redactedIndent = UnidbgAuditTraceLogger.redactPreview(indentedPem);
        assertTrue(redactedIndent.contains("[REDACTED_PEM]") && !redactedIndent.contains("MIIEvQIB")
                && !redactedIndent.contains("Ab1"),
                "Indented truncated PEM must not leak key lines: " + redactedIndent);
        String spaceTailPem = "-----BEGIN RSA PRIVATE KEY-----\nAB   ";
        String redactedSpace = UnidbgAuditTraceLogger.redactPreview(spaceTailPem);
        assertTrue(redactedSpace.contains("[REDACTED_PEM]") && !redactedSpace.contains("AB"),
                "Truncated PEM with trailing whitespace must not leak 'AB': " + redactedSpace);

        Path target = tmpDir.resolve("real_trace.jsonl");
        Path danglingTarget = tmpDir.resolve("dangling_real_trace.jsonl");
        Path link = tmpDir.resolve("leaf_link.jsonl");
        boolean linked = false;
        try {
            Files.createSymbolicLink(link, danglingTarget);
            linked = true;
        } catch (Exception ignored) {
            // Windows without Developer Mode may forbid symlink creation; test relative parent fallback
        }
        Path primaryPath = linked ? danglingTarget : target;
        Path secondPath = linked ? link : tmpDir.resolve(".").resolve("real_trace.jsonl");
        try (UnidbgAuditTraceLogger la = new UnidbgAuditTraceLogger(secondPath, () -> "sA", () -> "p1");
             UnidbgAuditTraceLogger lb = new UnidbgAuditTraceLogger(primaryPath, () -> "sB", () -> "p1")) {
            la.emitProperty("ro.product.model", "DEV_A");
            lb.emitProperty("ro.product.model", "DEV_B");
        }
        String joined = Files.readString(primaryPath);
        assertTrue(joined.contains("DEV_A") && joined.contains("DEV_B"),
                "Canonicalized primary + secondPath/dangling-leaf-symlink writers must share writer");
        assertTrue(Files.deleteIfExists(primaryPath), "Shared writer handle must release after try-with-resources");
        Files.deleteIfExists(link);
    }
}
