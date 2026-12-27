package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Self-contained contract and fail-closed verification for ApkVersionSignatureSpec and SignServer.
 */
public final class SignContractTest {
    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAILED: " + msg);
        }
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAILED: " + msg + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void assertThrows(Class<? extends Throwable> expectedType, Runnable fn, String msg) {
        try {
            fn.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return;
            }
            throw new AssertionError("FAILED: " + msg + " (expected " + expectedType.getSimpleName()
                    + ", got " + t.getClass().getSimpleName() + ": " + t.getMessage() + ")", t);
        }
        throw new AssertionError("FAILED: " + msg + " (no exception thrown)");
    }

    public static void main(String[] args) throws Exception {
        // 1. Verified versions: 36.5.4 + 40.1.4 side-by-side (EXTRACTED metadata + TLS offsets)
        ApkVersionSignatureSpec.Spec v36 = ApkVersionSignatureSpec.forVersion("36.5.4");
        assertEquals("36.5.4", v36.appVersion(), "v36 appVersion");
        assertEquals("v05.02.09-ov-android", v36.sdkVersionStr(), "v36 sdkVersionStr D4 alignment");
        assertTrue(v36.verified(), "v36 verified");
        assertTrue(v36.hasVerifiedTlsOffsets(), "v36 verified TLS offsets");

        ApkVersionSignatureSpec.Spec v40 = ApkVersionSignatureSpec.forVersion("40.1.4");
        assertEquals("40.1.4", v40.appVersion(), "v40 appVersion");
        assertEquals("v05.02.00-ov-android", v40.sdkVersionStr(), "v40 sdkVersionStr");
        assertEquals(84017184, v40.sdkVersionCode(), "v40 sdkVersionCode");
        assertEquals("v05.02.00-alpha.5", v40.appRegisterSdkVer(), "v40 appRegisterSdkVer");
        assertEquals("native/40.1.4/libmetasec_ov.so", v40.soResourcePath("libmetasec_ov.so"), "v40 metasec path");
        assertTrue(v40.verified(), "v40 verified");
        assertTrue(v40.hasVerifiedTlsOffsets(), "v40 verified TLS offsets");

        ApkVersionSignatureSpec.Spec v48 = ApkVersionSignatureSpec.forVersion("48.4.2");
        assertEquals("48.4.2", v48.appVersion(), "v48 appVersion");
        assertEquals("v05.03.05-ov-android", v48.sdkVersionStr(), "v48 sdkVersionStr");
        assertEquals(84084000, v48.sdkVersionCode(), "v48 sdkVersionCode");
        assertEquals("v05.03.05-alpha.2", v48.appRegisterSdkVer(), "v48 appRegisterSdkVer");
        assertEquals("native/48.4.2/libmetasec_ov.so", v48.soResourcePath("libmetasec_ov.so"), "v48 metasec path");
        assertTrue(v48.verified(), "v48 verified");
        assertTrue(v48.hasVerifiedTlsOffsets(), "v48 verified TLS offsets");

        assertEquals(List.of("36.5.4", "40.1.4", "48.4.2"), ApkVersionSignatureSpec.supportedVerifiedVersions(), "verified list");
        assertTrue(ApkVersionSignatureSpec.isVerifiedVersion("36.5.4"), "isVerified 36.5.4");
        assertTrue(ApkVersionSignatureSpec.isVerifiedVersion("40.1.4"), "isVerified 40.1.4");
        assertTrue(ApkVersionSignatureSpec.isVerifiedVersion("48.4.2"), "isVerified 48.4.2");
        assertTrue(!ApkVersionSignatureSpec.isVerifiedVersion("47.1.1"), "isVerified 47.1.1 false");

        // 2. ADR-0002 fail-closed: unverified / unknown versions never silently fall back
        assertThrows(ApkVersionSignatureSpec.UnsupportedApkVersionException.class,
                () -> ApkVersionSignatureSpec.forVersion("47.1.1"), "47.1.1 unverified rejected");
        assertThrows(ApkVersionSignatureSpec.UnsupportedApkVersionException.class,
                () -> ApkVersionSignatureSpec.forVersion("99.9.9"), "99.9.9 unknown rejected");

        // Blank/null keeps legacy default compatibility
        assertEquals("36.5.4", ApkVersionSignatureSpec.forVersion("").appVersion(), "blank default");
        assertEquals("36.5.4", ApkVersionSignatureSpec.forVersion(null).appVersion(), "null default");

        // 3. ADR-0001 contract_version validation
        SignServer.validateContractVersion("1.0", "1.0");
        SignServer.validateContractVersion("1.2", null);
        SignServer.validateContractVersion(null, "1.0");
        assertThrows(SignServer.ContractVersionMismatchException.class,
                () -> SignServer.validateContractVersion("2.0", null), "header MAJOR 2 rejected");
        assertThrows(SignServer.ContractVersionMismatchException.class,
                () -> SignServer.validateContractVersion(null, "2.0"), "body MAJOR 2 rejected");
        assertThrows(SignServer.ContractVersionMismatchException.class,
                () -> SignServer.validateContractVersion("1.0", "1.1"), "header/body mismatch rejected");
        assertThrows(SignServer.ContractVersionMismatchException.class,
                () -> SignServer.validateContractVersion("invalid", null), "malformed rejected");

        // 4. ADR-0001/ADR-0002 apk_version vs device_profile.appVersion cross-check
        JsonNode validReq = SignServer.parseStrictJsonObject(
                "{\"apk_version\":\"36.5.4\",\"device_profile\":{\"appVersion\":\"36.5.4\"}}"
                        .getBytes(StandardCharsets.UTF_8));
        assertEquals("36.5.4", SignServer.resolveAndValidateApkVersion(validReq), "matching 36.5.4");

        JsonNode conflictReq = SignServer.parseStrictJsonObject(
                "{\"apk_version\":\"36.5.4\",\"device_profile\":{\"appVersion\":\"40.1.4\"}}"
                        .getBytes(StandardCharsets.UTF_8));
        assertThrows(SignServer.ApkVersionConflictException.class,
                () -> SignServer.resolveAndValidateApkVersion(conflictReq), "root/profile conflict rejected");

        JsonNode ok40Req = SignServer.parseStrictJsonObject(
                "{\"apk_version\":\"40.1.4\",\"device_profile\":{\"appVersion\":\"40.1.4\"}}"
                        .getBytes(StandardCharsets.UTF_8));
        assertEquals("40.1.4", SignServer.resolveAndValidateApkVersion(ok40Req), "matching 40.1.4 accepted");

        JsonNode ok48Req = SignServer.parseStrictJsonObject(
                "{\"apk_version\":\"48.4.2\",\"device_profile\":{\"appVersion\":\"48.4.2\"}}"
                        .getBytes(StandardCharsets.UTF_8));
        assertEquals("48.4.2", SignServer.resolveAndValidateApkVersion(ok48Req), "matching 48.4.2 accepted");

        JsonNode unsupReq = SignServer.parseStrictJsonObject(
                "{\"apk_version\":\"47.1.1\",\"device_profile\":{\"appVersion\":\"47.1.1\"}}"
                        .getBytes(StandardCharsets.UTF_8));
        assertThrows(ApkVersionSignatureSpec.UnsupportedApkVersionException.class,
                () -> SignServer.resolveAndValidateApkVersion(unsupReq), "unverified 47.1.1 rejected");

        // 5. SEC-13 duplicate JSON key rejection
        boolean caughtDup = false;
        try {
            SignServer.parseStrictJsonObject(
                    "{\"mode\":\"fast\",\"mode\":\"native\"}".getBytes(StandardCharsets.UTF_8));
        } catch (SignServer.DuplicateJsonKeyException expected) {
            caughtDup = true;
        }
        assertTrue(caughtDup, "duplicate JSON key throws DuplicateJsonKeyException");

        System.out.println("SignContractTest: ALL 14 ASSERTIONS PASSED");
    }
}
