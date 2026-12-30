package com.ide.tiktok.metasec;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Map;

public final class ApkVersionSignatureSpec {
    public static final String DEFAULT_METASEC_LICENSE =
            "Zs81WLZ0TYDnPHhokfrih9f2UVKMYsD6ygiN+al3YbsQTM5dSPr+VANPNr2yt/6QZ3JuYhSmDYBLiuwMS3cvrr+1/8cAwLDSGF69eSzBCn1V3+2mBLMP7NPqp1q3bRDYgEewnEm4DNlPCPW5U2nedHmDVvrEKzBMl8RWBPCnBmvNXNMcPonBLsZYQk+XnBO5ZUm5rFr56W5sezAigX8gmCIS9kaPMASRFaEb65F/f8pFvVlEWoxkWkVeUf8Z9pPT0ZaRrezEtk4JvuNwLu0lL1UHdxpc+feECCxfrESn8hKSFDyzg1zQ0YNT+ILxVw34ElmJ30SP74RN/dhjNJ5pDBtlu+RNtU1ebPwnGxtu79WacDkiCJjsmdrzGrGwbQ4nBl8bugOKsWV4FF/60FPwpZ8iZ+M=";
    public static final String DEFAULT_MS_SETTINGS_ANDROID =
            "5d3a57922d5da57e49f3625d79d0d4669632612f6582c496d8487843468bbb85fcbe5f71fde92348b08d9efdd9971c3040dcbab55c2b2843";
    public static final String DEFAULT_APK_VERSION = "48.4.2";
    public static final String DEFAULT_APK_SIG_MD5 = "194326e82c84a639a52e5c023116f12a";

    public static final class UnsupportedApkVersionException extends IllegalArgumentException {
        private final String requestedVersion;

        public UnsupportedApkVersionException(String requestedVersion, String message) {
            super(message);
            this.requestedVersion = requestedVersion;
        }

        public String getRequestedVersion() {
            return this.requestedVersion;
        }
    }

    public record Spec(
            String appVersion,
            long versionCode,
            int manifestVersionCode,
            String sdkVersionStr,
            int sdkVersionCode,
            String apkSigHashMd5,
            String apkSignatureHex,
            String metasecLicense,
            String defaultMsSettings,
            long rwVaddrFallback,
            long bssSignSeqOff,
            long bssInitTsOff,
            long dataEmutlsVarsOff,
            int dataEmutlsVarsLen,
            long bssJniTlsOff,
            int bssJniTlsLen,
            long bssEmutlsCtrlOff,
            int bssEmutlsCtrlLen,
            boolean verified
    ) {
        public boolean hasVerifiedTlsOffsets() {
            return this.verified && this.bssSignSeqOff > 0L && this.bssInitTsOff > 0L;
        }

        public String soResourcePath(String libraryName) {
            String lib = libraryName == null ? "" : libraryName.trim();
            if ("libc++_shared.so".equals(lib) || "36.5.4".equals(this.appVersion)) {
                return "native/" + lib;
            }
            return "native/" + this.appVersion + "/" + lib;
        }

        public String appRegisterSdkVer() {
            if ("48.4.2".equals(this.appVersion)) {
                return "v05.03.05-alpha.2";
            }
            if ("40.1.4".equals(this.appVersion)) {
                return "v05.02.00-alpha.5";
            }
            return "v05.02.09-alpha.3";
        }
    }

    public record ElfRwWindow(long vaddrStart, long memSize) {
        public boolean contains(long relativeOffset, int len) {
            return relativeOffset >= this.vaddrStart
                    && relativeOffset + Math.max(1, len) <= this.vaddrStart + this.memSize;
        }
    }

    private static final Spec V36_5_4 = new Spec(
            "36.5.4",
            2023605040L,
            2023605040,
            "v05.02.09-ov-android",
            84019488,
            DEFAULT_APK_SIG_MD5,
            DeviceProfileConfig.CERT_MUSICAL_LY_907B_HEX,
            DEFAULT_METASEC_LICENSE,
            DEFAULT_MS_SETTINGS_ANDROID,
            0x1dcc98L,
            0x1f8120L,
            0x1f8b50L,
            0x1f7d00L,
            0x40,
            0x200cc0L,
            0x08,
            0x202380L,
            0x40,
            true
    );

    private static final Spec V40_1_4 = new Spec(
            "40.1.4",
            2024001040L,
            2024001040,
            "v05.02.00-ov-android",
            84017184,
            DEFAULT_APK_SIG_MD5,
            DeviceProfileConfig.CERT_MUSICAL_LY_907B_HEX,
            DEFAULT_METASEC_LICENSE,
            DEFAULT_MS_SETTINGS_ANDROID,
            0x1da9a8L,
            0x1f5a00L,
            0x1f6378L,
            0x1f52d8L,
            64,
            0x1f9cc0L,
            8,
            0x1fb338L,
            64,
            true
    );

    private static final Spec V47_1_1 = new Spec(
            "47.1.1",
            2024701010L,
            2024701010,
            "v05.02.09-ov-android",
            84019488,
            DEFAULT_APK_SIG_MD5,
            DeviceProfileConfig.CERT_MUSICAL_LY_907B_HEX,
            DEFAULT_METASEC_LICENSE,
            DEFAULT_MS_SETTINGS_ANDROID,
            0L,
            0L,
            0L,
            0L,
            0,
            0L,
            0,
            0L,
            0,
            false
    );

    private static final Spec V48_4_2 = new Spec(
            "48.4.2",
            2024804020L,
            2024804020,
            "v05.03.05-ov-android",
            84084000,
            DEFAULT_APK_SIG_MD5,
            DeviceProfileConfig.CERT_MUSICAL_LY_907B_HEX,
            DEFAULT_METASEC_LICENSE,
            "{\"1\":{\"msmodel_captcha\":{\"model_run\":true,\"data_report\":true,\"switch_key\":true,\"touch\":true,\"touch_count\":100,\"text_edit\":true,\"text_edit_count\":20,\"motion\":true,\"motion_count\":30,\"app_status\":true,\"app_status_count\":50,\"wifi_status\":true,\"micphone_status\":true,\"camera_status\":true,\"fly_mode\":true,\"phone_volume_size\":true},\"765a581a\":{\"22076487\":true,\"ce689527\":true,\"da6935f4\":true,\"bafea7ed\":true,\"db292af3\":true}}}",
            0x1e8828L,
            0x204500L,
            0x204f48L,
            0x2040e0L,
            64,
            0x20d2c0L,
            8,
            0x20e980L,
            64,
            true
    );

    private static final Map<String, Spec> SPECS = Map.of(
            "36.5.4", V36_5_4,
            "40.1.4", V40_1_4,
            "47.1.1", V47_1_1,
            "48.4.2", V48_4_2
    );

    private static final List<String> VERIFIED_VERSIONS = SPECS.values().stream()
            .filter(Spec::verified)
            .map(Spec::appVersion)
            .sorted()
            .toList();

    private ApkVersionSignatureSpec() {
    }

    private static boolean allowUnverifiedApk() {
        return Boolean.getBoolean("metasec.allowUnverifiedApk")
                || "true".equalsIgnoreCase(System.getenv("METASEC_ALLOW_UNVERIFIED_APK"));
    }

    public static List<String> supportedVerifiedVersions() {
        return VERIFIED_VERSIONS;
    }

    public static boolean isVerifiedVersion(String appVersion) {
        if (appVersion == null || appVersion.isBlank()) {
            return false;
        }
        Spec spec = SPECS.get(appVersion.trim());
        return spec != null && spec.verified();
    }

    public static Spec forVersion(String appVersion) {
        if (appVersion == null || appVersion.isBlank()) {
            return V48_4_2;
        }
        String trimmed = appVersion.trim();
        Spec spec = SPECS.get(trimmed);
        if (spec == null) {
            throw new UnsupportedApkVersionException(
                    trimmed,
                    "Unsupported apk_version; supported_apk_versions=" + VERIFIED_VERSIONS);
        }
        if (!spec.verified() && !allowUnverifiedApk()) {
            throw new UnsupportedApkVersionException(
                    trimmed,
                    "APK version is not verified for production; supported_apk_versions=" + VERIFIED_VERSIONS);
        }
        return spec;
    }

    public static Spec bundledSoSpec() {
        return V48_4_2;
    }

    public static ElfRwWindow parseElfRwWindow(Path soPath, long fallbackVaddr, long moduleSize) {
        if (soPath != null) {
            try (FileChannel ch = FileChannel.open(soPath, StandardOpenOption.READ)) {
                ByteBuffer ehdr = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN);
                if (ch.read(ehdr) == 64) {
                    ehdr.flip();
                    if (ehdr.get() == 0x7F && ehdr.get() == 'E' && ehdr.get() == 'L' && ehdr.get() == 'F') {
                        long phoff = ehdr.getLong(32);
                        int phentsize = Short.toUnsignedInt(ehdr.getShort(54));
                        int phnum = Short.toUnsignedInt(ehdr.getShort(56));
                        if (phentsize >= 56 && phnum > 0 && phnum <= 32) {
                            ByteBuffer ph = ByteBuffer.allocate(phentsize).order(ByteOrder.LITTLE_ENDIAN);
                            for (int i = 0; i < phnum; i++) {
                                ph.clear();
                                if (ch.read(ph, phoff + (long) i * phentsize) != phentsize) {
                                    break;
                                }
                                ph.flip();
                                int pType = ph.getInt(0);
                                int pFlags = ph.getInt(4);
                                long pVaddr = ph.getLong(16);
                                long pMemsz = ph.getLong(40);
                                if (pType == 1 && (pFlags & 2) != 0 && pMemsz > 0L) {
                                    return new ElfRwWindow(pVaddr, pMemsz);
                                }
                            }
                        }
                    }
                }
            } catch (IOException ignored) {
            }
        }
        long fbStart = fallbackVaddr > 0L ? fallbackVaddr : 0x1dcc98L;
        long fbLen = Math.max(0x1b0a8L, moduleSize - fbStart);
        return new ElfRwWindow(fbStart, fbLen);
    }
}
