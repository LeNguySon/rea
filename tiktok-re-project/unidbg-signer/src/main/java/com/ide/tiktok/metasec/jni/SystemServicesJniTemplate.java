package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.FloatArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class SystemServicesJniTemplate implements JniMockTemplate {
    private static final String NAME = "SystemServicesJniTemplate";
    private static final int MAX_CACHED_EC_KEYS = 4096;
    private static final String WIDEVINE_UUID = "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed";
    private static final String CLEARKEY_UUID = "e2719d58-a985-b3c9-781a-b030af78d30e";
    private static final DateTimeFormatter ASN1_UTC_TIME =
            DateTimeFormatter.ofPattern("yyMMdd000000'Z'").withZone(ZoneOffset.UTC);
    private static final Map<String, KeyPair> EC_KEYS_BY_DEVICE = Collections.synchronizedMap(
            new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, KeyPair> eldest) {
                    return size() > MAX_CACHED_EC_KEYS;
                }
            });
    private static final ConcurrentHashMap<String, Set<String>> KEYSTORE_ALIASES_BY_DEVICE = new ConcurrentHashMap<>();
    private static final ThreadLocal<String> PENDING_KEYSTORE_ALIAS = new ThreadLocal<>();
    private static final byte[] ECDSA_SHA256_ALG_DER = new byte[] {
            0x30, 0x0a, 0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x02
    };

    private static final class DeterministicSecureRandom extends SecureRandom {
        private byte[] state;
        private int cursor;

        DeterministicSecureRandom(byte[] seed) {
            this.state = seed.clone();
            this.cursor = seed.length;
        }

        @Override
        public synchronized void nextBytes(byte[] bytes) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                int outPos = 0;
                while (outPos < bytes.length) {
                    if (this.cursor >= this.state.length) {
                        this.state = md.digest(this.state);
                        this.cursor = 0;
                    }
                    int take = Math.min(bytes.length - outPos, this.state.length - this.cursor);
                    System.arraycopy(this.state, this.cursor, bytes, outPos, take);
                    outPos += take;
                    this.cursor += take;
                }
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static String deviceEcCacheKey(DeviceProfileConfig p) {
        if (p == null) {
            return "default";
        }
        return (p.deviceId == null ? "" : p.deviceId)
                + "|" + (p.androidId == null ? "" : p.androidId)
                + "|" + (p.model == null ? "" : p.model);
    }

    public static KeyPair getOrCreateEcKeyPairForDevice(DeviceProfileConfig p) {
        String key = deviceEcCacheKey(p);
        KeyPair existing = EC_KEYS_BY_DEVICE.get(key);
        if (existing != null) {
            return existing;
        }
        try {
            byte[] seed = MessageDigest.getInstance("SHA-256")
                    .digest((key + ":ec-p256-v1").getBytes(StandardCharsets.UTF_8));
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"), new DeterministicSecureRandom(seed));
            KeyPair generated = kpg.generateKeyPair();
            EC_KEYS_BY_DEVICE.put(key, generated);
            return generated;
        } catch (Exception e) {
            throw new IllegalStateException("EC key generation failed", e);
        }
    }

    public static byte[] buildKeyAttestationExtension() {
        return buildKeyAttestationExtension(null);
    }

    public static byte[] buildKeyAttestationExtension(DeviceProfileConfig p) {
        byte[] challenge = "tiktok-keymint-challenge".getBytes(StandardCharsets.UTF_8);
        String seed = p != null ? (p.fingerprint + ":" + p.buildId + ":" + p.deviceId) : "default";
        byte[] bootKey = sha256Deterministic("vbmeta-key:" + seed, (byte) 0xA5);
        byte[] bootHash = sha256Deterministic("vbmeta:" + seed, (byte) 0x5A);
        byte[] moduleHash = sha256Deterministic("apex-module-hash:" + seed, (byte) 0x7E);
        byte[] rot = derTlv(0x30, concat(
                derTlv(0x04, bootKey),
                derTlv(0x01, new byte[] { (byte) 0xFF }),
                derTlv(0x0A, new byte[] { 0x00 }),
                derTlv(0x04, bootHash)));

        int osVersionInt = parseOsVersionInt(p != null ? p.osRelease : "", p != null ? p.sdkInt : 33);
        int patchInt = parseSecurityPatchInt(p != null ? p.securityPatch : "");
        int patchFullInt = parseSecurityPatchFullInt(p != null ? p.securityPatch : "");

        ByteArrayOutputStream hwBos = new ByteArrayOutputStream(384);
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x82, 0x2F }, derTlv(0x05, new byte[0])));
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x85, 0x40 }, rot));
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x85, 0x41 }, derTlv(0x02, BigInteger.valueOf(osVersionInt).toByteArray())));
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x85, 0x42 }, derTlv(0x02, BigInteger.valueOf(patchInt).toByteArray())));
        appendAttestationIdTag(hwBos, (byte) 0x46, p != null ? p.brand : "");
        appendAttestationIdTag(hwBos, (byte) 0x47, p != null ? p.device : "");
        appendAttestationIdTag(hwBos, (byte) 0x48, p != null ? p.product : "");
        appendAttestationIdTag(hwBos, (byte) 0x4C, p != null ? p.manufacturer : "");
        appendAttestationIdTag(hwBos, (byte) 0x4D, p != null ? p.model : "");
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x85, 0x4E }, derTlv(0x02, BigInteger.valueOf(patchFullInt).toByteArray())));
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x85, 0x4F }, derTlv(0x02, BigInteger.valueOf(patchFullInt).toByteArray())));
        writeBytes(hwBos, derMultiTag(new byte[] { (byte) 0xBF, (byte) 0x85, 0x54 }, derTlv(0x04, moduleHash)));
        byte[] hwList = derTlv(0x30, hwBos.toByteArray());

        // Tag 709 (AttestationApplicationId) in softwareEnforced per Android KeyMint spec
        String pkg = (p != null && p.packageName != null && !p.packageName.isBlank())
                ? p.packageName : "com.zhiliaoapp.musically";
        long verCode = (p != null && p.versionCode > 0) ? p.versionCode : 2024804020L;
        byte[] sigDigest = computeApkCertSha256(p);
        byte[] pkgInfo = derTlv(0x30, concat(
                derTlv(0x04, pkg.getBytes(StandardCharsets.UTF_8)),
                derTlv(0x02, BigInteger.valueOf(verCode).toByteArray())));
        byte[] appIdSeq = derTlv(0x30, concat(
                derTlv(0x31, pkgInfo),
                derTlv(0x31, derTlv(0x04, sigDigest))));
        byte[] appIdTagged = derMultiTag(
                new byte[] { (byte) 0xBF, (byte) 0x85, 0x45 },
                derTlv(0x04, appIdSeq));
        byte[] swList = derTlv(0x30, appIdTagged);

        int kmVersion = (p == null || p.sdkInt >= 33) ? 300 : 200;
        byte[] kmVerBytes = BigInteger.valueOf(kmVersion).toByteArray();
        byte[] kd = derTlv(0x30, concat(
                derTlv(0x02, kmVerBytes),
                derTlv(0x0A, new byte[] { 0x01 }),
                derTlv(0x02, kmVerBytes),
                derTlv(0x0A, new byte[] { 0x01 }),
                derTlv(0x04, challenge),
                derTlv(0x04, new byte[0]),
                swList,
                hwList));
        // OID 1.3.6.1.4.1.11129.2.1.17 -> 06 0A 2B 06 01 04 01 D6 79 02 01 11
        return derTlv(0x30, concat(
                derTlv(0x06, new byte[] { 0x2B, 0x06, 0x01, 0x04, 0x01, (byte) 0xD6, 0x79, 0x02, 0x01, 0x11 }),
                derTlv(0x04, kd)));
    }

    private static byte[] sha256Deterministic(String input, byte fallbackByte) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
            byte[] out = new byte[32];
            Arrays.fill(out, fallbackByte);
            return out;
        }
    }

    private static byte[] computeApkCertSha256(DeviceProfileConfig p) {
        String hex = (p != null && p.apkSignatureHex != null && !p.apkSignatureHex.isBlank())
                ? p.apkSignatureHex.trim()
                : DeviceProfileConfig.CERT_MUSICAL_LY_907B_HEX;
        try {
            int n = hex.length() / 2;
            byte[] raw = new byte[n];
            for (int i = 0; i < n; i++) {
                raw[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }
            return MessageDigest.getInstance("SHA-256").digest(raw);
        } catch (Exception ignored) {
            return sha256Deterministic("apk-sig:" + hex, (byte) 0x3C);
        }
    }

    private static void appendAttestationIdTag(ByteArrayOutputStream bos, byte lowTagByte, String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        writeBytes(bos, derMultiTag(
                new byte[] { (byte) 0xBF, (byte) 0x85, lowTagByte },
                derTlv(0x04, value.trim().getBytes(StandardCharsets.UTF_8))));
    }

    private static void writeBytes(ByteArrayOutputStream bos, byte[] data) {
        bos.write(data, 0, data.length);
    }

    private static int parseOsVersionInt(String osRelease, int sdkInt) {
        if (osRelease != null && !osRelease.isBlank()) {
            String[] parts = osRelease.trim().split("\\.");
            try {
                int major = Integer.parseInt(parts[0].replaceAll("[^0-9]", ""));
                int minor = parts.length > 1 ? Integer.parseInt(parts[1].replaceAll("[^0-9]", "")) : 0;
                return major * 10000 + minor * 100;
            } catch (NumberFormatException ignored) {
            }
        }
        return (sdkInt >= 34 ? 14 : (sdkInt == 33 ? 13 : 12)) * 10000;
    }

    private static int parseSecurityPatchFullInt(String patch) {
        if (patch == null || patch.isBlank()) {
            return 20260901;
        }
        String digits = patch.replaceAll("[^0-9]", "");
        if (digits.length() >= 8) {
            try {
                return Integer.parseInt(digits.substring(0, 8));
            } catch (NumberFormatException ignored) {
            }
        }
        return parseSecurityPatchInt(patch) * 100 + 1;
    }

    private static byte[] derMultiTag(byte[] tagBytes, byte[] content) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(tagBytes.length + content.length + 4);
        bos.write(tagBytes, 0, tagBytes.length);
        int len = content.length;
        if (len < 0x80) {
            bos.write(len);
        } else if (len <= 0xFF) {
            bos.write(0x81);
            bos.write(len);
        } else {
            bos.write(0x82);
            bos.write((len >>> 8) & 0xFF);
            bos.write(len & 0xFF);
        }
        bos.write(content, 0, len);
        return bos.toByteArray();
    }

    private static int parseSecurityPatchInt(String patch) {
        if (patch == null || patch.isBlank()) {
            return 202609;
        }
        String digits = patch.replaceAll("[^0-9]", "");
        if (digits.length() >= 6) {
            try {
                return Integer.parseInt(digits.substring(0, 6));
            } catch (NumberFormatException ignored) {
            }
        }
        return 202609;
    }

    private static KeyPair getOrCreateIntermediateCaKeyPair() {
        try {
            byte[] seed = MessageDigest.getInstance("SHA-256")
                    .digest("android-keybox-intermediate-ca-v1".getBytes(StandardCharsets.UTF_8));
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"), new DeterministicSecureRandom(seed));
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("CA key generation failed", e);
        }
    }

    public static byte[] buildIntermediateCaDer(DeviceProfileConfig p) {
        try {
            KeyPair caKp = getOrCreateIntermediateCaKeyPair();
            String caCn = "Android Keybox TEE CA";
            byte[] version = derTlv(0xA0, derTlv(0x02, new byte[] { 0x02 }));
            byte[] serial = derTlv(0x02, new byte[] { 0x11, 0x22, 0x33, 0x44 });
            byte[] cnOid = derTlv(0x06, new byte[] { 0x55, 0x04, 0x03 });
            byte[] name = derTlv(0x30, derTlv(0x31, derTlv(0x30, concat(cnOid, derTlv(0x0C, caCn.getBytes(StandardCharsets.UTF_8))))));
            String nb = "200101000000Z";
            String na = "390101000000Z";
            byte[] validity = derTlv(0x30, concat(derTlv(0x17, nb.getBytes(StandardCharsets.US_ASCII)), derTlv(0x17, na.getBytes(StandardCharsets.US_ASCII))));
            byte[] bcExt = derTlv(0x30, concat(
                    derTlv(0x06, new byte[] { 0x55, 0x1D, 0x13 }),
                    derTlv(0x01, new byte[] { (byte) 0xFF }),
                    derTlv(0x04, derTlv(0x30, derTlv(0x01, new byte[] { (byte) 0xFF })))));
            byte[] caKuExt = derTlv(0x30, concat(
                    derTlv(0x06, new byte[] { 0x55, 0x1D, 0x0F }),
                    derTlv(0x01, new byte[] { (byte) 0xFF }),
                    derTlv(0x04, derTlv(0x03, new byte[] { 0x01, 0x06 }))));
            byte[] extensions = derTlv(0xA3, derTlv(0x30, concat(bcExt, caKuExt)));
            byte[] tbs = derTlv(0x30, concat(version, serial, ECDSA_SHA256_ALG_DER, name, validity, name, caKp.getPublic().getEncoded(), extensions));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(caKp.getPrivate());
            sig.update(tbs);
            return derTlv(0x30, concat(tbs, ECDSA_SHA256_ALG_DER, derTlv(0x03, concat(new byte[] { 0x00 }, sig.sign()))));
        } catch (Exception e) {
            throw new IllegalStateException("CA certificate encoding failed", e);
        }
    }

    public static byte[] buildX509CertificateDer(DeviceProfileConfig p, KeyPair kp) {
        try {
            String cn = "Android Keystore Key";
            String caCn = "Android Keybox TEE CA";
            KeyPair caKp = getOrCreateIntermediateCaKeyPair();
            byte[] serialHash = MessageDigest.getInstance("SHA-256")
                    .digest((deviceEcCacheKey(p) + ":x509").getBytes(StandardCharsets.UTF_8));
            byte[] serialRaw = new byte[8];
            System.arraycopy(serialHash, 0, serialRaw, 0, 8);
            serialRaw[0] &= 0x7F;
            if (serialRaw[0] == 0) {
                serialRaw[0] = 0x01;
            }
            long installMs = p != null ? p.effectiveFirstInstallTimeMs() : System.currentTimeMillis();
            Instant notBeforeInst = Instant.ofEpochMilli(Math.max(1_577_836_800_000L, installMs - 86_400_000L));
            Instant notAfterInst = notBeforeInst.plusSeconds(15L * 365L * 86_400L);
            String notBefore = ASN1_UTC_TIME.format(notBeforeInst);
            String notAfter = ASN1_UTC_TIME.format(notAfterInst);
            byte[] version = derTlv(0xA0, derTlv(0x02, new byte[] { 0x02 }));
            byte[] serial = derTlv(0x02, new BigInteger(1, serialRaw).toByteArray());
            byte[] cnOid = derTlv(0x06, new byte[] { 0x55, 0x04, 0x03 });
            byte[] issuer = derTlv(0x30, derTlv(0x31, derTlv(0x30, concat(cnOid, derTlv(0x0C, caCn.getBytes(StandardCharsets.UTF_8))))));
            byte[] subject = derTlv(0x30, derTlv(0x31, derTlv(0x30, concat(cnOid, derTlv(0x0C, cn.getBytes(StandardCharsets.UTF_8))))));
            byte[] validity = derTlv(0x30, concat(
                    derTlv(0x17, notBefore.getBytes(StandardCharsets.US_ASCII)),
                    derTlv(0x17, notAfter.getBytes(StandardCharsets.US_ASCII))));
            byte[] kuExt = derTlv(0x30, concat(
                    derTlv(0x06, new byte[] { 0x55, 0x1D, 0x0F }),
                    derTlv(0x01, new byte[] { (byte) 0xFF }),
                    derTlv(0x04, derTlv(0x03, new byte[] { 0x07, (byte) 0x80 }))));
            byte[] attExt = buildKeyAttestationExtension(p);
            byte[] extensions = derTlv(0xA3, derTlv(0x30, concat(kuExt, attExt)));
            byte[] tbs = derTlv(0x30, concat(
                    version, serial, ECDSA_SHA256_ALG_DER, issuer, validity, subject, kp.getPublic().getEncoded(), extensions));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(caKp.getPrivate());
            sig.update(tbs);
            byte[] sigBytes = sig.sign();
            byte[] bitStringSig = concat(new byte[] { 0x00 }, sigBytes);
            return derTlv(0x30, concat(tbs, ECDSA_SHA256_ALG_DER, derTlv(0x03, bitStringSig)));
        } catch (Exception e) {
            throw new IllegalStateException("X509 certificate encoding failed", e);
        }
    }

    private static byte[] derTlv(int tag, byte[] content) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(content.length + 8);
        bos.write(tag);
        int len = content.length;
        if (len < 0x80) {
            bos.write(len);
        } else if (len <= 0xFF) {
            bos.write(0x81);
            bos.write(len);
        } else {
            bos.write(0x82);
            bos.write((len >>> 8) & 0xFF);
            bos.write(len & 0xFF);
        }
        bos.write(content, 0, len);
        return bos.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] part : parts) {
            total += part.length;
        }
        byte[] out = new byte[total];
        int off = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, off, part.length);
            off += part.length;
        }
        return out;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public void register(ModularJniRouter r, JniMockContext ctx) {
        // android.provider.Settings$Secure / Global / System
        r.onStaticObjectField(NAME, "android/provider/Settings$Secure->ANDROID_ID:Ljava/lang/String;",
                (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, "android_id")));
        Map<String, String> settingsFields = Map.ofEntries(
                Map.entry("android/provider/Settings$System->SCREEN_BRIGHTNESS:Ljava/lang/String;", "screen_brightness"),
                Map.entry("android/provider/Settings$System->SCREEN_BRIGHTNESS_MODE:Ljava/lang/String;", "screen_brightness_mode"),
                Map.entry("android/provider/Settings$System->SCREEN_OFF_TIMEOUT:Ljava/lang/String;", "screen_off_timeout"),
                Map.entry("android/provider/Settings$System->FONT_SCALE:Ljava/lang/String;", "font_scale"),
                Map.entry("android/provider/Settings$System->ACCELEROMETER_ROTATION:Ljava/lang/String;", "accelerometer_rotation"),
                Map.entry("android/provider/Settings$System->SOUND_EFFECTS_ENABLED:Ljava/lang/String;", "sound_effects_enabled"),
                Map.entry("android/provider/Settings$System->HAPTIC_FEEDBACK_ENABLED:Ljava/lang/String;", "haptic_feedback_enabled"),
                Map.entry("android/provider/Settings$System->TIME_12_24:Ljava/lang/String;", "time_12_24"),
                Map.entry("android/provider/Settings$System->USER_ROTATION:Ljava/lang/String;", "user_rotation"),
                Map.entry("android/provider/Settings$System->TEXT_SHOW_PASSWORD:Ljava/lang/String;", "show_password"),
                Map.entry("android/provider/Settings$Global->ADB_ENABLED:Ljava/lang/String;", "adb_enabled"),
                Map.entry("android/provider/Settings$Global->DEVELOPMENT_SETTINGS_ENABLED:Ljava/lang/String;", "development_settings_enabled"),
                Map.entry("android/provider/Settings$Global->AIRPLANE_MODE_ON:Ljava/lang/String;", "airplane_mode_on"),
                Map.entry("android/provider/Settings$Global->BOOT_COUNT:Ljava/lang/String;", "boot_count"),
                Map.entry("android/provider/Settings$Global->DEVICE_NAME:Ljava/lang/String;", "device_name"),
                Map.entry("android/provider/Settings$Global->DEVICE_PROVISIONED:Ljava/lang/String;", "device_provisioned"),
                Map.entry("android/provider/Settings$Global->HTTP_PROXY:Ljava/lang/String;", "http_proxy"),
                Map.entry("android/provider/Settings$Global->MOBILE_DATA:Ljava/lang/String;", "mobile_data"),
                Map.entry("android/provider/Settings$Global->DATA_ROAMING:Ljava/lang/String;", "data_roaming"),
                Map.entry("android/provider/Settings$Global->WAIT_FOR_DEBUGGER:Ljava/lang/String;", "wait_for_debugger"),
                Map.entry("android/provider/Settings$Global->AUTO_TIME:Ljava/lang/String;", "auto_time"),
                Map.entry("android/provider/Settings$Global->AUTO_TIME_ZONE:Ljava/lang/String;", "auto_time_zone"),
                Map.entry("android/provider/Settings$Global->WIFI_ON:Ljava/lang/String;", "wifi_on"),
                Map.entry("android/provider/Settings$Global->BLUETOOTH_ON:Ljava/lang/String;", "bluetooth_on"),
                Map.entry("android/provider/Settings$Global->STAY_ON_WHILE_PLUGGED_IN:Ljava/lang/String;", "stay_on_while_plugged_in"),
                Map.entry("android/provider/Settings$Secure->ADB_ENABLED:Ljava/lang/String;", "adb_enabled"),
                Map.entry("android/provider/Settings$Secure->DEVELOPMENT_SETTINGS_ENABLED:Ljava/lang/String;", "development_settings_enabled"),
                Map.entry("android/provider/Settings$Secure->LOCATION_MODE:Ljava/lang/String;", "location_mode"),
                Map.entry("android/provider/Settings$Secure->ACCESSIBILITY_ENABLED:Ljava/lang/String;", "accessibility_enabled"),
                Map.entry("android/provider/Settings$Secure->ENABLED_ACCESSIBILITY_SERVICES:Ljava/lang/String;", "enabled_accessibility_services"),
                Map.entry("android/provider/Settings$Secure->TOUCH_EXPLORATION_ENABLED:Ljava/lang/String;", "touch_exploration_enabled"),
                Map.entry("android/provider/Settings$Secure->ALLOW_MOCK_LOCATION:Ljava/lang/String;", "mock_location"),
                Map.entry("android/provider/Settings$Secure->DEFAULT_INPUT_METHOD:Ljava/lang/String;", "default_input_method"),
                Map.entry("android/provider/Settings$Secure->ENABLED_INPUT_METHODS:Ljava/lang/String;", "enabled_input_methods"),
                Map.entry("android/provider/Settings$Secure->INSTALL_NON_MARKET_APPS:Ljava/lang/String;", "install_non_market_apps")
        );
        for (Map.Entry<String, String> sf : settingsFields.entrySet()) {
            r.onStaticObjectField(NAME, sf.getKey(),
                    (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, sf.getValue())));
        }
        r.onStaticIntMethodMatching(NAME, sig -> sig.startsWith("android/provider/Settings$Secure->getInt(")
                        || sig.startsWith("android/provider/Settings$Global->getInt(")
                        || sig.startsWith("android/provider/Settings$System->getInt("),
                (vm, c, s, a) -> {
                    DeviceProfileConfig p = ctx.profile();
                    String kName = a != null && a.getObjectArg(1) instanceof StringObject so ? so.getValue() : "";
                    int[] timeouts = new int[] { 30000, 60000, 120000, 300000 };
                    int pidSeed = Math.abs(p.effectivePid());
                    int val = switch (kName) {
                        case "screen_brightness" -> 64 + (pidSeed % 160);
                        case "screen_brightness_mode", "auto_time", "auto_time_zone", "accelerometer_rotation" -> 1;
                        case "wifi_on" -> p.isCellularActive() ? 0 : 1;
                        case "mobile_data" -> p.isCellularActive() ? 1 : 0;
                        case "screen_off_timeout" -> timeouts[pidSeed % timeouts.length];
                        default -> 0;
                    };
                    return JniDispatchResult.handled(val);
                });

        ModularJniRouter.StaticMethodHandler<DvmObject<?>> settingsGetString = (vm, c, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            DvmObject<?> keyObj = a.getObjectArg(1);
            String key = keyObj == null ? "" : String.valueOf(keyObj.getValue());
            if ("android_id".equalsIgnoreCase(key)) {
                return JniDispatchResult.handled(new StringObject((VM) vm, p.androidId));
            }
            if ("adb_enabled".equalsIgnoreCase(key) || "development_settings_enabled".equalsIgnoreCase(key)) {
                return JniDispatchResult.handled(new StringObject((VM) vm, "0"));
            }
            return JniDispatchResult.handled(new StringObject((VM) vm, ""));
        };
        r.onStaticObjectMethod(NAME, "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", settingsGetString);
        r.onStaticObjectMethod(NAME, "android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", settingsGetString);
        r.onStaticObjectMethod(NAME, "android/provider/Settings$Global->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", settingsGetString);

        // Context.getSystemService(String) router covering all major r0env Android services
        r.onObjectMethodMatching(NAME, sig -> sig.endsWith("->getSystemService(Ljava/lang/String;)Ljava/lang/Object;"), (vm, o, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            DvmObject<?> svcNameObj = a != null ? a.getObjectArg(0) : null;
            String svc = svcNameObj == null ? "" : String.valueOf(svcNameObj.getValue());
            String clsName = switch (svc.toLowerCase()) {
                case "phone" -> "android/telephony/TelephonyManager";
                case "window" -> "android/view/WindowManager";
                case "connectivity" -> "android/net/ConnectivityManager";
                case "wifi" -> "android/net/wifi/WifiManager";
                case "batterymanager" -> "android/os/BatteryManager";
                case "power" -> "android/os/PowerManager";
                case "audio" -> "android/media/AudioManager";
                case "sensor" -> "android/hardware/SensorManager";
                case "camera" -> "android/hardware/camera2/CameraManager";
                default -> "java/lang/Object";
            };
            return JniDispatchResult.handled(vm.resolveClass(clsName, new DvmClass[0]).newObject(p));
        });

        // TelephonyManager
        r.onIntMethod(NAME, "android/telephony/TelephonyManager->getSimState()I", (vm, o, s, a) -> JniDispatchResult.handled(5));
        r.onIntMethod(NAME, "android/telephony/TelephonyManager->getPhoneType()I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().phoneType));
        r.onIntMethod(NAME, "android/telephony/TelephonyManager->getNetworkType()I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().networkType));
        r.onIntMethod(NAME, "android/telephony/TelephonyManager->getDataNetworkType()I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().networkType));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getSimOperator()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().simOperator)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getNetworkOperator()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().simOperator)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getSimOperatorName()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().networkOperatorName)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getNetworkOperatorName()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().networkOperatorName)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getSimCountryIso()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().simCountryIso)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getNetworkCountryIso()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().simCountryIso)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getDeviceId()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().imei)));
        r.onObjectMethod(NAME, "android/telephony/TelephonyManager->getImei()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().imei)));

        // ConnectivityManager & NetworkInfo
        r.onObjectMethod(NAME, "android/net/ConnectivityManager->getActiveNetworkInfo()Landroid/net/NetworkInfo;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/net/NetworkInfo", new DvmClass[0]).newObject(ctx.profile())));
        r.onBooleanMethod(NAME, "android/net/NetworkInfo->isConnected()Z", (vm, o, s, a) -> JniDispatchResult.handled(true));
        r.onBooleanMethod(NAME, "android/net/NetworkInfo->isAvailable()Z", (vm, o, s, a) -> JniDispatchResult.handled(true));
        r.onIntMethod(NAME, "android/net/NetworkInfo->getType()I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().isCellularActive() ? 0 : 1));
        r.onObjectMethod(NAME, "android/net/NetworkInfo->getTypeName()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().isCellularActive() ? "MOBILE" : "WIFI")));
        registerNetworkCallbacksAndCapabilities(r, ctx);

        // WifiManager & WifiInfo
        r.onObjectMethod(NAME, "android/net/wifi/WifiManager->getConnectionInfo()Landroid/net/wifi/WifiInfo;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/net/wifi/WifiInfo", new DvmClass[0]).newObject(ctx.profile())));
        r.onBooleanMethod(NAME, "android/net/wifi/WifiManager->isWifiEnabled()Z", (vm, o, s, a) -> JniDispatchResult.handled(!ctx.profile().isCellularActive()));
        r.onObjectMethod(NAME, "android/net/wifi/WifiInfo->getSSID()Ljava/lang/String;", (vm, o, s, a) -> JniDispatchResult.handled(new StringObject((VM) vm, ctx.profile().effectiveWifiSsid())));
        r.onObjectMethod(NAME, "android/net/wifi/WifiInfo->getBSSID()Ljava/lang/String;", (vm, o, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            return JniDispatchResult.handled(new StringObject((VM) vm, p.effectiveWifiBssid()));
        });
        r.onObjectMethod(NAME, "android/net/wifi/WifiInfo->getMacAddress()Ljava/lang/String;", (vm, o, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            return JniDispatchResult.handled(new StringObject((VM) vm, p.effectiveWifiMac()));
        });
        r.onIntMethod(NAME, "android/net/wifi/WifiInfo->getRssi()I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().effectiveWifiRssi()));

        // BatteryManager, PowerManager & AudioManager
        r.onIntMethod(NAME, "android/os/BatteryManager->getIntProperty(I)I", (vm, o, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            int propId = a != null ? a.getIntArg(0) : 4;
            int out = switch (propId) {
                case 1 -> p.effectiveBatteryChargeUah();
                case 2, 3 -> p.effectiveBatteryCurrentUa();
                case 4 -> p.effectiveBatteryLevel();
                case 6 -> 3;
                default -> 0;
            };
            return JniDispatchResult.handled(out);
        });
        r.onBooleanMethod(NAME, "android/os/PowerManager->isInteractive()Z", (vm, o, s, a) -> JniDispatchResult.handled(true));
        r.onBooleanMethod(NAME, "android/os/PowerManager->isScreenOn()Z", (vm, o, s, a) -> JniDispatchResult.handled(true));
        r.onIntMethod(NAME, "android/media/AudioManager->getStreamVolume(I)I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().effectiveStreamVolume()));
        r.onIntMethod(NAME, "android/media/AudioManager->getStreamMaxVolume(I)I", (vm, o, s, a) -> JniDispatchResult.handled(ctx.profile().effectiveStreamMaxVolume()));
        r.onStaticObjectField(NAME, "android/content/Context->CAMERA_SERVICE:Ljava/lang/String;",
                (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, "camera")));
        r.onObjectMethod(NAME, "android/hardware/camera2/CameraManager->getCameraIdList()[Ljava/lang/String;", (vm, o, s, a) -> {
            int count = resolveCameraCount(ctx.profile());
            DvmObject<?>[] ids = new DvmObject<?>[count];
            for (int i = 0; i < count; i++) {
                ids[i] = new StringObject((VM) vm, String.valueOf(i));
            }
            return JniDispatchResult.handled(new ArrayObject(ids));
        });
        r.onObjectMethod(NAME, "android/hardware/camera2/CameraManager->getCameraCharacteristics(Ljava/lang/String;)Landroid/hardware/camera2/CameraCharacteristics;", (vm, o, s, a) -> {
            DvmObject<?> idObj = a != null ? a.getObjectArg(0) : null;
            String camId = idObj == null ? "0" : String.valueOf(idObj.getValue());
            return JniDispatchResult.handled(vm.resolveClass("android/hardware/camera2/CameraCharacteristics").newObject(camId));
        });
        registerExtendedCamera(r, ctx);
        registerMediaDrmAndKeystore(r, ctx);
    }

    private static void registerNetworkCallbacksAndCapabilities(ModularJniRouter r, JniMockContext ctx) {
        Map<String, Integer> ncInts = Map.of(
                "TRANSPORT_CELLULAR", 0,
                "TRANSPORT_WIFI", 1,
                "TRANSPORT_VPN", 4,
                "NET_CAPABILITY_INTERNET", 12,
                "NET_CAPABILITY_NOT_VPN", 15,
                "NET_CAPABILITY_VALIDATED", 16
        );
        for (Map.Entry<String, Integer> nc : ncInts.entrySet()) {
            r.onStaticIntField(NAME, "android/net/NetworkCapabilities->" + nc.getKey() + ":I",
                    (vm, c, s) -> JniDispatchResult.handled(nc.getValue()));
        }
        r.onNewObject(NAME, "android/net/NetworkRequest$Builder-><init>()V",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/net/NetworkRequest$Builder").newObject("nrb")));
        r.onObjectMethodMatching(NAME, sig -> sig.startsWith("android/net/NetworkRequest$Builder->")
                        && sig.endsWith(")Landroid/net/NetworkRequest$Builder;"),
                (vm, o, s, a) -> JniDispatchResult.handled(o));
        r.onObjectMethod(NAME, "android/net/NetworkRequest$Builder->build()Landroid/net/NetworkRequest;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/net/NetworkRequest").newObject("nr")));
        r.onObjectMethod(NAME, "android/net/ConnectivityManager->getActiveNetwork()Landroid/net/Network;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/net/Network").newObject("net0")));
        r.onObjectMethod(NAME, "android/net/ConnectivityManager->getAllNetworks()[Landroid/net/Network;",
                (vm, o, s, a) -> JniDispatchResult.handled(new ArrayObject(vm.resolveClass("android/net/Network").newObject("net0"))));
        r.onObjectMethod(NAME, "android/net/ConnectivityManager->getNetworkCapabilities(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
                (vm, o, s, a) -> JniDispatchResult.handled(vm.resolveClass("android/net/NetworkCapabilities").newObject(ctx.profile())));
        r.onBooleanMethod(NAME, "android/net/NetworkCapabilities->hasTransport(I)Z", (vm, o, s, a) -> {
            int tr = a != null ? a.getIntArg(0)
                    : (o != null && o.getValue() instanceof Integer iv ? iv : -1);
            boolean cell = ctx.profile().isCellularActive();
            return JniDispatchResult.handled((cell && tr == 0) || (!cell && tr == 1));
        });
        r.onBooleanMethod(NAME, "android/net/NetworkCapabilities->hasCapability(I)Z", (vm, o, s, a) -> {
            int cap = a != null ? a.getIntArg(0) : -1;
            return JniDispatchResult.handled(cap == 12 || cap == 15 || cap == 16);
        });
        r.onVoidMethodMatching(NAME, sig -> sig.startsWith("android/net/ConnectivityManager->") && sig.endsWith(")V"),
                (vm, c, s, a) -> JniDispatchResult.handled(null));
    }

    private static void registerExtendedCamera(ModularJniRouter r, JniMockContext ctx) {
        for (String camKey : new String[] {
                "LENS_FACING",
                "REQUEST_AVAILABLE_CAPABILITIES",
                "REQUEST_MAX_NUM_OUTPUT_PROC",
                "INFO_SUPPORTED_HARDWARE_LEVEL",
                "SENSOR_INFO_SENSITIVITY_RANGE",
                "SENSOR_INFO_EXPOSURE_TIME_RANGE",
                "SENSOR_INFO_PHYSICAL_SIZE",
                "SENSOR_INFO_PIXEL_ARRAY_SIZE",
                "SENSOR_INFO_ACTIVE_ARRAY_SIZE",
                "SENSOR_ORIENTATION",
                "FLASH_INFO_AVAILABLE",
                "LENS_INFO_AVAILABLE_FOCAL_LENGTHS",
                "LENS_INFO_AVAILABLE_APERTURES",
                "CONTROL_AF_AVAILABLE_MODES",
                "CONTROL_AE_AVAILABLE_MODES",
                "CONTROL_AWB_AVAILABLE_MODES",
                "STATISTICS_INFO_MAX_FACE_COUNT",
                "SCALER_STREAM_CONFIGURATION_MAP",
                "SCALER_AVAILABLE_MAX_DIGITAL_ZOOM"
        }) {
            r.onStaticObjectField(NAME, "android/hardware/camera2/CameraCharacteristics->" + camKey + ":Landroid/hardware/camera2/CameraCharacteristics$Key;",
                    (vm, c, s) -> JniDispatchResult.handled(vm.resolveClass("android/hardware/camera2/CameraCharacteristics$Key").newObject(camKey)));
        }
        r.onObjectMethod(NAME, "android/hardware/camera2/CameraCharacteristics->get(Landroid/hardware/camera2/CameraCharacteristics$Key;)Ljava/lang/Object;", (vm, o, s, a) -> {
            DvmObject<?> keyObj = a != null ? a.getObjectArg(0) : null;
            String key = keyObj == null ? "" : String.valueOf(keyObj.getValue());
            String camId = o != null && o.getValue() != null ? String.valueOf(o.getValue()) : "0";
            return switch (key) {
                case "LENS_FACING" -> JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, "1".equals(camId) ? 0 : 1));
                case "REQUEST_AVAILABLE_CAPABILITIES" -> JniDispatchResult.handled(new IntArray((VM) vm, new int[] { 0 }));
                case "REQUEST_MAX_NUM_OUTPUT_PROC" -> JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, 3));
                case "INFO_SUPPORTED_HARDWARE_LEVEL" -> JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, 1));
                case "FLASH_INFO_AVAILABLE" -> JniDispatchResult.handled(DvmBoolean.valueOf((VM) vm, !"1".equals(camId)));
                case "SENSOR_ORIENTATION" -> JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, "1".equals(camId) ? 270 : 90));
                case "SENSOR_INFO_SENSITIVITY_RANGE" -> JniDispatchResult.handled(vm.resolveClass("android/util/Range").newObject(new int[] { 50, "1".equals(camId) ? 3200 : 6400 }));
                case "SENSOR_INFO_EXPOSURE_TIME_RANGE" -> JniDispatchResult.handled(vm.resolveClass("android/util/Range").newObject(new long[] { 100_000L, 1_000_000_000L }));
                case "SENSOR_INFO_PHYSICAL_SIZE" -> {
                    DeviceProfileConfig p = ctx.profile();
                    float w = "1".equals(camId) ? 4.4f : 5.2f + (Math.abs((p.model == null ? "" : p.model).hashCode()) % 12) * 0.1f;
                    yield JniDispatchResult.handled(vm.resolveClass("android/util/SizeF").newObject(new float[] { w, w * 0.75f }));
                }
                case "SENSOR_INFO_PIXEL_ARRAY_SIZE" -> {
                    int[] rear = resolveRearCameraArray(ctx.profile());
                    int[] dims = "1".equals(camId) ? new int[] { 3264, 2448 } : rear;
                    yield JniDispatchResult.handled(vm.resolveClass("android/util/Size").newObject(dims));
                }
                case "LENS_INFO_AVAILABLE_FOCAL_LENGTHS" -> {
                    DeviceProfileConfig p = ctx.profile();
                    float fl = "1".equals(camId) ? 3.2f : 4.5f + (Math.abs((p.board == null ? "" : p.board).hashCode()) % 8) * 0.1f;
                    yield JniDispatchResult.handled(new FloatArray((VM) vm, new float[] { fl }));
                }
                case "LENS_INFO_AVAILABLE_APERTURES" -> JniDispatchResult.handled(new FloatArray((VM) vm, new float[] { "1".equals(camId) ? 2.2f : 1.8f }));
                case "CONTROL_AF_AVAILABLE_MODES" -> JniDispatchResult.handled(new IntArray((VM) vm, new int[] { 0, 1, 3, 4 }));
                case "CONTROL_AE_AVAILABLE_MODES" -> JniDispatchResult.handled(new IntArray((VM) vm, new int[] { 0, 1, 2, 3 }));
                case "CONTROL_AWB_AVAILABLE_MODES" -> JniDispatchResult.handled(new IntArray((VM) vm, new int[] { 0, 1 }));
                case "STATISTICS_INFO_MAX_FACE_COUNT" -> JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, 10));
                case "SCALER_STREAM_CONFIGURATION_MAP" -> JniDispatchResult.handled(vm.resolveClass("android/hardware/camera2/params/StreamConfigurationMap").newObject("map"));
                default -> JniDispatchResult.handled(null);
            };
        });
        Map<String, Integer> camMetaInts = Map.ofEntries(
                Map.entry("INFO_SUPPORTED_HARDWARE_LEVEL_LIMITED", 0),
                Map.entry("INFO_SUPPORTED_HARDWARE_LEVEL_FULL", 1),
                Map.entry("INFO_SUPPORTED_HARDWARE_LEVEL_LEGACY", 2),
                Map.entry("INFO_SUPPORTED_HARDWARE_LEVEL_3", 3),
                Map.entry("INFO_SUPPORTED_HARDWARE_LEVEL_EXTERNAL", 4),
                Map.entry("LENS_FACING_FRONT", 0),
                Map.entry("LENS_FACING_BACK", 1),
                Map.entry("LENS_FACING_EXTERNAL", 2),
                Map.entry("REQUEST_AVAILABLE_CAPABILITIES_BACKWARD_COMPATIBLE", 0),
                Map.entry("REQUEST_AVAILABLE_CAPABILITIES_MANUAL_SENSOR", 1),
                Map.entry("REQUEST_AVAILABLE_CAPABILITIES_MANUAL_POST_PROCESSING", 2),
                Map.entry("REQUEST_AVAILABLE_CAPABILITIES_RAW", 3)
        );
        for (Map.Entry<String, Integer> ce : camMetaInts.entrySet()) {
            r.onStaticIntField(NAME, "android/hardware/camera2/CameraMetadata->" + ce.getKey() + ":I",
                    (vm, c, s) -> JniDispatchResult.handled(ce.getValue()));
            r.onStaticIntField(NAME, "android/hardware/camera2/CameraCharacteristics->" + ce.getKey() + ":I",
                    (vm, c, s) -> JniDispatchResult.handled(ce.getValue()));
        }
        r.onStaticIntField(NAME, "android/graphics/ImageFormat->JPEG:I", (vm, c, s) -> JniDispatchResult.handled(256));
        r.onStaticIntField(NAME, "android/graphics/ImageFormat->YUV_420_888:I", (vm, c, s) -> JniDispatchResult.handled(35));
        r.onObjectMethod(NAME, "android/hardware/camera2/params/StreamConfigurationMap->getOutputSizes(I)[Landroid/util/Size;", (vm, o, s, a) -> {
            int[] maxDims = resolveRearCameraArray(ctx.profile());
            DvmClass szCls = vm.resolveClass("android/util/Size");
            return JniDispatchResult.handled(new ArrayObject(
                    szCls.newObject(maxDims),
                    szCls.newObject(new int[] { 1920, 1080 }),
                    szCls.newObject(new int[] { 1280, 720 })));
        });
        r.onObjectMethod(NAME, "android/hardware/camera2/params/StreamConfigurationMap->getOutputSizes(Ljava/lang/Class;)[Landroid/util/Size;", (vm, o, s, a) -> {
            int[] maxDims = resolveRearCameraArray(ctx.profile());
            DvmClass szCls = vm.resolveClass("android/util/Size");
            return JniDispatchResult.handled(new ArrayObject(
                    szCls.newObject(maxDims),
                    szCls.newObject(new int[] { 1920, 1080 })));
        });
        r.onObjectMethod(NAME, "android/util/Range->getLower()Ljava/lang/Comparable;", (vm, o, s, a) -> {
            Object v = o == null ? null : o.getValue();
            if (v instanceof int[] ia) return JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, ia[0]));
            if (v instanceof long[] la) return JniDispatchResult.handled(DvmLong.valueOf((VM) vm, la[0]));
            return JniDispatchResult.handled(null);
        });
        r.onObjectMethod(NAME, "android/util/Range->getUpper()Ljava/lang/Comparable;", (vm, o, s, a) -> {
            Object v = o == null ? null : o.getValue();
            if (v instanceof int[] ia) return JniDispatchResult.handled(DvmInteger.valueOf((VM) vm, ia[1]));
            if (v instanceof long[] la) return JniDispatchResult.handled(DvmLong.valueOf((VM) vm, la[1]));
            return JniDispatchResult.handled(null);
        });
        r.onIntMethod(NAME, "android/util/Size->getWidth()I",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof int[] ia ? ia[0] : 0));
        r.onIntMethod(NAME, "android/util/Size->getHeight()I",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof int[] ia ? ia[1] : 0));
        r.onFloatMethod(NAME, "android/util/SizeF->getWidth()F",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof float[] fa ? fa[0] : 0.0f));
        r.onFloatMethod(NAME, "android/util/SizeF->getHeight()F",
                (vm, o, s, a) -> JniDispatchResult.handled(o != null && o.getValue() instanceof float[] fa ? fa[1] : 0.0f));
    }

    private static int resolveCameraCount(DeviceProfileConfig p) {
        String b = p != null && p.board != null ? p.board.toLowerCase(java.util.Locale.ROOT) : "";
        return switch (b) {
            case "sun", "pineapple", "kalama", "erd9945", "s5e9945", "mt6989", "mt6991", "zumapro", "zuma" -> 4;
            case "cliffs", "volcano", "taro", "cape", "sm7475", "crow", "mt6897", "mt6895", "mt6985", "mt6983", "erd8845", "s5e8845", "erd8835", "s5e8835", "gs201" -> 3;
            default -> 2;
        };
    }

    private static int[] resolveRearCameraArray(DeviceProfileConfig p) {
        int tier = resolveCameraCount(p);
        String m = p != null && p.model != null ? p.model : "";
        if (tier >= 4) {
            if (m.contains("S92") || m.contains("S93") || m.contains("Ultra")) return new int[] { 4080, 3060 };
            if (m.contains("Pixel")) return new int[] { 4080, 3072 };
            return new int[] { 4624, 3468 };
        }
        if (tier == 3) {
            return new int[] { 4000, 3000 };
        }
        return new int[] { 3264, 2448 };
    }

    private static void registerMediaDrmAndKeystore(ModularJniRouter r, JniMockContext ctx) {
        r.onNewObject(NAME, "android/media/MediaDrm-><init>(Ljava/util/UUID;)V", (vm, c, s, a) -> {
            DvmObject<?> uObj = a != null ? a.getObjectArg(0) : null;
            return JniDispatchResult.handled(vm.resolveClass("android/media/MediaDrm").newObject(uObj == null ? null : uObj.getValue()));
        });
        for (String[] mp : new String[][] {
                { "PROPERTY_DEVICE_UNIQUE_ID", "deviceUniqueId" },
                { "PROPERTY_VENDOR", "vendor" },
                { "PROPERTY_VERSION", "version" },
                { "PROPERTY_DESCRIPTION", "description" },
                { "PROPERTY_ALGORITHMS", "algorithms" }
        }) {
            r.onStaticObjectField(NAME, "android/media/MediaDrm->" + mp[0] + ":Ljava/lang/String;",
                    (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, mp[1])));
        }
        r.onStaticBooleanMethod(NAME, "android/media/MediaDrm->isCryptoSchemeSupported(Ljava/util/UUID;)Z", (vm, c, s, a) -> {
            DvmObject<?> uObj = a != null ? a.getObjectArg(0) : null;
            String uuidStr = uObj != null && uObj.getValue() != null ? String.valueOf(uObj.getValue()).toLowerCase(java.util.Locale.ROOT) : "";
            return JniDispatchResult.handled(WIDEVINE_UUID.equals(uuidStr) || CLEARKEY_UUID.equals(uuidStr));
        });
        r.onObjectMethod(NAME, "android/media/MediaDrm->getPropertyByteArray(Ljava/lang/String;)[B", (vm, o, s, a) -> {
            String prop = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            byte[] val = new byte[32];
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                val = md.digest((ctx.profile().androidId + ":" + ctx.profile().board + ":" + prop).getBytes(StandardCharsets.UTF_8));
            } catch (Exception ignored) {
            }
            return JniDispatchResult.handled(new ByteArray((VM) vm, val));
        });
        r.onObjectMethod(NAME, "android/media/MediaDrm->getPropertyString(Ljava/lang/String;)Ljava/lang/String;", (vm, o, s, a) -> {
            String prop = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            int sdk = ctx.profile().sdkInt;
            String cdmVer = sdk >= 34 ? "17.0.0" : (sdk == 33 ? "16.0.0" : (sdk >= 31 ? "15.0.0" : "14.0.0"));
            String v = switch (prop) {
                case "vendor" -> "Google";
                case "version" -> cdmVer;
                case "description" -> "Widevine CDM";
                case "algorithms" -> "AES/CBC/NoPadding,HmacSHA256";
                case "securityLevel" -> "L1";
                case "systemId" -> ctx.profile().effectiveMediaDrmSystemId();
                default -> "";
            };
            return JniDispatchResult.handled(new StringObject((VM) vm, v));
        });
        r.onVoidMethodMatching(NAME, sig -> "android/media/MediaDrm->close()V".equals(sig) || "android/media/MediaDrm->release()V".equals(sig),
                (vm, c, s, a) -> JniDispatchResult.handled(null));

        Map<String, String> keyPropStrs = Map.of(
                "KEY_ALGORITHM_EC", "EC",
                "KEY_ALGORITHM_RSA", "RSA",
                "KEY_ALGORITHM_AES", "AES",
                "KEY_ALGORITHM_HMAC_SHA256", "HmacSHA256",
                "DIGEST_SHA256", "SHA-256",
                "DIGEST_SHA512", "SHA-512",
                "DIGEST_SHA1", "SHA-1",
                "DIGEST_NONE", "NONE"
        );
        for (Map.Entry<String, String> kp : keyPropStrs.entrySet()) {
            r.onStaticObjectField(NAME, "android/security/keystore/KeyProperties->" + kp.getKey() + ":Ljava/lang/String;",
                    (vm, c, s) -> JniDispatchResult.handled(new StringObject((VM) vm, kp.getValue())));
        }
        Map<String, Integer> keyPropInts = Map.of(
                "PURPOSE_ENCRYPT", 1,
                "PURPOSE_DECRYPT", 2,
                "PURPOSE_SIGN", 4,
                "PURPOSE_VERIFY", 8
        );
        for (Map.Entry<String, Integer> kp : keyPropInts.entrySet()) {
            r.onStaticIntField(NAME, "android/security/keystore/KeyProperties->" + kp.getKey() + ":I",
                    (vm, c, s) -> JniDispatchResult.handled(kp.getValue()));
        }
        r.onNewObject(NAME, "android/security/keystore/KeyGenParameterSpec$Builder-><init>(Ljava/lang/String;I)V", (vm, c, s, a) -> {
            String alias = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            if (alias != null && !alias.isEmpty()) {
                PENDING_KEYSTORE_ALIAS.set(alias);
            }
            return JniDispatchResult.handled(vm.resolveClass("android/security/keystore/KeyGenParameterSpec$Builder").newObject(alias));
        });
        r.onNewObject(NAME, "java/security/spec/ECGenParameterSpec-><init>(Ljava/lang/String;)V", (vm, c, s, a) -> {
            String curve = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "secp256r1";
            return JniDispatchResult.handled(vm.resolveClass("java/security/spec/ECGenParameterSpec").newObject(curve));
        });
        r.onObjectMethodMatching(NAME, sig -> sig.startsWith("android/security/keystore/KeyGenParameterSpec$Builder->set")
                        && sig.endsWith(")Landroid/security/keystore/KeyGenParameterSpec$Builder;"),
                (vm, o, s, a) -> JniDispatchResult.handled(o));
        r.onObjectMethod(NAME, "android/security/keystore/KeyGenParameterSpec$Builder->build()Landroid/security/keystore/KeyGenParameterSpec;", (vm, o, s, a) -> {
            String alias = o != null && o.getValue() instanceof String str ? str : "";
            if (!alias.isEmpty()) {
                PENDING_KEYSTORE_ALIAS.set(alias);
            }
            return JniDispatchResult.handled(vm.resolveClass("android/security/keystore/KeyGenParameterSpec").newObject(alias));
        });
        r.onStaticObjectMethod(NAME, "java/security/KeyStore->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/security/KeyStore").newObject("AndroidKeyStore")));
        r.onVoidMethodMatching(NAME, sig -> sig.startsWith("java/security/KeyStore->") && sig.endsWith(")V"),
                (vm, c, s, a) -> JniDispatchResult.handled(null));
        r.onBooleanMethod(NAME, "java/security/KeyStore->containsAlias(Ljava/lang/String;)Z", (vm, o, s, a) -> {
            String alias = a != null && a.getObjectArg(0) instanceof StringObject so ? so.getValue() : "";
            Set<String> aliases = KEYSTORE_ALIASES_BY_DEVICE.get(deviceEcCacheKey(ctx.profile()));
            return JniDispatchResult.handled(aliases != null && aliases.contains(alias));
        });
        r.onObjectMethod(NAME, "java/security/KeyStore->getCertificateChain(Ljava/lang/String;)[Ljava/security/cert/Certificate;", (vm, o, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            KeyPair kp = getOrCreateEcKeyPairForDevice(p);
            byte[] leafDer = buildX509CertificateDer(p, kp);
            byte[] caDer = buildIntermediateCaDer(p);
            DvmClass x509Cls = vm.resolveClass("java/security/cert/X509Certificate");
            return JniDispatchResult.handled(new ArrayObject(x509Cls.newObject(leafDer), x509Cls.newObject(caDer)));
        });
        r.onStaticObjectMethod(NAME, "java/security/KeyPairGenerator->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;",
                (vm, c, s, a) -> JniDispatchResult.handled(vm.resolveClass("java/security/KeyPairGenerator").newObject("kpg")));
        r.onVoidMethodMatching(NAME, sig -> sig.startsWith("java/security/KeyPairGenerator->") && sig.endsWith(")V"),
                (vm, c, s, a) -> JniDispatchResult.handled(null));
        r.onObjectMethod(NAME, "java/security/KeyPairGenerator->generateKeyPair()Ljava/security/KeyPair;", (vm, o, s, a) -> {
            DeviceProfileConfig p = ctx.profile();
            String pending = PENDING_KEYSTORE_ALIAS.get();
            if (pending != null && !pending.isEmpty()) {
                KEYSTORE_ALIASES_BY_DEVICE
                        .computeIfAbsent(deviceEcCacheKey(p), k -> ConcurrentHashMap.newKeySet())
                        .add(pending);
                PENDING_KEYSTORE_ALIAS.remove();
            }
            return JniDispatchResult.handled(vm.resolveClass("java/security/KeyPair").newObject(getOrCreateEcKeyPairForDevice(p)));
        });
        r.onObjectMethod(NAME, "java/security/KeyPair->getPublic()Ljava/security/PublicKey;", (vm, o, s, a) -> {
            KeyPair kp = (o != null && o.getValue() instanceof KeyPair k) ? k : getOrCreateEcKeyPairForDevice(ctx.profile());
            return JniDispatchResult.handled(vm.resolveClass("java/security/PublicKey").newObject(kp.getPublic()));
        });
        r.onObjectMethod(NAME, "java/security/KeyPair->getPrivate()Ljava/security/PrivateKey;", (vm, o, s, a) -> {
            KeyPair kp = (o != null && o.getValue() instanceof KeyPair k) ? k : getOrCreateEcKeyPairForDevice(ctx.profile());
            return JniDispatchResult.handled(vm.resolveClass("java/security/PrivateKey").newObject(kp.getPrivate()));
        });
        r.onObjectMethodMatching(NAME, sig -> "java/security/PublicKey->getEncoded()[B".equals(sig)
                        || "java/security/Key->getEncoded()[B".equals(sig),
                (vm, o, s, a) -> {
                    byte[] enc = (o != null && o.getValue() instanceof java.security.Key k)
                            ? k.getEncoded()
                            : getOrCreateEcKeyPairForDevice(ctx.profile()).getPublic().getEncoded();
                    return JniDispatchResult.handled(new ByteArray((VM) vm, enc));
                });
        r.onObjectMethodMatching(NAME, sig -> "java/security/cert/Certificate->getEncoded()[B".equals(sig)
                        || "java/security/cert/X509Certificate->getEncoded()[B".equals(sig),
                (vm, o, s, a) -> {
                    byte[] certDer = (o != null && o.getValue() instanceof byte[] b)
                            ? b
                            : buildX509CertificateDer(ctx.profile(), getOrCreateEcKeyPairForDevice(ctx.profile()));
                    return JniDispatchResult.handled(new ByteArray((VM) vm, certDer));
                });
    }
}
