package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

public final class DeviceProfileConfig {
    public static final String CERT_MUSICAL_LY_907B_HEX = "308203873082026fa003020102020432c7a2f7300d06092a864886f70d01010b05003074310b30090603550406130238363111300f060355040813085368616e676861693111300f060355040713085368616e6768616931183016060355040a130f6d75736963616c2e6c7920496e632e3110300e060355040b1307616e64726f6964311330110603550403130a6d75736963616c2e6c79301e170d3135303432383034323731375a170d3430303432313034323731375a3074310b30090603550406130238363111300f060355040813085368616e676861693111300f060355040713085368616e6768616931183016060355040a130f6d75736963616c2e6c7920496e632e3110300e060355040b1307616e64726f6964311330110603550403130a6d75736963616c2e6c7930820122300d06092a864886f70d01010105000382010f003082010a0282010100af12e34c0b031e41e6c99ac3b636d4253aa7584ebc9ae4c59244b02979b80969279f32e6e3dfe01a0d7cb6ed4000e8923dd90d7171a337864f6a64c590db204baab97f013fe8c7defe3cab4c16b24cb6959a3cffb9905723c0a1116d002a9cfd721c1e7a16383d47e27ed4387f8dccba6e44d5741da5cb7a295f8c32b52750c3ed5a56f494ff3d667ca3d59c9c3573bf6856677279b84d45d80c53b3a941911abbe9b15cea636abf9ba63e99b2c9ed7afa48fa2f09681fdd559f4792ecf5a26040018efaf7bd411adb0d52e2a5ad8424a776f543583a7e926c6b0337caa4aefa23f9afe52c9933a1fc6e73bc93db8d4e2ab450c2de90648dd19cd7d09c5652bf0203010001a321301f301d0603551d0e0416041422eb1a0c5448d5ffb28177f145dff7ecf6c1fe21300d06092a864886f70d01010b050003820101002f3427639582fa699602cb08659baaf722cc11ce2e29784130f6b46a5a20637eae4f19106a2433aad8433e1f3e26c2904895666f9f4f461c36f37029c251c7060d9c55453ad390375a34bb7855900238590046d7618e02a2cc91bebf9a1fadb9d220bc92c184723c366b6cbffe938bb0ae802f960f87039d1b7c613ba84282845b97fcecad7468decea3d836f7545369193df04d7406c6a02d0bf70dff36476d3d4b578c229296bf8a357049fe7e577993707d2942c4998b2335c0da96894afbd638a17d863c97f7fde2a87845f87b770200df2e8eb720ad3f4fa9fce89ea29e6cfa2fd0d3c4e7eb10f3b4a29a50dbea3bda6ff378c1d14bc009af66db0a16d2";
    public static final String CERT_MICRO_CAO_858B_HEX = "308203563082023ea00302010202044efec96a300d06092a864886f70d0101050500306d310b300906035504061302434e3110300e060355040813074265696a696e673110300e060355040713074265696a696e6731123010060355040a13094279746544616e636531123010060355040b13094279746544616e636531123010060355040313094d6963726f2043616f301e170d3131313233313038333535345a170d3339303531383038333535345a306d310b300906035504061302434e3110300e060355040813074265696a696e673110300e060355040713074265696a696e6731123010060355040a13094279746544616e636531123010060355040b13094279746544616e636531123010060355040313094d6963726f2043616f30820122300d06092a864886f70d01010105000382010f003082010a0282010100a46d108be827bff2c1ac7ad986c463b8cda9f0e7ddc21295af55bd16f7bfabb36fa33b72a8e76f5a59b48b29cb6e34c38d065589636dd120f39346c37b3753830422cc0c84243fdf0e28d3e5970dcd641c70c9e2e3ec66ac14afd351abb59d6885370e16b64bbfb28fbb234dffe25f5cfb6680c84121770cf3a177bc8a28b78b7c86d30a61eb67b9fbfd92e0c8fc5eb8346a238ddfe08522f091c622789932d9debe6910b4b903d02e5f6ded69f5c13a5d1742dac21050dfbb5f4ea615028d7a8642e4a93e075cf8f0e33a4a654af11f4f9a4905d917f0bbb84e63a1a2e90b8997f936e5bf5a75ea6d19d1d93d2677886e59e95c0bb33505363c05e10a389d0b0203010001300d06092a864886f70d010105050003820101008704e53758907db6785bec65c5f51af050873c4b0a5e08f90191b901c59969ce537942dbc9307f8fcc23b1c281a66fe46136890564f89fb16839ac69f836a9ea074eb03da8578330ab50b185bd6916f195a67036060a0bbf2aed06990e72bc4dede895ae5e695371aa4ad26efcd44b65891bda9ce02d9e71548592c2951e2cb62ed4408eec7e828ce573ffba0458341aef25957b2a76403da091322eb845b6a9903fe6aed1434012d483f1c668e2468ce129815e18283baa5e1c4209691b36ffa86506ff6a4b83f24faa744383b75968046c69703d2c5df38bad6920d9122cb1f7c78e8bfe283870359c053115e2ba0a7a03c9656a2f5a2d81f6a6fad5db2cd7";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<Integer> VALID_COLLECT_MODES = Set.of(5, 10, 503, 504, 603);

    private static String validatePrintableToken(String fieldName, String raw) {
        String clean = raw == null ? "" : raw.trim();
        if (clean.length() > 512) {
            throw new IllegalArgumentException(fieldName + " exceeds 512-byte limit");
        }
        for (int i = 0; i < clean.length(); i++) {
            char ch = clean.charAt(i);
            if (ch < 0x20 || ch > 0x7E) {
                throw new IllegalArgumentException(fieldName + " contains invalid control characters");
            }
        }
        return clean;
    }

    public static boolean isValidCollectMode(int mode) {
        return VALID_COLLECT_MODES.contains(mode);
    }

    public String packageName = "com.zhiliaoapp.musically";
    public String appId = "1233";
    public String appName = "musical_ly";
    public String appVersion = ApkVersionSignatureSpec.DEFAULT_APK_VERSION;
    public long versionCode = 2024804020L;
    public int manifestVersionCode = 2024804020;
    public String channel = "googleplay";
    public String sdkVersionStr = "v05.03.05-alpha.2";
    public String apkSigHashMd5 = "194326e82c84a639a52e5c023116f12a";
    public String apkSignatureHex = CERT_MUSICAL_LY_907B_HEX;

    public String androidId = "277e8d0361c88040";
    public String deviceId = "7712260435706414600";
    public String installId = "7712262302921492242";

    public String brand = "Samsung";
    public String manufacturer = "samsung";
    public String model = "SM-S928B";
    public String device = "e3q";
    public String product = "e3qxeea";
    public String hardware = "qcom";
    public String board = "pineapple";
    public String fingerprint = "samsung/e3qxeea/e3q:14/UP1A.231005.007/S928BXXS2AXFE:user/release-keys";
    public String buildId = "UP1A.231005.007";
    public String display = "UP1A.231005.007.S928BXXS2AXFE";
    public String buildHost = "SWDD6215";
    public String buildUser = "dpi";
    public String buildTags = "release-keys";
    public String buildType = "user";
    public String osRelease = "14";
    public int sdkInt = 34;
    public String securityPatch = "2024-07-01";
    public String hostAbi = "arm64-v8a";
    public String cpuArch = "aarch64";
    public String cpuHardware = "Qualcomm Technologies, Inc SM8650";
    public int cpuCores = 8;
    public String kernelVersion = "6.1.57-android14-11-g8d713f9e-ab11428910";

    public String simOperator = "334020";
    public String networkOperatorName = "Telcel";
    public String simCountryIso = "mx";
    public int phoneType = 1;
    public int networkType = 20;
    public String imei = "350468881234560";

    public int widthPixels = 1080;
    public int heightPixels = 2340;
    public int densityDpi = 450;
    public float density = 2.8125f;
    public float xdpi = 450.0f;
    public float ydpi = 450.0f;
    public long firstInstallTimeMs = 0L;
    public long lastUpdateTimeMs = 0L;
    public String secDeviceToken = "";
    public String dynSeed = "";
    public long signSeq = 0L;
    public int launchCount = 0;
    public int collectMode = 504;
    public String incremental = "";
    public long buildDateUtc = 0L;
    public long ramTotalKb = 0L;
    public long coldStartSec = 0L;
    public long uptimeSec = 0L;
    public long requestTimestampMs = 0L;
    public String msSettingsAndroid = "";
    public String tzName = "";
    public int tzOffsetSec = Integer.MIN_VALUE;
    public String language = "";
    public String macAddress = "";
    public String widevineSystemId = "";
    public String hardwareSerial = "";
    public long storageTotalBytes = 0L;
    public String glVendor = "";
    public String glRenderer = "";
    public String glVersion = "";
    public String selinuxMode = "Enforcing";
    public float refreshRate = 0.0f;
    public java.util.List<String> sensorInventory = new java.util.ArrayList<>();
    public java.util.List<com.ide.tiktok.metasec.jni.SensorPhysicsProfile.SensorDescriptor> sensors = new java.util.ArrayList<>();
    public java.util.List<com.ide.tiktok.metasec.jni.SensorPhysicsProfile.SensorSample> sensorSamples = new java.util.ArrayList<>();
    public int batteryCapacity = -1;
    public int batteryTempTenthsC = -1;
    public int batteryVoltageMv = -1;
    public int batteryCurrentUa = 0;
    public String batteryStatus = "Discharging";
    public int batteryUsbOnline = 0;
    public int batteryAcOnline = 0;
    public long storageAvailBytes = 0L;
    public int wifiRssi = 0;
    public java.util.List<Map<String, Object>> thermalZones = new java.util.ArrayList<>();
    public java.util.List<String> inputDevices = new java.util.ArrayList<>();
    public java.util.List<Map<String, Object>> cpuPolicies = new java.util.ArrayList<>();
    public java.util.List<String> dnsServers = new java.util.ArrayList<>();
    public Map<String, String> processEnviron = new LinkedHashMap<>();
    public boolean offlineSessionFixture4842 = false;

    public DeviceProfileConfig copy() {
        return fromMap(this.toJsonObject());
    }

    public static DeviceProfileConfig loadDefault() {
        String customPath = System.getProperty("metasec.profile.path",
                System.getenv().getOrDefault("METASEC_PROFILE_PATH", "config/device_profile.json"));
        File f = new File(customPath);
        if (f.isFile()) {
            try {
                String text = Files.readString(f.toPath(), StandardCharsets.UTF_8);
                return fromJson(MAPPER.readTree(text));
            } catch (Exception e) {
                System.out.println("[profile] failed reading " + f.getAbsolutePath() + ": " + e);
            }
        }
        File fAlt = new File("unidbg-signer/config/device_profile.json");
        if (fAlt.isFile()) {
            try {
                String text = Files.readString(fAlt.toPath(), StandardCharsets.UTF_8);
                return fromJson(MAPPER.readTree(text));
            } catch (Exception ignored) {
            }
        }
        try (InputStream in = DeviceProfileConfig.class.getClassLoader().getResourceAsStream("device_profile.json")) {
            if (in != null) {
                String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                return fromJson(MAPPER.readTree(text));
            }
        } catch (Exception ignored) {
        }
        return new DeviceProfileConfig();
    }

    public static DeviceProfileConfig fromJson(JsonNode obj) {
        DeviceProfileConfig cfg = new DeviceProfileConfig();
        if (obj == null || !obj.isObject()) {
            return cfg;
        }
        cfg.applyOverrides(obj);
        return cfg;
    }

    public static DeviceProfileConfig fromMap(Map<String, Object> map) {
        if (map == null) {
            return new DeviceProfileConfig();
        }
        return fromJson(MAPPER.valueToTree(map));
    }

    public void applyOverrides(JsonNode obj) {
        if (obj == null || !obj.isObject()) {
            return;
        }
        String rawPkg = str(obj, "packageName", "package_name", this.packageName);
        if (rawPkg != null && !rawPkg.contains("..") && rawPkg.matches("^[A-Za-z0-9_.]{1,128}$")) {
            this.packageName = rawPkg;
        }
        this.appId = str(obj, "appId", "aid", this.appId);
        this.appName = str(obj, "appName", "app_name", this.appName);
        String prevModel = this.model;
        String prevBrand = this.brand;
        boolean incomingAppVer = obj.has("appVersion") || obj.has("version_name");
        if (EnvV5ProfileMapper.applyCore(this, obj)) {
            incomingAppVer = true;
        }
        this.appVersion = str(obj, "appVersion", "version_name", this.appVersion);
        ApkVersionSignatureSpec.Spec apkSpec = ApkVersionSignatureSpec.forVersion(this.appVersion);
        if (obj.has("versionCode") || obj.has("version_code")) {
            this.versionCode = longVal(obj, obj.has("versionCode") ? "versionCode" : "version_code", this.versionCode);
        } else if (incomingAppVer) {
            this.versionCode = apkSpec.versionCode();
        }
        if (obj.has("manifestVersionCode")) {
            this.manifestVersionCode = intVal(obj, "manifestVersionCode", this.manifestVersionCode);
        } else if (incomingAppVer) {
            this.manifestVersionCode = apkSpec.manifestVersionCode();
        }
        this.channel = str(obj, "channel", "channel", this.channel);
        if (obj.has("sdkVersionStr") || obj.has("sdk_version_str")) {
            this.sdkVersionStr = str(obj, "sdkVersionStr", "sdk_version_str", this.sdkVersionStr);
        } else if (incomingAppVer) {
            this.sdkVersionStr = apkSpec.sdkVersionStr();
        }
        if (obj.has("apkSigHashMd5") || obj.has("sig_hash")) {
            this.apkSigHashMd5 = str(obj, "apkSigHashMd5", "sig_hash", this.apkSigHashMd5);
        } else if (incomingAppVer) {
            this.apkSigHashMd5 = apkSpec.apkSigHashMd5();
        }
        if (obj.has("apkSignatureHex") || obj.has("apk_signature_hex")) {
            this.apkSignatureHex = str(obj, "apkSignatureHex", "apk_signature_hex", this.apkSignatureHex);
        } else if (incomingAppVer) {
            this.apkSignatureHex = apkSpec.apkSignatureHex();
        }

        this.androidId = str(obj, "androidId", "openudid", this.androidId);
        if (obj.has("deviceId") || obj.has("device_id")) {
            String rawDid = textOrNull(obj.get(obj.has("deviceId") ? "deviceId" : "device_id"));
            this.deviceId = validateNoCtlMax(rawDid == null ? "" : rawDid.trim(), 64, "deviceId");
        }
        if (obj.has("installId") || obj.has("iid")) {
            String rawIid = textOrNull(obj.get(obj.has("installId") ? "installId" : "iid"));
            this.installId = validateNoCtlMax(rawIid == null ? "" : rawIid.trim(), 64, "installId");
        }

        this.brand = str(obj, "brand", "device_brand", this.brand);
        this.manufacturer = str(obj, "manufacturer", "device_manufacturer", this.manufacturer);
        this.model = str(obj, "model", "device_model", this.model);
        this.device = str(obj, "device", "device_name", this.device);
        this.product = str(obj, "product", "product_name", this.product);
        this.hardware = str(obj, "hardware", "hardware", this.hardware);
        this.board = str(obj, "board", "soc_board", this.board);
        this.fingerprint = str(obj, "fingerprint", "build_fingerprint", this.fingerprint);
        this.buildId = str(obj, "buildId", "build_id", this.buildId);
        this.display = str(obj, "display", "build_display", this.display);
        this.buildHost = str(obj, "buildHost", "build_host", this.buildHost);
        this.buildUser = str(obj, "buildUser", "build_user", this.buildUser);
        this.buildTags = str(obj, "buildTags", "build_tags", this.buildTags);
        this.buildType = str(obj, "buildType", "build_type", this.buildType);
        this.osRelease = str(obj, "osRelease", "os_version", this.osRelease);
        if (obj.has("sdkInt") || obj.has("os_api")) {
            int rawSdk = intVal(obj, obj.has("sdkInt") ? "sdkInt" : "os_api", 0);
            if (rawSdk > 0) {
                this.sdkInt = Math.max(23, rawSdk);
            }
        }
        this.securityPatch = str(obj, "securityPatch", "security_patch", this.securityPatch);
        this.hostAbi = str(obj, "hostAbi", "host_abi", this.hostAbi);
        this.cpuArch = str(obj, "cpuArch", "cpu_arch", this.cpuArch);
        this.cpuHardware = str(obj, "cpuHardware", "cpu_hardware", this.cpuHardware);
        if (obj.has("cpuCores") || obj.has("cpu_cores")) {
            int rawCores = intVal(obj, obj.has("cpuCores") ? "cpuCores" : "cpu_cores", 0);
            if (rawCores > 0) {
                this.cpuCores = Math.max(4, Math.min(16, rawCores));
            }
        } else if (obj.has("board") || obj.has("soc_board") || obj.has("cpuHardware") || obj.has("cpu_hardware")) {
            this.cpuCores = SocHardwareSpec.resolve(this).cpuCores();
        }
        this.kernelVersion = str(obj, "kernelVersion", "kernel_version", this.kernelVersion);

        this.simOperator = str(obj, "simOperator", "mcc_mnc", this.simOperator);
        this.networkOperatorName = str(obj, "networkOperatorName", "carrier", this.networkOperatorName);
        this.simCountryIso = str(obj, "simCountryIso", "region", this.simCountryIso).toLowerCase();
        if (obj.has("phoneType")) {
            this.phoneType = intVal(obj, "phoneType", this.phoneType);
        }
        if (obj.has("networkType")) {
            this.networkType = intVal(obj, "networkType", this.networkType);
        }
        this.imei = str(obj, "imei", "imei", this.imei);

        if (obj.has("widthPixels")) {
            int rawW = intVal(obj, "widthPixels", 0);
            if (rawW > 0) {
                this.widthPixels = Math.max(320, rawW);
            }
        }
        if (obj.has("heightPixels")) {
            int rawH = intVal(obj, "heightPixels", 0);
            if (rawH > 0) {
                this.heightPixels = Math.max(480, rawH);
            }
        }
        if (obj.has("densityDpi") || obj.has("dpi")) {
            int rawDpi = intVal(obj, obj.has("densityDpi") ? "densityDpi" : "dpi", 0);
            if (rawDpi > 0) {
                this.densityDpi = Math.max(120, Math.min(800, rawDpi));
                this.density = this.densityDpi / 160.0f;
                this.xdpi = (float) this.densityDpi;
                this.ydpi = (float) this.densityDpi;
            }
        }
        if (obj.has("xdpi")) {
            double rx = obj.get("xdpi").asDouble(0.0);
            if (rx >= 96.0 && rx <= 1000.0) {
                this.xdpi = (float) rx;
            }
        }
        if (obj.has("ydpi")) {
            double ry = obj.get("ydpi").asDouble(0.0);
            if (ry >= 96.0 && ry <= 1000.0) {
                this.ydpi = (float) ry;
            }
        }
        if (obj.has("firstInstallTimeMs") || obj.has("first_install_ms") || obj.has("apk_first_install_time")) {
            String k = obj.has("firstInstallTimeMs")
                    ? "firstInstallTimeMs"
                    : (obj.has("first_install_ms") ? "first_install_ms" : "apk_first_install_time");
            this.firstInstallTimeMs = longVal(obj, k, this.firstInstallTimeMs);
        }
        if (obj.has("lastUpdateTimeMs") || obj.has("apk_last_update_time")) {
            this.lastUpdateTimeMs = longVal(
                    obj,
                    obj.has("lastUpdateTimeMs") ? "lastUpdateTimeMs" : "apk_last_update_time",
                    this.lastUpdateTimeMs);
        }
        if (obj.has("secDeviceToken") || obj.has("sec_device_token")) {
            String rawSec = textOrNull(obj.get(obj.has("secDeviceToken") ? "secDeviceToken" : "sec_device_token"));
            this.secDeviceToken = validatePrintableToken("secDeviceToken", rawSec);
        }
        if (obj.has("dynSeed") || obj.has("dyn_seed")) {
            String rawSeed = textOrNull(obj.get(obj.has("dynSeed") ? "dynSeed" : "dyn_seed"));
            this.dynSeed = validatePrintableToken("dynSeed", rawSeed);
        }
        if (obj.has("signSeq") || obj.has("sign_seq")) {
            long rawSeq = longVal(obj, obj.has("signSeq") ? "signSeq" : "sign_seq", this.signSeq);
            this.signSeq = Math.max(0L, rawSeq);
        }
        if (obj.has("collectMode") || obj.has("collect_mode")) {
            String key = obj.has("collectMode") ? "collectMode" : "collect_mode";
            JsonNode cmNode = obj.get(key);
            if (cmNode != null && !cmNode.isNull()) {
                int rawMode = intVal(obj, key, -1);
                if (!VALID_COLLECT_MODES.contains(rawMode)) {
                    throw new IllegalArgumentException("Unsupported MetaSec collectMode: " + cmNode.asText());
                }
                this.collectMode = rawMode;
            }
        }
        if (obj.has("launchCount") || obj.has("launch_count") || obj.has("f15_hdr_cnt")) {
            String lk = obj.has("launchCount")
                    ? "launchCount"
                    : (obj.has("launch_count") ? "launch_count" : "f15_hdr_cnt");
            JsonNode lcNode = obj.get(lk);
            if (lcNode != null && !lcNode.isNull()) {
                int rawLc = intVal(obj, lk, -1);
                if (rawLc < 0 || rawLc > 100_000) {
                    throw new IllegalArgumentException("launchCount must be in [0, 100000]: " + lcNode.asText());
                }
                this.launchCount = rawLc;
            }
        }
        this.incremental = str(obj, "incremental", "build_incremental", this.incremental);
        if (obj.has("buildDateUtc") || obj.has("build_date_utc")) {
            this.buildDateUtc = longVal(
                    obj,
                    obj.has("buildDateUtc") ? "buildDateUtc" : "build_date_utc",
                    this.buildDateUtc);
        }
        if (obj.has("offlineSessionFixture4842") || obj.has("offline_session_fixture_4842")) {
            String key = obj.has("offlineSessionFixture4842")
                    ? "offlineSessionFixture4842"
                    : "offline_session_fixture_4842";
            this.offlineSessionFixture4842 = obj.get(key).asBoolean(this.offlineSessionFixture4842);
        }
        if (obj.has("ramTotalKb") || obj.has("ram_total_kb")) {
            long rawRam = longVal(
                    obj,
                    obj.has("ramTotalKb") ? "ramTotalKb" : "ram_total_kb",
                    this.ramTotalKb);
            if (rawRam > 0L) {
                this.ramTotalKb = rawRam;
            }
        }
        if (obj.has("coldStartSec") || obj.has("cold_start_sec")) {
            long rawCold = longVal(
                    obj,
                    obj.has("coldStartSec") ? "coldStartSec" : "cold_start_sec",
                    this.coldStartSec);
            if (rawCold > 0L) {
                this.coldStartSec = rawCold;
            }
        }
        if (obj.has("uptimeSec") || obj.has("uptime_sec")) {
            long rawUp = longVal(
                    obj,
                    obj.has("uptimeSec") ? "uptimeSec" : "uptime_sec",
                    this.uptimeSec);
            if (rawUp > 0L) {
                this.uptimeSec = rawUp;
            }
        }
        if (obj.has("requestTimestampMs") || obj.has("request_timestamp_ms")) {
            long rawReqTs = longVal(
                    obj,
                    obj.has("requestTimestampMs") ? "requestTimestampMs" : "request_timestamp_ms",
                    this.requestTimestampMs);
            if (rawReqTs > 0L) {
                this.requestTimestampMs = rawReqTs;
            }
        }
        this.msSettingsAndroid = str(obj, "msSettingsAndroid", "ms_settings_android", this.msSettingsAndroid);
        this.tzName = str(obj, "tzName", "tz_name", this.tzName);
        if (obj.has("tzOffsetSec") || obj.has("tz_offset_sec") || obj.has("tz_offset")) {
            String k = obj.has("tzOffsetSec")
                    ? "tzOffsetSec"
                    : (obj.has("tz_offset_sec") ? "tz_offset_sec" : "tz_offset");
            this.tzOffsetSec = intVal(obj, k, this.tzOffsetSec);
        }
        this.language = str(obj, "language", "app_language", this.language);
        this.macAddress = str(obj, "macAddress", "mac_address", this.macAddress);
        this.widevineSystemId = str(obj, "widevineSystemId", "widevine_system_id", this.widevineSystemId);
        this.hardwareSerial = str(obj, "hardwareSerial", "hardware_serial", this.hardwareSerial);
        if (obj.has("storageTotalBytes") || obj.has("storage_total_bytes")) {
            String sk = obj.has("storageTotalBytes") ? "storageTotalBytes" : "storage_total_bytes";
            long rawStorage = longVal(obj, sk, 0L);
            if (rawStorage >= 32_000_000_000L && rawStorage <= 2_000_000_000_000L) {
                this.storageTotalBytes = rawStorage;
            }
        }
        this.glVendor = str(obj, "glVendor", "gl_vendor", this.glVendor);
        this.glRenderer = str(obj, "glRenderer", "gl_renderer", this.glRenderer);
        this.glVersion = str(obj, "glVersion", "gl_version", this.glVersion);
        this.selinuxMode = str(obj, "selinux", "selinuxMode", this.selinuxMode);
        if (obj.has("refreshRate") || obj.has("refresh_rate")) {
            String rk = obj.has("refreshRate") ? "refreshRate" : "refresh_rate";
            double rawRr = obj.get(rk).asDouble(0.0);
            if (rawRr >= 60.0 && rawRr <= 165.0) {
                this.refreshRate = (float) rawRr;
            }
        }
        JsonNode sNode = obj.has("sensorInventory") ? obj.get("sensorInventory") : obj.get("sensor_inventory");
        if (sNode != null && sNode.isArray()) {
            java.util.List<String> parsed = new java.util.ArrayList<>();
            for (JsonNode entry : sNode) {
                if (parsed.size() >= 32) {
                    break;
                }
                String clean = entry != null && !entry.isNull() ? entry.asText("").trim() : "";
                if (!clean.isEmpty()) {
                    parsed.add(validateNoCtlMax(clean, 128, "sensorInventory"));
                }
            }
            if (!parsed.isEmpty()) {
                this.sensorInventory = parsed;
            }
        }
        harmonizeVendorDefaultsIfChanged(obj, prevBrand, prevModel);
        applyDnsAndEnvironOverrides(obj);
        EnvV5ProfileMapper.applyTelemetry(this, obj);
    }

    private void applyDnsAndEnvironOverrides(JsonNode obj) {
        JsonNode dnsNode = obj.has("dnsServers") ? obj.get("dnsServers") : obj.get("dns_servers");
        if (dnsNode != null && dnsNode.isArray()) {
            java.util.List<String> parsed = new java.util.ArrayList<>();
            for (JsonNode entry : dnsNode) {
                if (parsed.size() >= 8) {
                    break;
                }
                String clean = entry != null && !entry.isNull() ? entry.asText("").trim() : "";
                if (!clean.isEmpty()) {
                    parsed.add(validateNoCtlMax(clean, 64, "dnsServers"));
                }
            }
            if (!parsed.isEmpty()) {
                this.dnsServers = parsed;
            }
        }
        JsonNode envNode = obj.has("processEnviron") ? obj.get("processEnviron") : obj.get("environ");
        if (envNode != null && envNode.isObject()) {
            Map<String, String> parsed = new LinkedHashMap<>();
            var fields = envNode.fields();
            while (fields.hasNext() && parsed.size() < 48) {
                var e = fields.next();
                String k = e.getKey() == null ? "" : e.getKey().trim();
                String v = e.getValue() == null || e.getValue().isNull() ? "" : e.getValue().asText("");
                if (!k.isEmpty() && !k.contains("=") && k.matches("^[A-Za-z_][A-Za-z0-9_]{0,63}$")) {
                    parsed.put(k, validateNoCtlMax(v, 4096, "processEnviron"));
                }
            }
            if (!parsed.isEmpty()) {
                this.processEnviron = parsed;
            }
        }
    }

    public java.util.List<String> effectiveDnsServers() {
        if (this.dnsServers != null && !this.dnsServers.isEmpty()) {
            java.util.List<String> out = new java.util.ArrayList<>();
            for (String s : this.dnsServers) {
                if (s != null && !s.isBlank()) {
                    out.add(s.trim());
                }
            }
            if (!out.isEmpty()) {
                return out;
            }
        }
        return java.util.List.of("8.8.8.8", "1.1.1.1");
    }

    public String effectiveDnsServer(int index) {
        java.util.List<String> list = effectiveDnsServers();
        return (index >= 0 && index < list.size()) ? list.get(index) : "";
    }

    public Map<String, String> effectiveProcessEnviron() {
        String bootCp = "/apex/com.android.art/javalib/core-oj.jar:"
                + "/apex/com.android.art/javalib/core-libart.jar:"
                + "/system/framework/framework.jar";
        Map<String, String> env = new LinkedHashMap<>();
        env.put("ANDROID_ROOT", "/system");
        env.put("ANDROID_DATA", "/data");
        env.put("ANDROID_STORAGE", "/storage");
        env.put("EXTERNAL_STORAGE", "/sdcard");
        env.put("ANDROID_ART_ROOT", "/apex/com.android.art");
        env.put("ANDROID_I18N_ROOT", "/apex/com.android.i18n");
        env.put("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata");
        env.put("BOOTCLASSPATH", bootCp);
        env.put("DEX2OATBOOTCLASSPATH", bootCp);
        env.put("LD_LIBRARY_PATH", androidNativeLibDir() + ":/system/lib64:/vendor/lib64");
        env.put("TMPDIR", androidCacheDir());
        env.put("HOME", androidDataDir());
        if (this.processEnviron != null) {
            for (Map.Entry<String, String> e : this.processEnviron.entrySet()) {
                if (e.getKey() != null && !e.getKey().isBlank() && e.getValue() != null) {
                    env.put(e.getKey().trim(), e.getValue());
                }
            }
        }
        return env;
    }

    public String[] effectiveProcessEnvArray() {
        Map<String, String> env = effectiveProcessEnviron();
        String[] out = new String[env.size()];
        int i = 0;
        for (Map.Entry<String, String> e : env.entrySet()) {
            out[i++] = e.getKey() + "=" + e.getValue();
        }
        return out;
    }

    private void harmonizeVendorDefaultsIfChanged(JsonNode obj, String prevBrand, String prevModel) {
        boolean switchedVendor = (this.brand != null && !this.brand.equalsIgnoreCase(prevBrand))
                || (this.model != null && !this.model.equalsIgnoreCase(prevModel));
        if (!switchedVendor || "SM-S928B".equalsIgnoreCase(this.model)) {
            return;
        }
        if (!hasAnyKey(obj, "buildId", "build_id")) {
            String osPrefix = "13".equals(this.osRelease) ? "TQ3A" : ("15".equals(this.osRelease) ? "AP3A" : "UKQ1");
            this.buildId = osPrefix + "." + (230804 + (stableSeed("bid") % 9000)) + ".001";
        }
        if (!hasAnyKey(obj, "display", "build_display")) {
            this.display = this.buildId + ".V" + (100000 + (stableSeed("disp") % 899999));
        }
        if (!hasAnyKey(obj, "buildHost", "build_host")) {
            this.buildHost = "build-" + shortStableTag(this.brand, 6);
        }
        if (!hasAnyKey(obj, "buildUser", "build_user")) {
            this.buildUser = "builder";
        }
        if (!hasAnyKey(obj, "fingerprint", "build_fingerprint")
                && !hasNestedProp(obj, "ro.build.fingerprint")) {
            String bLow = (this.brand == null ? "android" : this.brand).toLowerCase(java.util.Locale.ROOT);
            String pLow = (this.product == null || this.product.isEmpty()) ? this.model : this.product;
            String dLow = (this.device == null || this.device.isEmpty()) ? this.model : this.device;
            this.fingerprint = bLow + "/" + pLow + "/" + dLow + ":" + this.osRelease
                    + "/" + this.buildId + "/" + effectiveIncremental() + ":" + this.buildType + "/" + this.buildTags;
        }
        if (!hasAnyKey(obj, "cpuHardware", "cpu_hardware")
                && !hasNestedProp(obj, "ro.soc.model")) {
            String bd = this.board == null ? "" : this.board.toLowerCase(java.util.Locale.ROOT);
            if (bd.startsWith("mt")) {
                this.cpuHardware = bd.toUpperCase(java.util.Locale.ROOT);
            } else if ("taro".equals(bd) || "marble".equals(bd)) {
                this.cpuHardware = "Qualcomm Technologies, Inc SM7475";
            } else {
                this.cpuHardware = "Qualcomm Technologies, Inc " + (bd.isEmpty() ? "QCOM" : bd.toUpperCase(java.util.Locale.ROOT));
            }
        }
        if (!hasAnyKey(obj, "imei")) {
            this.imei = "86" + String.format(java.util.Locale.ROOT, "%013d", stableSeed("imei") % 10_000_000_000_000L);
        }
        if (!hasAnyKey(obj, "simOperator", "mcc_mnc")
                && !hasAnyKey(obj, "simCountryIso", "region")
                && !hasNestedProp(obj, "gsm.sim.operator.numeric", "gsm.operator.numeric",
                        "gsm.sim.operator.iso-country", "gsm.operator.iso-country")) {
            this.simOperator = "310260";
            this.networkOperatorName = "T-Mobile";
            this.simCountryIso = "us";
        }
    }

    private static boolean hasNestedProp(JsonNode obj, String... propKeys) {
        JsonNode props = obj.get("properties");
        if (props == null || !props.isObject()) {
            return false;
        }
        for (String k : propKeys) {
            JsonNode n = props.get(k);
            if (n != null && !n.isNull() && !n.asText("").trim().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnyKey(JsonNode obj, String... keys) {
        for (String k : keys) {
            JsonNode n = obj.get(k);
            if (n != null && !n.isNull() && !n.asText("").isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static String textOrNull(JsonNode n) {
        if (n == null || n.isNull()) {
            return null;
        }
        return n.asText();
    }

    private static int intVal(JsonNode obj, String key, int fallback) {
        JsonNode n = obj.get(key);
        if (n == null || n.isNull()) {
            return fallback;
        }
        return n.asInt(fallback);
    }

    private static long longVal(JsonNode obj, String key, long fallback) {
        JsonNode n = obj.get(key);
        if (n == null || n.isNull()) {
            return fallback;
        }
        return n.asLong(fallback);
    }

    private static String validateNoCtlMax(String val, int maxLen, String label) {
        if (val.length() > maxLen) {
            throw new IllegalArgumentException(label + " exceeds " + maxLen + "-byte limit");
        }
        for (int i = 0; i < val.length(); i++) {
            char ch = val.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new IllegalArgumentException(label + " contains invalid control characters");
            }
        }
        return val;
    }

    private static String str(JsonNode obj, String key1, String key2, String fallback) {
        int maxLen = "apkSignatureHex".equals(key1) ? 4096 : 512;
        String v = textOrNull(obj.get(key1));
        if (v != null && !v.isEmpty()) {
            return validateNoCtlMax(v, maxLen, key1);
        }
        v = textOrNull(obj.get(key2));
        if (v != null && !v.isEmpty()) {
            return validateNoCtlMax(v, maxLen, key2);
        }
        return fallback;
    }

    public byte[] apkSignatureBytes() {
        String hex = this.apkSignatureHex == null ? "" : this.apkSignatureHex.trim();
        if (hex.isEmpty() || (hex.length() & 1) != 0) {
            return new byte[]{0x30, (byte) 0x82, 0x01, 0x0a};
        }
        byte[] out = new byte[hex.length() / 2];
        try {
            for (int i = 0; i < out.length; i++) {
                out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        } catch (NumberFormatException ignored) {
            return new byte[]{0x30, (byte) 0x82, 0x01, 0x0a};
        }
    }

    public String resolutionString() {
        return this.widthPixels + "x" + this.heightPixels;
    }

    public String dalvikHttpAgent() {
        return "Dalvik/2.1.0 (Linux; U; Android " + this.osRelease + "; " + this.model + " Build/" + this.buildId + ")";
    }

    private long stableSeed(String extra) {
        String raw = (this.androidId == null ? "" : this.androidId) + "|" + (this.deviceId == null ? "" : this.deviceId) + "|" + extra;
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < raw.length(); i++) {
            h ^= raw.charAt(i);
            h *= 0x100000001b3L;
        }
        return h & Long.MAX_VALUE;
    }

    private String shortStableTag(String source, int maxLen) {
        String s = (source == null || source.isEmpty()) ? "a1b2c3d4" : source;
        long h = stableSeed(s);
        String enc = Long.toUnsignedString(h, 36) + Long.toUnsignedString(h ^ 0x517cc1b727220a95L, 36);
        return enc.substring(0, Math.min(maxLen, enc.length()));
    }

    public String androidApkDir() {
        return "/data/app/~~" + shortStableTag(this.androidId, 14) + "==" + "/" + this.packageName + "-" + shortStableTag(this.deviceId, 14) + "==";
    }

    public String androidBaseApkPath() {
        return androidApkDir() + "/base.apk";
    }

    public String androidNativeLibDir() {
        return androidApkDir() + "/lib/arm64";
    }

    public String androidDataDir() {
        return "/data/user/0/" + this.packageName;
    }

    public String androidFilesDir() {
        return androidDataDir() + "/files";
    }

    public String androidCacheDir() {
        return androidDataDir() + "/cache";
    }

    public int effectivePid() {
        return 10000 + (int) (stableSeed("pid") % 20000L);
    }

    public int effectiveZygotePpid() {
        return 680 + (int) (stableSeed("ppid") % 480L);
    }

    public int effectiveThreadCount() {
        return 28 + (int) (stableSeed("threads") % 24L);
    }

    public int effectiveUid() {
        return 10150 + (int) (stableSeed("uid") % 300L);
    }

    public int effectiveBatteryLevel() {
        return this.batteryCapacity >= 0 ? this.batteryCapacity : (62 + (int) (stableSeed("bat") % 34L));
    }

    public int effectiveBatteryTemperatureDeciC() {
        return this.batteryTempTenthsC > 0 ? this.batteryTempTenthsC : (295 + (int) (stableSeed("bat_temp") % 65L));
    }

    public int effectiveBatteryVoltageMv() {
        return this.batteryVoltageMv > 0 ? this.batteryVoltageMv : (3880 + (int) (stableSeed("bat_volt") % 420L));
    }

    public int effectiveBatteryChargeUah() {
        return 3_100_000 + (int) (stableSeed("bat_charge") % 1_600_000L);
    }

    public int effectiveBatteryCurrentUa() {
        return this.batteryCurrentUa != 0 ? this.batteryCurrentUa : -(180_000 + (int) (stableSeed("bat_curr") % 240_000L));
    }

    public String effectiveWifiBssid() {
        String[] ouis = new String[] { "24:4b:fe", "b0:be:76", "c8:3a:35", "00:e0:4c", "f4:f2:6d", "a0:63:91" };
        String oui = ouis[(int) (stableSeed("bssid_oui") % ouis.length)];
        long tail = stableSeed("bssid_tail");
        return String.format(java.util.Locale.ROOT, "%s:%02x:%02x:%02x",
                oui, (int) ((tail >>> 16) & 0xFFL), (int) ((tail >>> 8) & 0xFFL), (int) (tail & 0xFFL));
    }

    public String effectiveWifiMac() {
        if (this.macAddress != null && !this.macAddress.isBlank()) {
            return this.macAddress.trim();
        }
        long s = stableSeed("wifi_mac");
        int b0 = (int) (((s >>> 40) & 0xFEL) | 0x02L);
        return String.format(java.util.Locale.ROOT, "%02x:%02x:%02x:%02x:%02x:%02x",
                b0, (int) ((s >>> 32) & 0xFFL), (int) ((s >>> 24) & 0xFFL),
                (int) ((s >>> 16) & 0xFFL), (int) ((s >>> 8) & 0xFFL), (int) (s & 0xFFL));
    }

    public String effectiveHardwareSerial() {
        if (this.hardwareSerial != null && !this.hardwareSerial.isBlank()) {
            return this.hardwareSerial.trim();
        }
        return "SN" + shortStableTag("serial", 9).toUpperCase(java.util.Locale.ROOT);
    }

    public long effectiveStorageTotalBytes() {
        return this.storageTotalBytes >= 32_000_000_000L ? this.storageTotalBytes : 256_000_000_000L;
    }

    public long effectiveStorageAvailBytes() {
        long tot = effectiveStorageTotalBytes();
        if (this.storageAvailBytes > 0L && this.storageAvailBytes <= tot) {
            return this.storageAvailBytes;
        }
        int pct = 42 + (Math.abs(effectivePid()) % 27);
        return (tot * pct) / 100L;
    }

    public float effectiveRefreshRate() {
        return this.refreshRate >= 60.0f ? this.refreshRate : 120.0f;
    }

    public String effectiveGlVendor() {
        if (this.glVendor != null && !this.glVendor.isBlank()) {
            return this.glVendor.trim();
        }
        return switch (SocHardwareSpec.resolve(this).family()) {
            case "MediaTek", "Google Tensor" -> "ARM";
            case "Exynos" -> "Samsung Electronics Co., Ltd.";
            default -> "Qualcomm";
        };
    }

    public String effectiveGlRenderer() {
        if (this.glRenderer != null && !this.glRenderer.isBlank()) {
            return this.glRenderer.trim();
        }
        return switch (SocHardwareSpec.resolve(this).family()) {
            case "MediaTek" -> "Mali-G720";
            case "Google Tensor" -> "Mali-G715";
            case "Exynos" -> "Samsung Xclipse 940";
            default -> "Adreno (TM) 750";
        };
    }

    public String effectiveGlVersion() {
        if (this.glVersion != null && !this.glVersion.isBlank()) {
            return this.glVersion.trim();
        }
        return "OpenGL ES 3.2";
    }

    public java.util.List<String> effectiveSensorInventory() {
        if (this.sensorInventory != null && !this.sensorInventory.isEmpty()) {
            return this.sensorInventory;
        }
        return java.util.List.of(
                "LSM6DSO Accelerometer",
                "LSM6DSO Gyroscope",
                "AK09918C Magnetometer",
                "QTI Gravity Sensor",
                "QTI Linear Acceleration",
                "QTI Rotation Vector",
                "TCS3701 Ambient Light");
    }

    public String effectiveBootloader() {
        String b = this.brand == null ? "" : this.brand.toLowerCase(java.util.Locale.ROOT);
        if (b.contains("samsung") && this.model != null && this.model.length() >= 4) {
            return this.model.replaceAll("[^A-Za-z0-9]", "") + "XXU1" + shortStableTag("bl", 4).toUpperCase(java.util.Locale.ROOT);
        }
        return "unknown";
    }

    public String effectiveTimeZoneId() {
        if (this.tzName != null && !this.tzName.isBlank()) {
            return this.tzName.trim();
        }
        String iso = this.simCountryIso == null ? "" : this.simCountryIso.trim().toLowerCase(java.util.Locale.ROOT);
        return switch (iso) {
            case "us", "ca", "pr", "vi", "gu", "mp" -> "America/New_York";
            case "mx" -> "America/Mexico_City";
            case "br" -> "America/Sao_Paulo";
            case "gb", "uk", "pt", "ie" -> "Europe/London";
            case "de", "fr", "es", "it", "nl", "pl", "se", "no", "ch", "at", "be", "dk", "cz", "hu", "sk", "hr", "si", "lu" -> "Europe/Berlin";
            case "ro", "gr", "bg", "fi", "ee", "lv", "lt", "ua", "tr" -> "Europe/Bucharest";
            case "vn" -> "Asia/Ho_Chi_Minh";
            case "th", "id" -> "Asia/Bangkok";
            case "my", "sg", "ph", "tw", "hk" -> "Asia/Singapore";
            case "jp", "kr" -> "Asia/Tokyo";
            case "au" -> "Australia/Sydney";
            default -> "UTC";
        };
    }

    public int effectiveTimeZoneOffsetHours() {
        if (this.tzOffsetSec != Integer.MIN_VALUE) {
            return this.tzOffsetSec / 3600;
        }
        return switch (this.effectiveTimeZoneId()) {
            case "America/New_York" -> -5;
            case "America/Mexico_City" -> -6;
            case "America/Sao_Paulo" -> -3;
            case "Europe/London" -> 0;
            case "Europe/Berlin" -> 1;
            case "Europe/Bucharest" -> 2;
            case "Asia/Ho_Chi_Minh", "Asia/Bangkok" -> 7;
            case "Asia/Singapore" -> 8;
            case "Asia/Tokyo" -> 9;
            case "Australia/Sydney" -> 10;
            default -> 0;
        };
    }

    public String effectiveLanguage() {
        if (this.language != null && !this.language.isBlank()) {
            return this.language.trim().toLowerCase(java.util.Locale.ROOT);
        }
        String iso = this.simCountryIso == null ? "" : this.simCountryIso.trim().toUpperCase(java.util.Locale.ROOT);
        return switch (iso) {
            case "DE", "AT", "CH" -> "de";
            case "FR" -> "fr";
            case "ES", "MX" -> "es";
            case "BR" -> "pt";
            case "JP" -> "ja";
            case "KR" -> "ko";
            case "VN" -> "vi";
            case "TH" -> "th";
            case "ID" -> "in";
            case "IT" -> "it";
            case "PL" -> "pl";
            case "NL" -> "nl";
            case "TR" -> "tr";
            default -> "en";
        };
    }

    public String effectiveLocaleTag() {
        String iso = (this.simCountryIso == null || this.simCountryIso.isBlank())
                ? "US"
                : this.simCountryIso.trim().toUpperCase(java.util.Locale.ROOT);
        if ("UK".equals(iso)) {
            iso = "GB";
        }
        return this.effectiveLanguage() + "_" + iso;
    }

    public int effectiveWifiRssi() {
        return this.wifiRssi != 0 ? this.wifiRssi : (-68 + (int) (stableSeed("rssi") % 23L));
    }

    public String effectiveWifiSsid() {
        String[] prefixes = new String[] { "TP-Link_", "Xiaomi_", "MiWiFi-", "NETGEAR-", "ASUS_", "HUAWEI-" };
        int idx = (int) (stableSeed("ssid_pfx") % prefixes.length);
        long code = 1000L + (stableSeed("ssid_num") % 9000L);
        return "\"" + prefixes[idx] + Long.toHexString(code).toUpperCase() + "\"";
    }

    public int effectiveStreamMaxVolume() {
        return 15;
    }

    public int effectiveStreamVolume() {
        return 3 + (int) (stableSeed("vol") % 10L);
    }

    public long effectiveRamTotalKb() {
        if (this.ramTotalKb > 0L) {
            return this.ramTotalKb;
        }
        long[] tiers = new long[] { 5_872_025L, 7_823_360L, 11_744_051L };
        String m = this.model == null ? "" : this.model;
        if (m.contains("S92") || m.contains("Ultra") || m.contains("Pro")) {
            return 11_744_051L - (stableSeed("ram_jit") % 131_072L);
        }
        return tiers[(int) (stableSeed("ram") % tiers.length)] - (stableSeed("ram_jit") % 98_304L);
    }

    public int effectiveThermalMilliC() {
        if (this.thermalZones != null && !this.thermalZones.isEmpty()) {
            Object raw = this.thermalZones.get(0).get("temp_mc");
            if (raw instanceof Number n && n.intValue() > 0) {
                return n.intValue();
            }
        }
        return 31_200 + (int) (stableSeed("therm") % 7_800L);
    }

    public String effectiveIncremental() {
        if (this.incremental != null && !this.incremental.trim().isEmpty()) {
            return this.incremental.trim();
        }
        if (this.display != null) {
            int dot = this.display.lastIndexOf('.');
            if (dot >= 0 && dot + 1 < this.display.length()) {
                String tail = this.display.substring(dot + 1).trim();
                if (!tail.isEmpty() && !tail.equals(this.buildId)) {
                    return tail;
                }
            }
        }
        return "V" + (100_000L + (stableSeed("inc") % 899_999L));
    }

    public String effectiveBuildDateUtc() {
        if (this.buildDateUtc > 0L) {
            return String.valueOf(this.buildDateUtc);
        }
        try {
            if (this.securityPatch != null && this.securityPatch.matches("^\\d{4}-\\d{2}-\\d{2}$")) {
                long epoch = LocalDate.parse(this.securityPatch).atStartOfDay(ZoneOffset.UTC).toEpochSecond();
                long offset = (2L + (stableSeed("bdate") % 10L)) * 86_400L;
                return String.valueOf(Math.max(1_577_836_800L, epoch - offset));
            }
        } catch (Exception ignored) {
        }
        return String.valueOf(1_704_067_200L + (stableSeed("bdate_fb") % 15_552_000L));
    }

    public String effectiveMediaDrmSystemId() {
        if (this.widevineSystemId != null && !this.widevineSystemId.isBlank()) {
            return this.widevineSystemId.trim();
        }
        return String.valueOf(21_000L + (stableSeed("drm_sys") % 8_999L));
    }

    public String effectiveUserName() {
        return "u0_a" + (this.effectiveUid() - 10_000);
    }

    public long effectiveBootUptimeMs() {
        if (this.uptimeSec > 0L) {
            return this.uptimeSec * 1000L;
        }
        return 900_000L + (stableSeed("boot_up") % 7_200_000L);
    }

    public long effectiveProcessStartMs() {
        long bootMs = this.effectiveBootUptimeMs();
        long ago = 8_000L + (stableSeed("proc_start") % 45_000L);
        return Math.max(1_000L, bootMs - ago);
    }

    public long effectiveThreadTimeBaseMs() {
        return 14L + (stableSeed("t_base") % 40L);
    }

    public float[] effectiveSensorOrientation() {
        float pitch = ((stableSeed("orient_p") % 3600L) / 10.0f);
        float roll = -12.0f + ((stableSeed("orient_r") % 240L) / 10.0f);
        float azimuth = -8.0f + ((stableSeed("orient_a") % 160L) / 10.0f);
        return new float[] { pitch, roll, azimuth };
    }

    public long effectiveInitTsSec(long nowMs) {
        if (this.coldStartSec > 0L) {
            return this.coldStartSec;
        }
        if (this.uptimeSec > 0L) {
            long baseMs = nowMs > 0L ? nowMs : System.currentTimeMillis();
            return Math.max(1L, (baseMs / 1000L) - this.uptimeSec);
        }
        return Math.max(1L, effectiveFirstInstallTimeMs() / 1000L);
    }

    public int effectiveLaunchCount() {
        if (this.launchCount > 0) {
            return this.launchCount;
        }
        return (int) (12L + (stableSeed("launch_cnt") % 40L));
    }

    public long effectiveInode(String label, long base) {
        return base + (stableSeed("inode:" + label) % 250_000L);
    }

    public boolean isCellularActive() {
        return this.networkType == 13 || this.networkType == 20;
    }

    public long effectiveFirstInstallTimeMs() {
        long now = System.currentTimeMillis();
        if (this.firstInstallTimeMs > 0L) {
            long normalized = this.firstInstallTimeMs < 10_000_000_000L
                    ? this.firstInstallTimeMs * 1000L
                    : this.firstInstallTimeMs;
            if (normalized <= now + 86_400_000L) {
                return normalized;
            }
        }
        long daysAgo = 45L + (stableSeed("install") % 135L);
        return now - daysAgo * 86_400_000L;
    }

    public long effectiveLastUpdateTimeMs() {
        long now = System.currentTimeMillis();
        long first = effectiveFirstInstallTimeMs();
        long ceiling = now - 3_600_000L;
        if (this.lastUpdateTimeMs >= first && this.lastUpdateTimeMs <= ceiling) {
            return this.lastUpdateTimeMs;
        }
        long updateDaysAgo = 3L + (stableSeed("update") % 18L);
        long candidate = now - updateDaysAgo * 86_400_000L;
        return Math.max(first, candidate);
    }

    public Map<String, Object> toJsonObject() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("packageName", this.packageName);
        m.put("appId", this.appId);
        m.put("appName", this.appName);
        m.put("appVersion", this.appVersion);
        m.put("versionCode", this.versionCode);
        m.put("manifestVersionCode", this.manifestVersionCode);
        m.put("channel", this.channel);
        m.put("sdkVersionStr", this.sdkVersionStr);
        m.put("apkSigHashMd5", this.apkSigHashMd5);
        m.put("apkSignatureHex", this.apkSignatureHex);
        m.put("androidId", this.androidId);
        m.put("deviceId", this.deviceId);
        m.put("installId", this.installId);
        m.put("brand", this.brand);
        m.put("manufacturer", this.manufacturer);
        m.put("model", this.model);
        m.put("device", this.device);
        m.put("product", this.product);
        m.put("hardware", this.hardware);
        m.put("board", this.board);
        m.put("fingerprint", this.fingerprint);
        m.put("buildId", this.buildId);
        m.put("display", this.display);
        m.put("buildHost", this.buildHost);
        m.put("buildUser", this.buildUser);
        m.put("buildTags", this.buildTags);
        m.put("buildType", this.buildType);
        m.put("osRelease", this.osRelease);
        m.put("sdkInt", this.sdkInt);
        m.put("securityPatch", this.securityPatch);
        m.put("hostAbi", this.hostAbi);
        m.put("cpuArch", this.cpuArch);
        m.put("cpuHardware", this.cpuHardware);
        m.put("cpuCores", this.cpuCores);
        m.put("kernelVersion", this.kernelVersion);
        m.put("simOperator", this.simOperator);
        m.put("networkOperatorName", this.networkOperatorName);
        m.put("simCountryIso", this.simCountryIso);
        m.put("phoneType", this.phoneType);
        m.put("networkType", this.networkType);
        m.put("imei", this.imei);
        m.put("widthPixels", this.widthPixels);
        m.put("heightPixels", this.heightPixels);
        m.put("densityDpi", this.densityDpi);
        m.put("density", this.density);
        m.put("xdpi", this.xdpi);
        m.put("ydpi", this.ydpi);
        m.put("firstInstallTimeMs", this.firstInstallTimeMs);
        m.put("lastUpdateTimeMs", this.lastUpdateTimeMs);
        m.put("secDeviceToken", this.secDeviceToken);
        if (this.dynSeed != null && !this.dynSeed.isEmpty()) {
            m.put("dynSeed", this.dynSeed);
        }
        m.put("signSeq", this.signSeq);
        if (this.launchCount > 0) {
            m.put("launchCount", this.launchCount);
        }
        m.put("collectMode", this.collectMode);
        m.put("incremental", this.incremental);
        m.put("buildDateUtc", this.buildDateUtc);
        m.put("ramTotalKb", this.ramTotalKb);
        m.put("coldStartSec", this.coldStartSec);
        m.put("uptimeSec", this.uptimeSec);
        m.put("requestTimestampMs", this.requestTimestampMs);
        m.put("msSettingsAndroid", this.msSettingsAndroid);
        m.put("tzName", this.tzName);
        if (this.tzOffsetSec != Integer.MIN_VALUE) {
            m.put("tzOffsetSec", this.tzOffsetSec);
        }
        m.put("language", this.language);
        m.put("macAddress", this.macAddress);
        m.put("widevineSystemId", this.widevineSystemId);
        m.put("hardwareSerial", this.hardwareSerial);
        m.put("storageTotalBytes", this.storageTotalBytes);
        m.put("glVendor", this.glVendor);
        m.put("glRenderer", this.glRenderer);
        m.put("glVersion", this.glVersion);
        m.put("selinux", this.selinuxMode);
        m.put("refreshRate", this.refreshRate);
        if (this.offlineSessionFixture4842) {
            m.put("offlineSessionFixture4842", true);
        }
        m.put("sensorInventory", this.sensorInventory == null ? java.util.List.of() : new java.util.ArrayList<>(this.sensorInventory));
        if (this.sensors != null && !this.sensors.isEmpty()) {
            java.util.List<Map<String, Object>> sl = new java.util.ArrayList<>();
            for (var sd : this.sensors) sl.add(sd.toMap());
            m.put("sensors", sl);
        }
        if (this.sensorSamples != null && !this.sensorSamples.isEmpty()) {
            java.util.List<Map<String, Object>> ssl = new java.util.ArrayList<>();
            for (var ss : this.sensorSamples) ssl.add(ss.toMap());
            m.put("sensor_samples", ssl);
        }
        if (this.batteryCapacity >= 0 || this.batteryTempTenthsC > 0 || this.batteryVoltageMv > 0) {
            Map<String, Object> bat = new LinkedHashMap<>();
            bat.put("capacity", effectiveBatteryLevel());
            bat.put("status", this.batteryStatus);
            bat.put("temp_tenths_c", effectiveBatteryTemperatureDeciC());
            bat.put("voltage_mv", effectiveBatteryVoltageMv());
            bat.put("current_ua", effectiveBatteryCurrentUa());
            bat.put("usb_online", this.batteryUsbOnline);
            bat.put("ac_online", this.batteryAcOnline);
            m.put("battery", bat);
        }
        if (this.storageAvailBytes > 0L) {
            long bs = 4096L;
            Map<String, Object> st = new LinkedHashMap<>();
            st.put("data_block_size", bs);
            st.put("data_total_blocks", effectiveStorageTotalBytes() / bs);
            st.put("data_avail_blocks", this.storageAvailBytes / bs);
            m.put("storage", st);
        }
        if (this.thermalZones != null && !this.thermalZones.isEmpty()) m.put("thermal_zones", new java.util.ArrayList<>(this.thermalZones));
        if (this.inputDevices != null && !this.inputDevices.isEmpty()) m.put("input_devices", new java.util.ArrayList<>(this.inputDevices));
        if (this.cpuPolicies != null && !this.cpuPolicies.isEmpty()) m.put("cpu_policies", new java.util.ArrayList<>(this.cpuPolicies));
        if (this.dnsServers != null && !this.dnsServers.isEmpty()) m.put("dnsServers", new java.util.ArrayList<>(this.dnsServers));
        if (this.processEnviron != null && !this.processEnviron.isEmpty()) m.put("processEnviron", new LinkedHashMap<>(this.processEnviron));
        return m;
    }
}
