package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.JsonNode;
import com.ide.tiktok.metasec.jni.SensorPhysicsProfile;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Maps `unidbg.env.v5` nested JSON telemetry sections (`properties`, `apk`, `display`,
 * `hardware`, `storage`, `battery`, `thermal_zones`, `input_devices`, `cpu_policies`,
 * `sensors`, `sensor_samples`, `network`) into DeviceProfileConfig without altering
 * existing flat `device_profile.json` contracts.
 */
final class EnvV5ProfileMapper {
    private static final Pattern SIZE_PATTERN = Pattern.compile("(\\d{3,4})\\s*x\\s*(\\d{3,4})");
    private static final Pattern INT_PATTERN = Pattern.compile("(\\d+)");

    private EnvV5ProfileMapper() {}

    static boolean applyCore(DeviceProfileConfig cfg, JsonNode obj) {
        boolean touchedVer = false;
        JsonNode props = obj.get("properties");
        if (props != null && props.isObject()) {
            applyProperties(cfg, props);
        }
        JsonNode apk = obj.get("apk");
        if (apk != null && apk.isObject()) {
            String pkg = txt(apk, "package");
            if (!pkg.isEmpty() && !pkg.contains("..")) {
                cfg.packageName = pkg;
            }
            String vName = txt(apk, "version_name");
            if (!vName.isEmpty()) {
                cfg.appVersion = vName;
                touchedVer = true;
            }
            long vc = apk.path("version_code").asLong(0L);
            if (vc > 0L) {
                cfg.versionCode = vc;
                cfg.manifestVersionCode = (int) vc;
            }
        }
        if (obj.has("cpu_cores") && obj.get("cpu_cores").asInt(0) > 0) {
            cfg.cpuCores = Math.max(4, Math.min(16, obj.get("cpu_cores").asInt(8)));
        }
        if (obj.has("mem_total_kb") && obj.get("mem_total_kb").asLong(0L) > 0L) {
            cfg.ramTotalKb = obj.get("mem_total_kb").asLong();
        }
        String kRel = txt(obj, "kernel_release");
        if (!kRel.isEmpty()) {
            cfg.kernelVersion = kRel;
        }
        String tz = txt(obj, "timezone");
        if (!tz.isEmpty()) {
            cfg.tzName = tz;
        }
        String loc = txt(obj, "locale");
        if (!loc.isEmpty()) {
            String[] parts = loc.split("[-_]");
            if (parts.length >= 1 && !parts[0].isEmpty()) {
                cfg.language = parts[0].toLowerCase(Locale.ROOT);
            }
            boolean hasSimIsoProp = props != null && props.isObject()
                    && (!txt(props, "gsm.sim.operator.iso-country").isEmpty()
                    || !txt(props, "gsm.operator.iso-country").isEmpty());
            if (!hasSimIsoProp && (cfg.simOperator == null || !cfg.simOperator.startsWith("452"))
                    && parts.length >= 2 && parts[1].length() == 2) {
                cfg.simCountryIso = parts[1].toLowerCase(Locale.ROOT);
            }
        }
        applyDisplayAndHw(cfg, obj);
        return touchedVer;
    }

    static void applyTelemetry(DeviceProfileConfig cfg, JsonNode obj) {
        JsonNode storage = obj.get("storage");
        if (storage != null && storage.isObject()) {
            long bs = Math.max(512L, storage.path("data_block_size").asLong(4096L));
            long tot = storage.path("data_total_blocks").asLong(0L);
            long av = storage.path("data_avail_blocks").asLong(0L);
            if (tot > 0L) {
                cfg.storageTotalBytes = bs * tot;
            }
            if (av > 0L) {
                cfg.storageAvailBytes = bs * av;
            }
        }
        JsonNode bat = obj.get("battery");
        if (bat != null && bat.isObject()) {
            if (bat.has("capacity")) cfg.batteryCapacity = Math.max(0, Math.min(100, bat.path("capacity").asInt(85)));
            if (bat.has("status") && !txt(bat, "status").isEmpty()) cfg.batteryStatus = txt(bat, "status");
            if (bat.has("temp_tenths_c")) cfg.batteryTempTenthsC = bat.path("temp_tenths_c").asInt(300);
            if (bat.has("voltage_mv")) cfg.batteryVoltageMv = bat.path("voltage_mv").asInt(4100);
            if (bat.has("current_ua")) cfg.batteryCurrentUa = bat.path("current_ua").asInt(-240000);
            if (bat.has("usb_online")) cfg.batteryUsbOnline = bat.path("usb_online").asInt(0);
            if (bat.has("ac_online")) cfg.batteryAcOnline = bat.path("ac_online").asInt(0);
        }
        applyLists(cfg, obj);
    }

    private static void applyProperties(DeviceProfileConfig cfg, JsonNode props) {
        if (!txt(props, "ro.product.model").isEmpty()) cfg.model = txt(props, "ro.product.model");
        if (!txt(props, "ro.product.brand").isEmpty()) cfg.brand = txt(props, "ro.product.brand");
        if (!txt(props, "ro.product.device").isEmpty()) {
            cfg.device = txt(props, "ro.product.device");
            cfg.product = cfg.device;
        }
        if (!txt(props, "ro.product.manufacturer").isEmpty()) cfg.manufacturer = txt(props, "ro.product.manufacturer");
        if (!txt(props, "ro.product.board").isEmpty()) cfg.board = txt(props, "ro.product.board");
        else if (!txt(props, "ro.board.platform").isEmpty()) cfg.board = txt(props, "ro.board.platform");
        if (!txt(props, "ro.hardware").isEmpty()) cfg.hardware = txt(props, "ro.hardware");
        if (!txt(props, "ro.build.fingerprint").isEmpty()) cfg.fingerprint = txt(props, "ro.build.fingerprint");
        if (!txt(props, "ro.build.version.release").isEmpty()) cfg.osRelease = txt(props, "ro.build.version.release");
        int sdk = props.path("ro.build.version.sdk").asInt(0);
        if (sdk > 0) cfg.sdkInt = Math.max(23, sdk);
        if (!txt(props, "ro.build.tags").isEmpty()) cfg.buildTags = txt(props, "ro.build.tags");
        if (!txt(props, "ro.build.type").isEmpty()) cfg.buildType = txt(props, "ro.build.type");
        long bDate = props.path("ro.build.date.utc").asLong(0L);
        if (bDate > 0L) cfg.buildDateUtc = bDate;
        if (!txt(props, "ro.build.version.security_patch").isEmpty()) cfg.securityPatch = txt(props, "ro.build.version.security_patch");
        String socModel = txt(props, "ro.soc.model");
        if (!socModel.isEmpty()) {
            String socMfr = txt(props, "ro.soc.manufacturer").toLowerCase(Locale.ROOT);
            String socLow = socModel.toLowerCase(Locale.ROOT);
            if (socMfr.contains("mediatek") || socMfr.contains("mtk") || socLow.startsWith("mt")) {
                cfg.cpuHardware = "MT" + socModel.replaceFirst("(?i)^mt", "");
            } else if (socMfr.contains("samsung") || socLow.startsWith("s5e") || socLow.startsWith("exynos")) {
                cfg.cpuHardware = socLow.startsWith("exynos") ? socModel : ("Samsung " + socModel);
            } else if (socMfr.contains("google") || socLow.startsWith("gs") || socLow.contains("tensor")) {
                cfg.cpuHardware = "Google " + socModel;
            } else {
                cfg.cpuHardware = "Qualcomm Technologies, Inc " + socModel;
            }
        }
        String simNum = !txt(props, "gsm.sim.operator.numeric").isEmpty()
                ? txt(props, "gsm.sim.operator.numeric")
                : txt(props, "gsm.operator.numeric");
        if (!simNum.isEmpty()) {
            cfg.simOperator = simNum.split(",")[0].trim();
            if (cfg.simOperator.startsWith("452")) {
                cfg.simCountryIso = "vn";
            }
        }
        String simIso = !txt(props, "gsm.sim.operator.iso-country").isEmpty()
                ? txt(props, "gsm.sim.operator.iso-country")
                : txt(props, "gsm.operator.iso-country");
        if (!simIso.isEmpty()) {
            String firstIso = simIso.split(",")[0].trim().toLowerCase(Locale.ROOT);
            if (firstIso.length() == 2) {
                cfg.simCountryIso = firstIso;
            }
        }
        String simAlpha = !txt(props, "gsm.sim.operator.alpha").isEmpty()
                ? txt(props, "gsm.sim.operator.alpha")
                : txt(props, "gsm.operator.alpha");
        if (!simAlpha.isEmpty()) {
            String firstAlpha = simAlpha.split(",")[0].trim();
            if (!firstAlpha.isEmpty()) {
                cfg.networkOperatorName = firstAlpha;
            }
        }
    }

    private static void applyDisplayAndHw(DeviceProfileConfig cfg, JsonNode obj) {
        JsonNode disp = obj.get("display");
        if (disp != null && disp.isObject()) {
            Matcher sm = SIZE_PATTERN.matcher(txt(disp, "size"));
            if (sm.find()) {
                cfg.widthPixels = Integer.parseInt(sm.group(1));
                cfg.heightPixels = Integer.parseInt(sm.group(2));
            }
            Matcher dm = INT_PATTERN.matcher(txt(disp, "density"));
            if (dm.find()) {
                int dpi = Math.max(120, Math.min(800, Integer.parseInt(dm.group(1))));
                cfg.densityDpi = dpi;
                cfg.density = dpi / 160.0f;
                cfg.xdpi = dpi;
                cfg.ydpi = dpi;
            }
        }
        JsonNode hw = obj.get("hardware");
        if (hw != null && hw.isObject()) {
            if (!txt(hw, "gpu_vendor").isEmpty()) cfg.glVendor = txt(hw, "gpu_vendor");
            if (!txt(hw, "gpu_renderer").isEmpty()) cfg.glRenderer = txt(hw, "gpu_renderer");
            if (!txt(hw, "gpu_version").isEmpty()) cfg.glVersion = txt(hw, "gpu_version");
        }
        JsonNode net = obj.get("network");
        if (net != null && net.isObject()) {
            if ("cellular".equalsIgnoreCase(txt(net, "active_transport"))) cfg.networkType = 13;
            JsonNode wifi = net.get("wifi");
            if (wifi != null && wifi.isObject() && wifi.has("rssi")) {
                cfg.wifiRssi = wifi.path("rssi").asInt(-55);
            }
            applyDnsList(cfg, net.get("dns_servers"));
        }
        if (cfg.dnsServers == null || cfg.dnsServers.isEmpty()) {
            JsonNode props = obj.get("properties");
            if (props != null && props.isObject()) {
                List<String> propDns = new ArrayList<>();
                for (String k : List.of("net.dns1", "net.dns2")) {
                    String v = txt(props, k);
                    if (isCleanToken(v, 64)) {
                        propDns.add(v);
                    }
                }
                if (!propDns.isEmpty()) {
                    cfg.dnsServers = propDns;
                }
            }
        }
        JsonNode envNode = obj.get("environ");
        if (envNode == null || !envNode.isObject()) {
            envNode = obj.get("process_environ");
        }
        if (envNode != null && envNode.isObject()) {
            Map<String, String> parsed = new LinkedHashMap<>();
            var fields = envNode.fields();
            while (fields.hasNext() && parsed.size() < 48) {
                var e = fields.next();
                String k = e.getKey() == null ? "" : e.getKey().trim();
                String v = e.getValue() == null || e.getValue().isNull() ? "" : e.getValue().asText("").trim();
                if (!k.isEmpty() && k.matches("^[A-Za-z_][A-Za-z0-9_]{0,63}$") && isCleanTokenOrEmpty(v, 4096)) {
                    parsed.put(k, v);
                }
            }
            if (!parsed.isEmpty()) {
                cfg.processEnviron = parsed;
            }
        }
    }

    private static void applyDnsList(DeviceProfileConfig cfg, JsonNode dnsNode) {
        if (dnsNode == null || !dnsNode.isArray()) {
            return;
        }
        List<String> parsed = new ArrayList<>();
        for (JsonNode d : dnsNode) {
            String v = d == null || d.isNull() ? "" : d.asText("").trim();
            if (isCleanToken(v, 64) && parsed.size() < 8) {
                parsed.add(v);
            }
        }
        if (!parsed.isEmpty()) {
            cfg.dnsServers = parsed;
        }
    }

    private static boolean isCleanToken(String s, int maxLen) {
        return s != null && !s.isEmpty() && isCleanTokenOrEmpty(s, maxLen);
    }

    private static boolean isCleanTokenOrEmpty(String s, int maxLen) {
        if (s == null || s.length() > maxLen) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static void applyLists(DeviceProfileConfig cfg, JsonNode obj) {
        JsonNode sensorsNode = obj.get("sensors");
        if (sensorsNode != null && sensorsNode.isArray() && !sensorsNode.isEmpty()) {
            List<SensorPhysicsProfile.SensorDescriptor> descs = new ArrayList<>();
            List<String> names = new ArrayList<>();
            for (JsonNode s : sensorsNode) {
                if (descs.size() >= 36 || !s.isObject()) continue;
                String nm = txt(s, "name");
                if (nm.isEmpty()) continue;
                int handle = s.path("handle").asInt(descs.size() + 1);
                int type = s.path("type").asInt(1);
                String vendor = txt(s, "vendor").isEmpty() ? "AOSP" : txt(s, "vendor");
                descs.add(new SensorPhysicsProfile.SensorDescriptor(
                        handle, type, nm, vendor,
                        (float) s.path("max_range").asDouble(78.4532),
                        (float) s.path("resolution").asDouble(0.002393),
                        (float) s.path("power_ma").asDouble(0.25),
                        s.path("min_delay_us").asInt(2500),
                        s.path("fifo_max").asInt(10000)));
                names.add(nm);
            }
            if (!descs.isEmpty()) {
                cfg.sensors = descs;
                cfg.sensorInventory = names;
            }
        }
        JsonNode samplesNode = obj.get("sensor_samples");
        if (samplesNode != null && samplesNode.isArray()) {
            List<SensorPhysicsProfile.SensorSample> samples = new ArrayList<>();
            for (JsonNode s : samplesNode) {
                if (samples.size() >= 128 || !s.isObject()) continue;
                JsonNode valsNode = s.get("values");
                if (valsNode == null || !valsNode.isArray() || valsNode.isEmpty()) continue;
                float[] vals = new float[Math.min(valsNode.size(), 16)];
                for (int i = 0; i < vals.length; i++) {
                    vals[i] = (float) valsNode.get(i).asDouble(0.0);
                }
                samples.add(new SensorPhysicsProfile.SensorSample(
                        s.path("sensor_type").asInt(1),
                        s.path("timestamp_ns").asLong(0L),
                        s.path("accuracy").asInt(3),
                        vals));
            }
            cfg.sensorSamples = samples;
        }
        JsonNode thermNode = obj.get("thermal_zones");
        if (thermNode != null && thermNode.isArray()) {
            List<Map<String, Object>> zones = new ArrayList<>();
            for (JsonNode z : thermNode) {
                if (zones.size() >= 12 || !z.isObject()) continue;
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("type", txt(z, "type"));
                entry.put("temp_mc", z.path("temp_mc").asInt(32000));
                zones.add(entry);
            }
            cfg.thermalZones = zones;
        }
        JsonNode inNode = obj.get("input_devices");
        if (inNode != null && inNode.isArray()) {
            List<String> devs = new ArrayList<>();
            for (JsonNode d : inNode) {
                String v = d.asText("").trim();
                if (!v.isEmpty() && devs.size() < 16) devs.add(v);
            }
            cfg.inputDevices = devs;
        }
        JsonNode polNode = obj.get("cpu_policies");
        if (polNode != null && polNode.isArray()) {
            List<Map<String, Object>> pols = new ArrayList<>();
            for (JsonNode p : polNode) {
                if (pols.size() >= 8 || !p.isObject()) continue;
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("policy", txt(p, "policy"));
                entry.put("cpus", txt(p, "cpus"));
                entry.put("min_khz", p.path("min_khz").asInt(300000));
                entry.put("max_khz", p.path("max_khz").asInt(2800000));
                entry.put("cur_khz", p.path("cur_khz").asInt(1200000));
                pols.add(entry);
            }
            cfg.cpuPolicies = pols;
        }
    }

    private static String txt(JsonNode n, String key) {
        JsonNode v = n.get(key);
        return (v == null || v.isNull()) ? "" : v.asText("").trim();
    }
}
