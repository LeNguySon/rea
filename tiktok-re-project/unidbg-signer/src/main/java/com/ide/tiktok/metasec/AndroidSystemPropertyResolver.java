package com.ide.tiktok.metasec;

import java.util.Locale;

public final class AndroidSystemPropertyResolver {
    private static final int PROP_VALUE_MAX_UTF8 = 91;

    private AndroidSystemPropertyResolver() {
    }

    public static String resolve(DeviceProfileConfig p, String key) {
        return resolve(p, key, "");
    }

    public static String resolve(DeviceProfileConfig p, String key, String fallback) {
        if (key == null) {
            return fallback;
        }
        DeviceProfileConfig prof = p != null ? p : DeviceProfileConfig.loadDefault();
        String out = switch (key) {
            case "ro.product.brand", "ro.product.system.brand", "ro.product.vendor.brand" -> prof.brand;
            case "ro.product.manufacturer", "ro.product.system.manufacturer", "ro.product.vendor.manufacturer" -> prof.manufacturer;
            case "ro.product.model", "ro.product.system.model", "ro.product.vendor.model" -> prof.model;
            case "ro.product.name", "ro.product.system.name", "ro.product.vendor.name" -> prof.product;
            case "ro.product.device", "ro.product.system.device", "ro.product.vendor.device", "ro.build.product" -> prof.device;
            case "ro.hardware", "ro.boot.hardware" -> prof.hardware;
            case "ro.board.platform", "ro.product.board" -> prof.board;
            case "ro.build.fingerprint", "ro.system.build.fingerprint", "ro.vendor.build.fingerprint" -> prof.fingerprint;
            case "ro.build.id", "ro.system.build.id" -> prof.buildId;
            case "ro.build.date.utc", "ro.system.build.date.utc" -> prof.effectiveBuildDateUtc();
            case "ro.build.version.incremental", "ro.system.build.version.incremental" -> prof.effectiveIncremental();
            case "ro.build.display.id" -> prof.display;
            case "ro.build.description" -> buildDescription(prof);
            case "ro.build.version.release", "ro.system.build.version.release" -> prof.osRelease;
            case "ro.build.version.sdk", "ro.system.build.version.sdk" -> String.valueOf(prof.sdkInt);
            case "ro.build.version.security_patch" -> prof.securityPatch;
            case "ro.build.version.codename" -> "REL";
            case "ro.build.tags" -> prof.buildTags;
            case "ro.build.type" -> prof.buildType;
            case "ro.build.user" -> prof.buildUser;
            case "ro.build.host" -> prof.buildHost;
            case "ro.product.cpu.abi", "ro.product.cpu.abilist" -> prof.hostAbi;
            case "ro.product.cpu.abilist64" -> prof.hostAbi;
            case "ro.sf.lcd_density" -> String.valueOf(prof.densityDpi);
            case "ro.debuggable" -> "0";
            case "ro.secure" -> "1";
            case "ro.kernel.qemu", "ro.boot.qemu", "ro.hardware.virtual_device", "service.adb.root", "ro.boot.flash.locked.bypass" -> "";
            case "ro.dalvik.vm.native.bridge" -> "0";
            case "ro.crypto.state" -> "encrypted";
            case "ro.boot.verifiedbootstate" -> "green";
            case "ro.boot.flash.locked" -> "1";
            case "ro.boot.vbmeta.device_state" -> "locked";
            case "ro.boot.vbmeta.digest" -> resolveVbmetaDigest(prof);
            case "ro.boot.veritymode" -> "enforcing";
            case "ro.oem_unlock_supported" -> "0";
            case "sys.oem_unlock_allowed" -> "0";
            case "debug.atrace.tags.enableflags" -> "0";
            case "ro.bootloader" -> prof.effectiveBootloader();
            case "sys.usb.state", "sys.usb.config" -> "none";
            case "init.svc.adbd" -> "stopped";
            case "persist.sys.timezone" -> prof.effectiveTimeZoneId();
            case "persist.sys.locale", "ro.product.locale" -> prof.effectiveLocaleTag();
            case "gsm.sim.operator.numeric", "gsm.operator.numeric" -> prof.simOperator;
            case "gsm.sim.operator.alpha", "gsm.operator.alpha" -> prof.networkOperatorName;
            case "gsm.sim.operator.iso-country", "gsm.operator.iso-country" -> prof.simCountryIso;
            case "net.dns1" -> prof.effectiveDnsServer(0);
            case "net.dns2" -> prof.effectiveDnsServer(1);
            case "http.proxyHost", "http.proxyPort", "https.proxyHost", "https.proxyPort" -> null;
            case "ro.serialno", "ro.boot.serialno" -> prof.effectiveHardwareSerial();
            case "ro.mediatek.platform" -> (prof.board != null && prof.board.toLowerCase(Locale.ROOT).startsWith("mt")) ? prof.board : "";
            case "ro.arch" -> SocHardwareSpec.exynosArchProp(prof);
            case "ro.hardware.egl" -> resolveEglProp(prof);
            case "ro.chipname", "ro.hardware.chipname" -> prof.board != null ? prof.board : "";
            case "libc.debug.malloc" -> "";
            case "init.svc.cloudservice" -> null;
            default -> fallback;
        };
        if (out == null) {
            return null;
        }
        return clampPropValue(out);
    }

    private static String resolveVbmetaDigest(DeviceProfileConfig p) {
        try {
            String seed = (p.fingerprint != null ? p.fingerprint : "") + ":" + (p.buildId != null ? p.buildId : "");
            byte[] dig = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(("vbmeta:" + seed).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : dig) {
                sb.append(String.format(Locale.ROOT, "%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        }
    }

    private static String resolveEglProp(DeviceProfileConfig p) {
        String r = p.effectiveGlRenderer().toLowerCase(Locale.ROOT);
        if (r.contains("adreno")) return "adreno";
        if (r.contains("xclipse")) return "samsung";
        if (r.contains("powervr") || r.contains("img ")) return "powervr";
        return "mali";
    }

    private static String buildDescription(DeviceProfileConfig p) {
        String name = (p.product == null || p.product.isEmpty()) ? p.device : p.product;
        return name + "-" + p.buildType + " " + p.osRelease + " " + p.buildId + " " + p.effectiveIncremental() + " " + p.buildTags;
    }

    public static String clampPropValue(String raw) {
        if (raw == null) {
            return "";
        }
        byte[] bytes = raw.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (bytes.length <= PROP_VALUE_MAX_UTF8) {
            return raw;
        }
        int end = Math.min(raw.length(), PROP_VALUE_MAX_UTF8);
        while (end > 0 && raw.substring(0, end).getBytes(java.nio.charset.StandardCharsets.UTF_8).length > PROP_VALUE_MAX_UTF8) {
            end--;
        }
        return raw.substring(0, end);
    }
}
