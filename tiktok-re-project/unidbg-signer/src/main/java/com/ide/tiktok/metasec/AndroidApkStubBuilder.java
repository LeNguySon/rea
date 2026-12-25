package com.ide.tiktok.metasec;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class AndroidApkStubBuilder {
    private static final Map<String, byte[]> CACHE = new ConcurrentHashMap<>();

    private AndroidApkStubBuilder() {
    }

    public static byte[] buildMinimalApk(DeviceProfileConfig p) {
        String pkg = (p != null && p.packageName != null && !p.packageName.isEmpty())
                ? p.packageName
                : "com.zhiliaoapp.musically";
        String verName = (p != null && p.appVersion != null && !p.appVersion.isEmpty())
                ? p.appVersion
                : "36.5.4";
        long verCode = p != null && p.versionCode > 0L ? p.versionCode : 2023605040L;
        String sigHex = p != null && p.apkSignatureHex != null ? p.apkSignatureHex : "";
        String key = pkg + "|" + verName + "|" + verCode + "|" + sigHex.length() + "|" + sigHex.hashCode();
        return CACHE.computeIfAbsent(key, ignored -> createZip(pkg, verName, verCode, p != null ? p.apkSignatureBytes() : new byte[0]));
    }

    private static byte[] createZip(String pkg, String verName, long verCode, byte[] sigDer) {
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream(4096);
             ZipOutputStream zos = new ZipOutputStream(bos)) {
            zos.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            zos.write(buildManifestBlob(pkg, verName, verCode));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("META-INF/MANIFEST.MF"));
            String mf = "Manifest-Version: 1.0\r\nCreated-By: Android Gradle 8.5\r\n\r\n";
            zos.write(mf.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("META-INF/CERT.RSA"));
            zos.write(sigDer != null && sigDer.length > 0 ? sigDer : new byte[] { 0x30, (byte) 0x82, 0x01, 0x0a });
            zos.closeEntry();
            zos.finish();
            return bos.toByteArray();
        } catch (IOException e) {
            return new byte[] { 'P', 'K', 0x03, 0x04 };
        }
    }

    private static byte[] buildManifestBlob(String pkg, String verName, long verCode) {
        byte[] meta = (pkg + "\0" + verName + "\0" + verCode + "\0").getBytes(StandardCharsets.UTF_8);
        int totalLen = 8 + meta.length;
        ByteBuffer buf = ByteBuffer.allocate(totalLen).order(ByteOrder.LITTLE_ENDIAN);
        buf.putShort((short) 0x0003);
        buf.putShort((short) 8);
        buf.putInt(totalLen);
        buf.put(meta);
        return buf.array();
    }
}
