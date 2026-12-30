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
                : ApkVersionSignatureSpec.DEFAULT_APK_VERSION;
        long verCode = p != null && p.versionCode > 0L ? p.versionCode : 2024804020L;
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

            zos.putNextEntry(new ZipEntry("classes.dex"));
            byte[] dex = new byte[112];
            byte[] dexMagic = "dex\n039\0".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(dexMagic, 0, dex, 0, dexMagic.length);
            ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN).putInt(32, dex.length);
            zos.write(dex);
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("lib/arm64-v8a/libmetasec_ov.so"));
            byte[] elfHdr = new byte[64];
            elfHdr[0] = 0x7F;
            elfHdr[1] = 'E';
            elfHdr[2] = 'L';
            elfHdr[3] = 'F';
            elfHdr[4] = 2;
            elfHdr[5] = 1;
            elfHdr[6] = 1;
            zos.write(elfHdr);
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("META-INF/MANIFEST.MF"));
            String mf = "Manifest-Version: 1.0\r\nCreated-By: Android Gradle 8.5\r\n\r\n";
            zos.write(mf.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("META-INF/CERT.RSA"));
            byte[] certOut;
            if (sigDer != null && sigDer.length >= 32) {
                certOut = sigDer;
            } else {
                certOut = new byte[64];
                certOut[0] = 0x30;
                certOut[1] = (byte) 0x82;
                certOut[2] = 0x00;
                certOut[3] = 0x3C;
            }
            zos.write(certOut);
            zos.closeEntry();
            zos.finish();
            byte[] rawZip = bos.toByteArray();
            byte[] marker = "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);
            int eocdIdx = rawZip.length - 22;
            for (int i = rawZip.length - 22; i >= 0; i--) {
                if (rawZip[i] == 0x50 && rawZip[i + 1] == 0x4B
                        && rawZip[i + 2] == 0x05 && rawZip[i + 3] == 0x06) {
                    eocdIdx = i;
                    break;
                }
            }
            int cdOffset = ByteBuffer.wrap(rawZip, eocdIdx + 16, 4)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .getInt();
            int sigBlockLen = 16 + marker.length;
            byte[] patchedZip = rawZip.clone();
            ByteBuffer.wrap(patchedZip, eocdIdx + 16, 4)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(cdOffset + sigBlockLen);
            ByteArrayOutputStream signedBos = new ByteArrayOutputStream(rawZip.length + sigBlockLen);
            signedBos.write(patchedZip, 0, cdOffset);
            signedBos.write(new byte[16]);
            signedBos.write(marker);
            signedBos.write(patchedZip, cdOffset, patchedZip.length - cdOffset);
            return signedBos.toByteArray();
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
