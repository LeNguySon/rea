package com.ide.tiktok.metasec;

import java.util.Map;

public interface MetaSecWorker extends AutoCloseable {
    boolean isReady();

    long getSessionHandle();

    DeviceProfileConfig getActiveProfile();

    void applyStatelessRequestProfile(DeviceProfileConfig requestProfile, String reqDid, String reqIid);

    Map<String, String> sign(String url, String[] headers);

    Map<String, String> frameSign(String data, int mode);

    String resolveSecDeviceToken();

    Map<String, Object> restoreCoWSnapshot();

    Map<String, Object> telemetrySnapshot();

    boolean resetAfterRequest();

    default String getBoundSessionIdentityKey() {
        return "";
    }
}
