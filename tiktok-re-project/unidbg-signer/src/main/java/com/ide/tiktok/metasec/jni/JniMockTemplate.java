package com.ide.tiktok.metasec.jni;

/**
 * Contract for reusable Android subsystem JNI Mock Templates
 * (inspired by r0ysue/r0env & Modular JNI Handler Registry).
 */
public interface JniMockTemplate {
    String name();

    void register(ModularJniRouter router, JniMockContext ctx);
}
