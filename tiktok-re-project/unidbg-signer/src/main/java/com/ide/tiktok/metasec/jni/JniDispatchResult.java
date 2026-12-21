package com.ide.tiktok.metasec.jni;

/**
 * Explicit handled/unhandled result wrapper for Modular JNI Handlers.
 * Eliminates brittle dual-maintenance isStubbed*() predicates when returning intentional null values.
 */
public final class JniDispatchResult<T> {
    private static final JniDispatchResult<?> UNHANDLED_SINGLETON = new JniDispatchResult<>(false, null);

    private final boolean handled;
    private final T value;

    private JniDispatchResult(boolean handled, T value) {
        this.handled = handled;
        this.value = value;
    }

    public static <T> JniDispatchResult<T> handled(T value) {
        return new JniDispatchResult<>(true, value);
    }

    @SuppressWarnings("unchecked")
    public static <T> JniDispatchResult<T> unhandled() {
        return (JniDispatchResult<T>) UNHANDLED_SINGLETON;
    }

    public boolean isHandled() {
        return this.handled;
    }

    public T getValue() {
        return this.value;
    }
}
