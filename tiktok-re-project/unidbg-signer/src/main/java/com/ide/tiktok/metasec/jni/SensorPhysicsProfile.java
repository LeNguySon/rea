package com.ide.tiktok.metasec.jni;

import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Real-sample replay + SplitMix64 physics-consistent sensor kinematic engine for Unidbg MetaSec.
 * Aligns accelerometer = gravity + linear_acceleration, gyroscope angular velocity,
 * rotation_vector quaternion, and magnetometer orientation so MetaSec's rotation-matrix
 * cross-check (t1/i2/j2) sees physically coherent non-synthetic readings.
 */
public final class SensorPhysicsProfile {
    public static final float GRAVITY_EARTH = 9.80665f;
    private static final int MAX_RING_CAPACITY = 128;
    private static final int MAX_CACHED_PROFILES = 64;

    public static final int TYPE_ACCELEROMETER = 1;
    public static final int TYPE_MAGNETIC_FIELD = 2;
    public static final int TYPE_ORIENTATION = 3;
    public static final int TYPE_GYROSCOPE = 4;
    public static final int TYPE_LIGHT = 5;
    public static final int TYPE_PRESSURE = 6;
    public static final int TYPE_PROXIMITY = 8;
    public static final int TYPE_GRAVITY = 9;
    public static final int TYPE_LINEAR_ACCELERATION = 10;
    public static final int TYPE_ROTATION_VECTOR = 11;
    public static final int TYPE_MAGNETIC_FIELD_UNCALIBRATED = 14;
    public static final int TYPE_GAME_ROTATION_VECTOR = 15;
    public static final int TYPE_GYROSCOPE_UNCALIBRATED = 16;
    public static final int TYPE_SIGNIFICANT_MOTION = 17;
    public static final int TYPE_STEP_DETECTOR = 18;
    public static final int TYPE_STEP_COUNTER = 19;
    public static final int TYPE_GEOMAGNETIC_ROTATION_VECTOR = 20;
    public static final int TYPE_DEVICE_ORIENTATION = 27;
    public static final int TYPE_ACCELEROMETER_UNCALIBRATED = 35;

    public record SensorDescriptor(
            int handle,
            int type,
            String name,
            String vendor,
            float maxRange,
            float resolution,
            float powerMa,
            int minDelayUs,
            int fifoMax
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("handle", this.handle);
            m.put("type", this.type);
            m.put("name", this.name);
            m.put("vendor", this.vendor);
            m.put("max_range", this.maxRange);
            m.put("resolution", this.resolution);
            m.put("power_ma", this.powerMa);
            m.put("min_delay_us", this.minDelayUs);
            m.put("fifo_max", this.fifoMax);
            return m;
        }
    }

    public record SensorSample(
            int sensorType,
            long timestampNs,
            int accuracy,
            float[] values
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sensor_type", this.sensorType);
            m.put("timestamp_ns", this.timestampNs);
            m.put("accuracy", this.accuracy);
            List<Float> vals = new ArrayList<>(this.values.length);
            for (float v : this.values) {
                vals.add(v);
            }
            m.put("values", vals);
            return m;
        }
    }

    private static final Map<String, SensorPhysicsProfile> CACHE = Collections.synchronizedMap(
            new LinkedHashMap<>(32, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, SensorPhysicsProfile> eldest) {
                    return size() > MAX_CACHED_PROFILES;
                }
            });

    private final Map<Integer, Deque<SensorSample>> replayRings = new HashMap<>();
    private final float[] lastGravity = new float[] { 0.35f, 0.42f, 9.79f };
    private final float[] lastLinear = new float[] { 0.0f, 0.0f, 0.0f };
    private final float[] lastGyro = new float[] { 0.0f, 0.0f, 0.0f };
    private final float[] baseMag = new float[] { -38.5f, -18.0f, 23.5f };
    private long prngState;
    private long stepIndex;
    private double pitchRad;
    private double rollRad;
    private double yawRad;

    public SensorPhysicsProfile(DeviceProfileConfig profile) {
        String key = profileCacheKey(profile);
        this.prngState = 0x9E3779B97F4A7C15L ^ ((long) key.hashCode() * 0xBF58476D1CE4E5B9L);
        float[] orient = profile != null ? profile.effectiveSensorOrientation() : new float[] { 24.0f, -3.0f, 12.0f };
        this.yawRad = Math.toRadians(orient[0]);
        this.pitchRad = Math.toRadians(clamp(orient[1] + 25.0, 2.0, 65.0));
        this.rollRad = Math.toRadians(clamp(orient[2], -35.0, 35.0));
        recomputeGravityFromAngles();
        if (profile != null && profile.sensorSamples != null) {
            seedSamples(profile.sensorSamples);
        }
    }

    public static SensorPhysicsProfile forProfile(DeviceProfileConfig p) {
        String key = profileCacheKey(p);
        synchronized (CACHE) {
            SensorPhysicsProfile existing = CACHE.get(key);
            int expectedSamples = (p != null && p.sensorSamples != null) ? p.sensorSamples.size() : 0;
            if (existing != null && existing.initialSampleCount == expectedSamples) {
                return existing;
            }
            SensorPhysicsProfile created = new SensorPhysicsProfile(p);
            created.initialSampleCount = expectedSamples;
            CACHE.put(key, created);
            return created;
        }
    }

    private int initialSampleCount = 0;

    private static String profileCacheKey(DeviceProfileConfig p) {
        if (p == null) {
            return "default";
        }
        return (p.deviceId == null ? "" : p.deviceId)
                + "|" + (p.androidId == null ? "" : p.androidId)
                + "|" + (p.model == null ? "" : p.model);
    }

    private void seedSamples(List<SensorSample> samples) {
        for (SensorSample s : samples) {
            if (s == null || s.values() == null || s.values().length == 0) {
                continue;
            }
            Deque<SensorSample> ring = replayRings.computeIfAbsent(s.sensorType(), k -> new ArrayDeque<>());
            if (ring.size() < MAX_RING_CAPACITY) {
                ring.addLast(s);
            }
            if (s.values().length >= 3) {
                if (s.sensorType() == TYPE_GRAVITY || s.sensorType() == TYPE_ACCELEROMETER) {
                    syncAnglesFromGravity(s.values());
                } else if (s.sensorType() == TYPE_MAGNETIC_FIELD) {
                    System.arraycopy(s.values(), 0, this.baseMag, 0, 3);
                }
            }
        }
    }

    private void syncAnglesFromGravity(float[] g) {
        double norm = Math.sqrt(g[0] * g[0] + g[1] * g[1] + g[2] * g[2]);
        if (norm < 1.0) {
            return;
        }
        this.pitchRad = clamp(Math.asin(clamp(g[1] / norm, -0.98, 0.98)), -1.35, 1.35);
        this.rollRad = clamp(Math.atan2(-g[0], Math.max(0.2, Math.abs(g[2]))), -1.2, 1.2);
        recomputeGravityFromAngles();
    }

    private void recomputeGravityFromAngles() {
        double cp = Math.cos(this.pitchRad);
        this.lastGravity[0] = (float) (-GRAVITY_EARTH * Math.sin(this.rollRad) * cp);
        this.lastGravity[1] = (float) (GRAVITY_EARTH * Math.sin(this.pitchRad));
        this.lastGravity[2] = (float) (GRAVITY_EARTH * Math.cos(this.rollRad) * cp);
    }

    private void advanceStep() {
        this.stepIndex++;
        double phase = this.stepIndex * 0.29;
        this.lastGyro[0] = (float) (0.0022 * Math.sin(phase) + 0.0012 * nextSignedUnit());
        this.lastGyro[1] = (float) (0.0019 * Math.cos(phase * 0.83) + 0.0010 * nextSignedUnit());
        this.lastGyro[2] = (float) (0.0014 * Math.sin(phase * 0.61) + 0.0008 * nextSignedUnit());
        double dtSec = 0.20;
        this.pitchRad = clamp(this.pitchRad + this.lastGyro[0] * dtSec, -1.25, 1.25);
        this.rollRad = clamp(this.rollRad + this.lastGyro[1] * dtSec, -1.00, 1.00);
        this.yawRad += this.lastGyro[2] * dtSec;
        recomputeGravityFromAngles();
        this.lastLinear[0] = (float) (0.011 * Math.sin(phase * 1.3) + 0.005 * nextSignedUnit());
        this.lastLinear[1] = (float) (0.009 * Math.cos(phase * 1.1) + 0.005 * nextSignedUnit());
        this.lastLinear[2] = (float) (0.013 * Math.sin(phase * 0.9) + 0.006 * nextSignedUnit());
    }

    public synchronized float[] nextValues(int sensorType) {
        Deque<SensorSample> ring = this.replayRings.get(sensorType);
        if (ring != null && !ring.isEmpty()) {
            SensorSample sample = ring.removeFirst();
            ring.addLast(sample);
            float[] base = sample.values().clone();
            if (base.length >= 3) {
                for (int i = 0; i < 3; i++) {
                    base[i] += (float) (0.0018 * nextSignedUnit());
                }
            }
            if (sensorType == TYPE_ACCELEROMETER || sensorType == TYPE_GRAVITY) {
                syncAnglesFromGravity(base);
            }
            return base;
        }
        advanceStep();
        return switch (sensorType) {
            case TYPE_ACCELEROMETER -> new float[] {
                    this.lastGravity[0] + this.lastLinear[0],
                    this.lastGravity[1] + this.lastLinear[1],
                    this.lastGravity[2] + this.lastLinear[2]
            };
            case TYPE_GRAVITY -> this.lastGravity.clone();
            case TYPE_LINEAR_ACCELERATION -> this.lastLinear.clone();
            case TYPE_GYROSCOPE -> this.lastGyro.clone();
            case TYPE_MAGNETIC_FIELD -> new float[] {
                    this.baseMag[0] + (float) (0.12 * nextSignedUnit()),
                    this.baseMag[1] + (float) (0.12 * nextSignedUnit()),
                    this.baseMag[2] + (float) (0.12 * nextSignedUnit())
            };
            case TYPE_ROTATION_VECTOR, TYPE_GAME_ROTATION_VECTOR -> computeQuaternion();
            default -> new float[] {
                    (float) Math.toDegrees(this.yawRad),
                    (float) Math.toDegrees(this.pitchRad),
                    (float) Math.toDegrees(this.rollRad)
            };
        };
    }

    public synchronized String accelJson() {
        float[] v = nextValues(TYPE_ACCELEROMETER);
        return String.format(Locale.US, "[%.3f,%.3f,%.3f]", v[0], v[1], v.length > 2 ? v[2] : 9.78f);
    }

    public synchronized float[] orientationDegrees() {
        float[] v = nextValues(TYPE_ACCELEROMETER);
        double pitchDeg = Math.toDegrees(Math.atan2(v[1], Math.sqrt(v[0] * v[0] + v[2] * v[2])));
        double rollDeg = Math.toDegrees(Math.atan2(-v[0], Math.max(0.2, Math.abs(v[2]))));
        double azDeg = ((Math.toDegrees(this.yawRad) % 360.0) + 360.0) % 360.0;
        return new float[] { (float) azDeg, (float) pitchDeg, (float) rollDeg };
    }

    public static List<SensorDescriptor> buildSensors(DeviceProfileConfig p) {
        if (p != null && p.sensors != null && !p.sensors.isEmpty()) {
            return p.sensors;
        }
        List<SensorDescriptor> out = new ArrayList<>();
        List<String> inv = p != null ? p.effectiveSensorInventory() : List.of();
        for (int i = 0; i < inv.size(); i++) {
            String raw = inv.get(i);
            if (raw == null || raw.isBlank()) {
                continue;
            }
            SensorDescriptor desc = descriptorFromName(i + 1, raw.trim());
            out.add(desc);
        }
        return out;
    }

    public static SensorDescriptor descriptorFromName(int handle, String name) {
        String low = name.toLowerCase(Locale.ROOT);
        int type = TYPE_ACCELEROMETER;
        float maxRange = 78.4532f;
        float resolution = 0.002393f;
        float power = 0.17f;
        int minDelay = 2500;
        int fifo = 10000;
        if (low.contains("linear_accel") || low.contains("linear accel")) {
            type = TYPE_LINEAR_ACCELERATION;
            power = 0.72f;
            minDelay = 5000;
        } else if (low.contains("gravity")) {
            type = TYPE_GRAVITY;
            maxRange = 19.6133f;
            power = 0.72f;
            minDelay = 5000;
        } else if (low.contains("game rotation") || low.contains("game_rotation")) {
            type = TYPE_GAME_ROTATION_VECTOR;
            maxRange = 1.0f;
            resolution = 5.0e-5f;
            power = 0.72f;
            minDelay = 5000;
        } else if (low.contains("geomag")) {
            type = TYPE_GEOMAGNETIC_ROTATION_VECTOR;
            maxRange = 1.0f;
            resolution = 5.0e-5f;
            power = 0.55f;
            minDelay = 10000;
        } else if (low.contains("rotation vector") || low.contains("rotation_vector")) {
            type = TYPE_ROTATION_VECTOR;
            maxRange = 1.0f;
            resolution = 5.0e-5f;
            power = 1.82f;
            minDelay = 5000;
        } else if (low.contains("gyro")) {
            type = low.contains("uncalib") ? TYPE_GYROSCOPE_UNCALIBRATED : TYPE_GYROSCOPE;
            maxRange = 34.9066f;
            resolution = 0.001065f;
            power = 0.55f;
        } else if (low.contains("magnet") || low.contains("compass")) {
            type = low.contains("uncalib") ? TYPE_MAGNETIC_FIELD_UNCALIBRATED : TYPE_MAGNETIC_FIELD;
            maxRange = 4912.0f;
            resolution = 0.15f;
            power = 1.10f;
            minDelay = 10000;
        } else if (low.contains("device_orient")) {
            type = TYPE_DEVICE_ORIENTATION;
            maxRange = 3.0f;
            resolution = 1.0f;
            power = 0.20f;
            minDelay = 0;
        } else if (low.contains("orient")) {
            type = TYPE_ORIENTATION;
            maxRange = 360.0f;
            resolution = 0.01f;
            power = 1.80f;
            minDelay = 5000;
        } else if (low.contains("light")) {
            type = TYPE_LIGHT;
            maxRange = 43000.0f;
            resolution = 1.0f;
            power = 0.15f;
            minDelay = 0;
        } else if (low.contains("baro") || low.contains("press")) {
            type = TYPE_PRESSURE;
            maxRange = 1200.0f;
            resolution = 0.01f;
            power = 0.05f;
            minDelay = 20000;
        } else if (low.contains("prox")) {
            type = TYPE_PROXIMITY;
            maxRange = 5.0f;
            resolution = 5.0f;
            power = 0.12f;
            minDelay = 0;
        } else if (low.contains("uncalib")) {
            type = TYPE_ACCELEROMETER_UNCALIBRATED;
        }
        return new SensorDescriptor(handle, type, name, inferVendor(name), maxRange, resolution, power, minDelay, fifo);
    }

    public static String stringTypeFor(int type) {
        return switch (type) {
            case TYPE_ACCELEROMETER -> "android.sensor.accelerometer";
            case TYPE_MAGNETIC_FIELD -> "android.sensor.magnetic_field";
            case TYPE_ORIENTATION -> "android.sensor.orientation";
            case TYPE_GYROSCOPE -> "android.sensor.gyroscope";
            case TYPE_LIGHT -> "android.sensor.light";
            case TYPE_PRESSURE -> "android.sensor.pressure";
            case TYPE_PROXIMITY -> "android.sensor.proximity";
            case TYPE_GRAVITY -> "android.sensor.gravity";
            case TYPE_LINEAR_ACCELERATION -> "android.sensor.linear_acceleration";
            case TYPE_ROTATION_VECTOR -> "android.sensor.rotation_vector";
            case TYPE_MAGNETIC_FIELD_UNCALIBRATED -> "android.sensor.magnetic_field_uncalibrated";
            case TYPE_GAME_ROTATION_VECTOR -> "android.sensor.game_rotation_vector";
            case TYPE_GYROSCOPE_UNCALIBRATED -> "android.sensor.gyroscope_uncalibrated";
            case TYPE_SIGNIFICANT_MOTION -> "android.sensor.significant_motion";
            case TYPE_STEP_DETECTOR -> "android.sensor.step_detector";
            case TYPE_STEP_COUNTER -> "android.sensor.step_counter";
            case TYPE_GEOMAGNETIC_ROTATION_VECTOR -> "android.sensor.geomagnetic_rotation_vector";
            case TYPE_DEVICE_ORIENTATION -> "android.sensor.device_orientation";
            case TYPE_ACCELEROMETER_UNCALIBRATED -> "android.sensor.accelerometer_uncalibrated";
            default -> "android.sensor.custom";
        };
    }

    private float[] computeQuaternion() {
        double cy = Math.cos(this.yawRad * 0.5);
        double sy = Math.sin(this.yawRad * 0.5);
        double cp = Math.cos(this.pitchRad * 0.5);
        double sp = Math.sin(this.pitchRad * 0.5);
        double cr = Math.cos(this.rollRad * 0.5);
        double sr = Math.sin(this.rollRad * 0.5);
        return new float[] {
                (float) (sr * cp * cy - cr * sp * sy),
                (float) (cr * sp * cy + sr * cp * sy),
                (float) (cr * cp * sy - sr * sp * cy),
                (float) (cr * cp * cy + sr * sp * sy),
                0.04f
        };
    }

    private double nextSignedUnit() {
        long z = (this.prngState += 0x9E3779B97F4A7C15L);
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        z = z ^ (z >>> 31);
        return ((z >>> 11) * 0x1.0p-53) * 2.0 - 1.0;
    }

    private static double clamp(double v, double lo, double hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static String inferVendor(String name) {
        String up = name == null ? "" : name.toUpperCase(Locale.ROOT);
        if (up.startsWith("LSM6") || up.startsWith("LPS")) return "STMicroelectronics";
        if (up.startsWith("ICM") || up.startsWith("ICP") || up.startsWith("MPU")) return "TDK-Invensense";
        if (up.startsWith("AK09")) return "AKM";
        if (up.startsWith("QMC")) return "QST";
        if (up.startsWith("MMC")) return "MEMSIC";
        if (up.startsWith("TCS") || up.startsWith("TMD")) return "ams AG";
        if (up.startsWith("BMP") || up.startsWith("BMI") || up.startsWith("BMA")) return "BOSCH";
        if (up.startsWith("STK")) return "Sensortek";
        if (up.contains("GRAVITY") || up.contains("LINEAR") || up.contains("GAME")) return "QTI";
        if (up.contains("ORIENT") || up.contains("ROTATION")) return "xiaomi";
        return "AOSP";
    }
}
