package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DalvikVM64;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmMethod;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.sun.jna.Pointer;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import unicorn.UnicornConst;

public final class NpthDlVirtualModule extends VirtualModule<VM> implements HookListener {
    private static final int ELF_MAP_SIZE = 0x4000;
    public static final int ELF_RX_SIZE = 0x2000;
    private static final List<String> LINKER_FUNC_SYMBOLS = List.of(
            "dlopen",
            "dlsym",
            "dlclose",
            "dlerror",
            "dladdr",
            "__dl_dlopen",
            "__dl_dlsym",
            "__dl_dladdr",
            "__loader_dlopen",
            "__loader_dlsym",
            "__loader_dladdr",
            "__dl__Z15solist_get_headv",
            "__dl__Z17solist_get_somainv",
            "rtld_db_dlactivity",
            "__dl__ZNK6soinfo12get_realpathEv"
    );
    private static final List<String> LINKER_DATA_SYMBOLS = List.of(
            "__dl__ZL6solist",
            "__dl__ZL6somain",
            "__dl__ZL4vdso",
            "__dl__ZL18g_soinfo_allocator",
            "__dl_g_ld_debug_verbosity"
    );

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int ART_METHOD_STRIDE = 0x20;
    private static final int ART_ARENA_SIZE = 0x4000;
    private static final long JNI_OFF_GET_STRING_CHARS = 0x528L;
    private static final long JNI_OFF_RELEASE_STRING_CHARS = 0x530L;
    private static final long JNI_OFF_GET_STRING_UTF_CHARS = 0x548L;
    private static final long JNI_OFF_RELEASE_STRING_UTF_CHARS = 0x550L;

    private Map<Long, Module> handleToModule;
    private Map<Long, String> handleToVirtualLib;
    private Map<String, Long> virtualSymbols;
    private AtomicLong nextFakeHandle;
    private AtomicLong dlopenCount;
    private AtomicLong dlsymCount;
    private volatile long linkerBase;
    private volatile long linkerSize;
    private volatile byte[] linkerElfImage;
    private volatile long randSvcAddr;

    public NpthDlVirtualModule(Emulator<?> emulator, VM vm) {
        super(emulator, vm, "libnpth_dl.so");
    }

    private void ensureMapsInitialized() {
        if (this.virtualSymbols == null) {
            this.handleToModule = new ConcurrentHashMap<>();
            this.handleToVirtualLib = new ConcurrentHashMap<>();
            this.virtualSymbols = new ConcurrentHashMap<>();
            this.nextFakeHandle = new AtomicLong(0x75409000L);
            this.dlopenCount = new AtomicLong(0);
            this.dlsymCount = new AtomicLong(0);
            this.linkerElfImage = new byte[0];
        }
    }

    public byte[] getLinkerElfImage() {
        return this.linkerElfImage != null ? this.linkerElfImage : new byte[0];
    }

    public long getLinkerBase() {
        return this.linkerBase;
    }

    public long getLinkerSize() {
        return this.linkerSize;
    }

    public void registerVirtualSymbol(String symbolName, long address) {
        ensureMapsInitialized();
        if (symbolName != null && !symbolName.isBlank() && address != 0L) {
            this.virtualSymbols.put(symbolName.trim(), address);
        }
    }

    public void unregisterVirtualSymbol(String symbolName) {
        if (this.virtualSymbols != null && symbolName != null) {
            this.virtualSymbols.remove(symbolName.trim());
        }
    }

    @Override
    protected void onInitialize(Emulator<?> emulator, VM vm, Map<String, UnidbgPointer> symbols) {
        ensureMapsInitialized();
        SvcMemory svcMemory = emulator.getSvcMemory();
        initLinkerVirtualElf(emulator, svcMemory);
        this.randSvcAddr = svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emu) {
                return SECURE_RANDOM.nextInt() & 0x7FFFFFFFL;
            }
        }).peer;
        emulator.getMemory().addHookListener(this);

        symbols.put("npth_dlopen", svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emu) {
                Pointer filenamePtr = emu.getContext().getPointerArg(0);
                String filename = filenamePtr != null ? filenamePtr.getString(0) : "";
                dlopenCount.incrementAndGet();
                return resolveModuleHandle(emu, filename);
            }
        }));

        symbols.put("npth_dlsym", svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emu) {
                RegisterContext ctx = emu.getContext();
                long handle = ctx.getLongArg(0);
                Pointer symPtr = ctx.getPointerArg(1);
                String symName = symPtr != null ? symPtr.getString(0) : "";
                dlsymCount.incrementAndGet();
                return resolveSymbolAddress(emu, handle, symName);
            }
        }));
    }

    @Override
    public long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
        if (symbolName == null || libraryName == null) {
            return 0L;
        }
        if (("rand".equals(symbolName) || "lrand48".equals(symbolName)) && this.randSvcAddr != 0L) {
            return this.randSvcAddr;
        }
        String lib = libraryName.toLowerCase();
        if (lib.contains("linker") || lib.contains("libdl") || lib.contains("libart")) {
            Long addr = this.virtualSymbols.get(symbolName);
            if (addr != null) {
                return addr;
            }
        }
        return 0L;
    }

    public static void installArtMethodBridge(
            Emulator<?> emu,
            VM vm,
            Supplier<DeviceProfileConfig> profileSupplier,
            JniMockContext jniCtx
    ) {
        if (!(vm instanceof DalvikVM64 dvm64)) {
            return;
        }
        Pointer rawEnv = dvm64.getJNIEnv();
        if (!(rawEnv instanceof UnidbgPointer envPtr)) {
            return;
        }
        Pointer rawFuncs = envPtr.getPointer(0L);
        if (!(rawFuncs instanceof UnidbgPointer jniFuncs)) {
            return;
        }
        ArtMethodBridge bridge = new ArtMethodBridge(emu, dvm64, profileSupplier, jniCtx);
        SvcMemory svcMem = emu.getSvcMemory();
        installExceptionAwareFindClass(dvm64, jniFuncs, svcMem);
        installHighVaStringJniBridge(dvm64, jniFuncs, svcMem);
        jniFuncs.setPointer(0x108L, svcMem.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                long ptr = bridge.resolveMethodId(e, false);
                if (ptr == 0L) {
                    throwJniMissingError(dvm64, "java/lang/NoSuchMethodError", "GetMethodID");
                }
                return ptr;
            }
        }));
        jniFuncs.setPointer(0x388L, svcMem.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                long ptr = bridge.resolveMethodId(e, true);
                if (ptr == 0L) {
                    throwJniMissingError(dvm64, "java/lang/NoSuchMethodError", "GetStaticMethodID");
                }
                return ptr;
            }
        }));
    }

    private static void installHighVaStringJniBridge(DalvikVM64 dvm64, UnidbgPointer jniFuncs, SvcMemory svcMem) {
        final Map<Long, com.github.unidbg.memory.MemoryBlock> allocatedStringBlocks =
                new ConcurrentHashMap<>();
        jniFuncs.setPointer(JNI_OFF_GET_STRING_UTF_CHARS, svcMem.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                RegisterContext ctx = e.getContext();
                UnidbgPointer strPtr = ctx.getPointerArg(1);
                UnidbgPointer isCopy = ctx.getPointerArg(2);
                if (strPtr == null) {
                    return 0L;
                }
                DvmObject<?> obj = dvm64.getObject(strPtr.toIntPeer());
                if (!(obj instanceof StringObject so) || so.getValue() == null) {
                    return 0L;
                }
                byte[] utf8 = so.getValue().getBytes(StandardCharsets.UTF_8);
                byte[] nul = Arrays.copyOf(utf8, utf8.length + 1);
                UnidbgPointer mem = allocIndependentStringBlock(e, nul.length, allocatedStringBlocks);
                if (mem == null) {
                    return 0L;
                }
                if (isCopy != null) {
                    isCopy.setByte(0L, (byte) 1);
                }
                mem.write(0L, nul, 0, nul.length);
                return mem.peer;
            }
        }));
        jniFuncs.setPointer(JNI_OFF_GET_STRING_CHARS, svcMem.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                RegisterContext ctx = e.getContext();
                UnidbgPointer strPtr = ctx.getPointerArg(1);
                UnidbgPointer isCopy = ctx.getPointerArg(2);
                if (strPtr == null) {
                    return 0L;
                }
                DvmObject<?> obj = dvm64.getObject(strPtr.toIntPeer());
                if (!(obj instanceof StringObject so) || so.getValue() == null) {
                    return 0L;
                }
                char[] chars = so.getValue().toCharArray();
                ByteBuffer bb = ByteBuffer.allocate(chars.length * 2 + 2).order(ByteOrder.LITTLE_ENDIAN);
                for (char ch : chars) {
                    bb.putChar(ch);
                }
                bb.putShort((short) 0);
                byte[] u16 = bb.array();
                UnidbgPointer mem = allocIndependentStringBlock(e, u16.length, allocatedStringBlocks);
                if (mem == null) {
                    return 0L;
                }
                if (isCopy != null) {
                    isCopy.setByte(0L, (byte) 1);
                }
                mem.write(0L, u16, 0, u16.length);
                return mem.peer;
            }
        }));
        Arm64Svc releaseSvc = new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                UnidbgPointer ptr = e.getContext().getPointerArg(2);
                if (ptr != null) {
                    com.github.unidbg.memory.MemoryBlock block = allocatedStringBlocks.remove(ptr.peer);
                    if (block != null) {
                        block.free();
                    }
                }
                return 0L;
            }
        };
        jniFuncs.setPointer(JNI_OFF_RELEASE_STRING_UTF_CHARS, svcMem.registerSvc(releaseSvc));
        jniFuncs.setPointer(JNI_OFF_RELEASE_STRING_CHARS, svcMem.registerSvc(releaseSvc));
    }

    private static UnidbgPointer allocIndependentStringBlock(
            Emulator<?> e,
            int len,
            Map<Long, com.github.unidbg.memory.MemoryBlock> allocatedStringBlocks) {
        if (len <= 0) {
            return null;
        }
        com.github.unidbg.memory.MemoryBlock block = e.getMemory().malloc(len, true);
        if (block == null || block.getPointer() == null) {
            return null;
        }
        UnidbgPointer ptr = block.getPointer();
        allocatedStringBlocks.put(ptr.peer, block);
        return ptr;
    }

    private static void installExceptionAwareFindClass(DalvikVM64 dvm64, Pointer jniFuncs, SvcMemory svcMem) {
        for (String missing : List.of(
                "de/robv/android/xposed/XposedBridge",
                "de/robv/android/xposed/XposedHelpers",
                "com/saurik/substrate/MS",
                "com/scottyab/rootbeer/RootBeer",
                "top/canyie/pine/Pine",
                "com/nonexistent/GuardProbe4842")) {
            dvm64.addNotFoundClass(missing);
        }
        jniFuncs.setPointer(0x30L, svcMem.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                Pointer namePtr = e.getContext().getPointerArg(1);
                String clsName = namePtr != null ? namePtr.getString(0) : "";
                if (isMissingProbeClass(clsName)) {
                    throwJniMissingError(dvm64, "java/lang/NoClassDefFoundError", clsName);
                    return 0L;
                }
                DvmClass resolved = dvm64.resolveClass(clsName);
                return Integer.toUnsignedLong(resolved.hashCode());
            }
        }));
    }

    private static boolean isMissingProbeClass(String clsName) {
        if (clsName == null || clsName.isEmpty()) {
            return true;
        }
        String lower = clsName.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("xposed")
                || lower.contains("substrate")
                || lower.contains("frida")
                || lower.contains("magisk")
                || lower.contains("lsposed")
                || lower.contains("riru")
                || lower.contains("zygisk")
                || lower.contains("nonexistent")
                || lower.contains("guardprobe")
                || lower.contains("rootbeer")
                || lower.contains("canyie/pine");
    }

    private static void throwJniMissingError(DalvikVM64 dvm64, String errClass, String detail) {
        try {
            dvm64.throwException(dvm64.resolveClass(errClass).newObject(detail));
        } catch (Throwable ignored) {
        }
    }

    private static final class ArtMethodBridge {
        private static final Field CLASS_MAP_FIELD = field(BaseVM.class, "classMap");
        private static final Field STATIC_METHOD_MAP_FIELD = field(DvmClass.class, "staticMethodMap");
        private static final Field METHOD_MAP_FIELD = field(DvmClass.class, "methodMap");
        private static final Field NATIVES_MAP_FIELD = field(DvmClass.class, "nativesMap");
        private static final Field SUPER_CLASS_FIELD = field(DvmClass.class, "superClass");
        private static final Method GET_STATIC_METHOD_ID = method(DvmClass.class, "getStaticMethodID", String.class, String.class);
        private static final Method GET_METHOD_ID = method(DvmClass.class, "getMethodID", String.class, String.class);
        private static final Method GET_STATIC_METHOD = method(DvmClass.class, "getStaticMethod", int.class);
        private static final Method GET_METHOD = method(DvmClass.class, "getMethod", int.class);

        private final Emulator<?> emu;
        private final BaseVM vm;
        private final Supplier<DeviceProfileConfig> profileSupplier;
        private final JniMockContext jniCtx;
        private final Map<String, Long> ptrBySig = new ConcurrentHashMap<>();
        private UnidbgPointer arenaPage;
        private int arenaOffset = ART_ARENA_SIZE;

        ArtMethodBridge(Emulator<?> emu, BaseVM vm, Supplier<DeviceProfileConfig> profileSupplier, JniMockContext jniCtx) {
            this.emu = emu;
            this.vm = vm;
            this.profileSupplier = profileSupplier;
            this.jniCtx = jniCtx;
        }

        synchronized long resolveMethodId(Emulator<?> e, boolean isStatic) {
            RegisterContext ctx = e.getContext();
            UnidbgPointer clsPtr = ctx.getPointerArg(1);
            Pointer namePtr = ctx.getPointerArg(2);
            Pointer sigPtr = ctx.getPointerArg(3);
            if (clsPtr == null || namePtr == null || sigPtr == null) {
                return 0L;
            }
            Map<Integer, DvmClass> classMap = getField(CLASS_MAP_FIELD, vm);
            DvmClass cls = classMap != null ? classMap.get(clsPtr.toIntPeer()) : null;
            if (cls == null) {
                return 0L;
            }
            String methodName = namePtr.getString(0);
            String sig = sigPtr.getString(0);
            int origHash = invokeId(cls, isStatic ? GET_STATIC_METHOD_ID : GET_METHOD_ID, methodName, sig);
            if (origHash == 0) {
                return 0L;
            }
            DvmMethod dm = invokeMethod(cls, isStatic ? GET_STATIC_METHOD : GET_METHOD, origHash);
            if (dm == null) {
                return origHash & 0xFFFFFFFFL;
            }
            long artPtr = ensureArtSlot(cls, dm, isStatic, methodName, sig);
            if (artPtr == 0L) {
                return origHash & 0xFFFFFFFFL;
            }
            DeviceProfileConfig p = this.profileSupplier != null ? this.profileSupplier.get() : null;
            boolean encodeArtId = p == null || p.sdkInt >= 30;
            return encodeArtId ? (artPtr | 1L) : artPtr;
        }

        private long ensureArtSlot(DvmClass cls, DvmMethod dm, boolean isStatic, String name, String sig) {
            String key = cls.getClassName() + "|" + isStatic + "|" + name + sig;
            Long existing = ptrBySig.get(key);
            if (existing != null) {
                return existing;
            }
            if (arenaPage == null || arenaOffset + ART_METHOD_STRIDE > ART_ARENA_SIZE) {
                UnidbgPointer page = emu.getMemory().mmap(ART_ARENA_SIZE, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
                if (page == null) {
                    return 0L;
                }
                arenaPage = page;
                arenaOffset = 0;
            }
            long artPtr = arenaPage.peer + arenaOffset;
            arenaOffset += ART_METHOD_STRIDE;

            long nativeEntry = findNativeEntry(cls, name + sig);
            int accFlags = isStatic ? 0x19 : 0x801;
            if (nativeEntry != 0L) {
                accFlags |= 0x100;
            }
            ByteBuffer bb = ByteBuffer.allocate(ART_METHOD_STRIDE).order(ByteOrder.LITTLE_ENDIAN);
            bb.putInt(0, 0x7000_0001);
            bb.putInt(4, accFlags);
            bb.putShort(8, (short) 0);
            bb.putShort(10, (short) 1);
            bb.putLong(16, nativeEntry);
            bb.putLong(24, nativeEntry);
            emu.getBackend().mem_write(artPtr, bb.array());

            Map<Integer, DvmMethod> map = getField(isStatic ? STATIC_METHOD_MAP_FIELD : METHOD_MAP_FIELD, cls);
            if (map != null) {
                map.put((int) artPtr, dm);
                map.put((int) (artPtr | 1L), dm);
            }
            if (jniCtx != null) {
                jniCtx.recordArtMethodPtr(dm, artPtr);
            }
            ptrBySig.put(key, artPtr);
            return artPtr;
        }

        private static long findNativeEntry(DvmClass cls, String key) {
            DvmClass cur = cls;
            while (cur != null) {
                Map<String, UnidbgPointer> natives = getField(NATIVES_MAP_FIELD, cur);
                if (natives != null) {
                    UnidbgPointer ptr = natives.get(key);
                    if (ptr != null && ptr.peer != 0L) {
                        return ptr.peer;
                    }
                }
                cur = getField(SUPER_CLASS_FIELD, cur);
            }
            return 0L;
        }

        private static Field field(Class<?> cls, String name) {
            try {
                Field f = cls.getDeclaredField(name);
                f.setAccessible(true);
                return f;
            } catch (Throwable ignored) {
                return null;
            }
        }

        private static Method method(Class<?> cls, String name, Class<?>... params) {
            try {
                Method m = cls.getDeclaredMethod(name, params);
                m.setAccessible(true);
                return m;
            } catch (Throwable ignored) {
                return null;
            }
        }

        @SuppressWarnings("unchecked")
        private static <T> T getField(Field f, Object target) {
            if (f == null || target == null) {
                return null;
            }
            try {
                return (T) f.get(target);
            } catch (Throwable ignored) {
                return null;
            }
        }

        private static int invokeId(DvmClass cls, Method m, String name, String sig) {
            if (m == null) {
                return 0;
            }
            try {
                Object res = m.invoke(cls, name, sig);
                return res instanceof Integer i ? i : 0;
            } catch (Throwable ignored) {
                return 0;
            }
        }

        private static DvmMethod invokeMethod(DvmClass cls, Method m, int id) {
            if (m == null) {
                return null;
            }
            try {
                Object res = m.invoke(cls, id);
                return res instanceof DvmMethod dm ? dm : null;
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    private long resolveModuleHandle(Emulator<?> emu, String filename) {
        if (filename == null || filename.isEmpty()) {
            return 0L;
        }
        String shortName = filename.contains("/") ? filename.substring(filename.lastIndexOf('/') + 1) : filename;
        String baseName = shortName.endsWith(".so") ? shortName.substring(0, shortName.length() - 3) : shortName;
        Memory mem = emu.getMemory();
        Module mod = mem.findModule(baseName);
        if (mod == null) {
            mod = mem.findModule(filename);
        }
        if (mod != null) {
            long h = mod.base != 0L ? mod.base : nextFakeHandle.getAndAdd(0x1000L);
            handleToModule.put(h, mod);
            return h;
        }
        if (shortName.contains("linker64") || shortName.equals("linker") || shortName.contains("libart")) {
            long h = this.linkerBase != 0L ? this.linkerBase : nextFakeHandle.getAndAdd(0x1000L);
            handleToVirtualLib.put(h, shortName);
            return h;
        }
        return 0L;
    }

    private long resolveSymbolAddress(Emulator<?> emu, long handle, String symName) {
        if (symName == null || symName.isEmpty()) {
            return 0L;
        }
        Module mod = handleToModule.get(handle);
        if (mod != null) {
            Symbol sym = mod.findSymbolByName(symName, false);
            if (sym != null) {
                return sym.getAddress();
            }
        }
        if (handleToVirtualLib.containsKey(handle) || handle == this.linkerBase) {
            Long vAddr = this.virtualSymbols.get(symName);
            if (vAddr != null) {
                return vAddr;
            }
        }
        try {
            Symbol globalSym = emu.getMemory().dlsym(handle, symName);
            if (globalSym != null) {
                return globalSym.getAddress();
            }
        } catch (Throwable ignored) {
        }
        Long fallback = this.virtualSymbols.get(symName);
        return fallback != null ? fallback : 0L;
    }

    private void initLinkerVirtualElf(Emulator<?> emu, SvcMemory svcMemory) {
        Memory mem = emu.getMemory();
        UnidbgPointer region = mem.mmap(
                ELF_MAP_SIZE,
                UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        if (region == null) {
            return;
        }
        long base = region.peer;
        UnidbgPointer soinfoArena = svcMemory.allocate(4096, "linker_soinfo_arena");
        UnidbgPointer appPathStr = svcMemory.allocate(64, "linker_app_realpath");
        long solistAddr = base + 0x2080L;
        long somainAddr = solistAddr + 0x400L;
        long vdsoAddr = solistAddr + 0x800L;
        long allocatorAddr = solistAddr + 0xC00L;
        if (soinfoArena != null) {
            byte[] zeros = new byte[4096];
            soinfoArena.write(0, zeros, 0, zeros.length);
            solistAddr = soinfoArena.peer;
            somainAddr = solistAddr + 0x400L;
            vdsoAddr = solistAddr + 0x800L;
            allocatorAddr = solistAddr + 0xC00L;
            soinfoArena.setLong(0x28L, somainAddr);
            soinfoArena.setLong(0x400L + 0x28L, vdsoAddr);
            soinfoArena.setLong(0xC00L, 0x400L);
        }
        long appPathAddr = appPathStr != null ? appPathStr.peer : solistAddr;
        if (appPathStr != null) {
            byte[] pBytes = "/system/bin/app_process64\0".getBytes(StandardCharsets.UTF_8);
            appPathStr.write(0, pBytes, 0, pBytes.length);
        }

        Map<String, Long> symTargets = buildLinkerFuncTargets(svcMemory, solistAddr, appPathAddr);
        Map<String, Long> dataValues = new LinkedHashMap<>();
        dataValues.put("__dl__ZL6solist", solistAddr);
        dataValues.put("__dl__ZL6somain", somainAddr);
        dataValues.put("__dl__ZL4vdso", vdsoAddr);
        dataValues.put("__dl__ZL18g_soinfo_allocator", allocatorAddr);
        dataValues.put("__dl_g_ld_debug_verbosity", 0L);

        byte[] elf = buildMinimalLinkerElf64(base, symTargets, dataValues, this.virtualSymbols);
        region.write(0, elf, 0, elf.length);
        mem.mprotect(base, ELF_RX_SIZE, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
        mem.mprotect(
                base + ELF_RX_SIZE,
                ELF_MAP_SIZE - ELF_RX_SIZE,
                UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        this.linkerBase = base;
        this.linkerSize = ELF_MAP_SIZE;
        this.linkerElfImage = elf;
    }

    private Map<String, Long> buildLinkerFuncTargets(SvcMemory svcMemory, long solistAddr, long appPathAddr) {
        long dlopenSvc = svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                Pointer p = e.getContext().getPointerArg(0);
                return resolveModuleHandle(e, p == null ? "" : p.getString(0));
            }
        }).peer;
        long dlsymSvc = svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                RegisterContext c = e.getContext();
                Pointer s = c.getPointerArg(1);
                return resolveSymbolAddress(e, c.getLongArg(0), s == null ? "" : s.getString(0));
            }
        }).peer;
        long retNullSvc = svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                return 0L;
            }
        }).peer;
        long solistSvc = svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                return solistAddr;
            }
        }).peer;
        long realpathSvc = svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> e) {
                return appPathAddr;
            }
        }).peer;

        Map<String, Long> symTargets = new LinkedHashMap<>();
        for (String sym : LINKER_FUNC_SYMBOLS) {
            if (sym.contains("solist_get_")) {
                symTargets.put(sym, solistSvc);
            } else if (sym.contains("get_realpath")) {
                symTargets.put(sym, realpathSvc);
            } else if (sym.contains("dlopen")) {
                symTargets.put(sym, dlopenSvc);
            } else if (sym.contains("dlsym")) {
                symTargets.put(sym, dlsymSvc);
            } else {
                symTargets.put(sym, retNullSvc);
            }
        }
        return symTargets;
    }

    private static byte[] buildMinimalLinkerElf64(
            long base,
            Map<String, Long> funcTargets,
            Map<String, Long> dataValues,
            Map<String, Long> outVirtualAddrs
    ) {
        byte[] img = new byte[ELF_MAP_SIZE];
        ByteBuffer bb = ByteBuffer.wrap(img).order(ByteOrder.LITTLE_ENDIAN);

        int phOff = 64;
        int phCount = 3;
        int dynOff = 0x120;
        int hashOff = 0x200;
        int dynstrOff = 0x300;
        int strtabOff = 0x580;
        int dynsymOff = 0x800;
        int symtabOff = 0xB00;
        int rodataOff = 0xE00;
        int shstrtabOff = 0xE80;
        int trampOff = 0x1000;
        int dataOff = 0x2000;
        int shOff = 0x2200;

        byte[] strTab = buildStrTab(funcTargets, dataValues);
        System.arraycopy(strTab, 0, img, dynstrOff, strTab.length);
        System.arraycopy(strTab, 0, img, strtabOff, strTab.length);

        byte[] roBytes = "/system/bin/linker64\0".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(roBytes, 0, img, rodataOff, roBytes.length);

        byte[] shstr = "\0.text\0.data\0.rodata\0.dynsym\0.dynstr\0.symtab\0.strtab\0.shstrtab\0".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(shstr, 0, img, shstrtabOff, shstr.length);

        int nSym = populateLinkerSymbols(bb, base, funcTargets, dataValues, dynstrOff, img, dynsymOff, symtabOff, trampOff, dataOff, outVirtualAddrs);
        writeElfHashAndDyn(bb, dynOff, hashOff, dynstrOff, strTab.length, dynsymOff, nSym);

        bb.put(0, (byte) 0x7F).put(1, (byte) 'E').put(2, (byte) 'L').put(3, (byte) 'F');
        bb.put(4, (byte) 2).put(5, (byte) 1).put(6, (byte) 1);
        bb.putShort(16, (short) 3);
        bb.putShort(18, (short) 183);
        bb.putInt(20, 1);
        bb.putLong(24, trampOff);
        bb.putLong(32, phOff);
        bb.putLong(40, shOff);
        bb.putShort(52, (short) 64);
        bb.putShort(54, (short) 56);
        bb.putShort(56, (short) phCount);
        bb.putShort(58, (short) 64);
        bb.putShort(60, (short) 9);
        bb.putShort(62, (short) 8);

        writePhdr(bb, phOff, 1, 5, 0L, 0L, ELF_RX_SIZE, ELF_RX_SIZE, 0x1000L);
        writePhdr(bb, phOff + 56, 1, 6, ELF_RX_SIZE, ELF_RX_SIZE, ELF_MAP_SIZE - ELF_RX_SIZE, ELF_MAP_SIZE - ELF_RX_SIZE, 0x1000L);
        writePhdr(bb, phOff + 112, 2, 6, dynOff, dynOff, 8 * 16, 8 * 16, 8L);

        int symBytes = nSym * 24;
        writeShdr(bb, shOff, 0, 0, 0L, 0L, 0L, 0L, 0, 0, 0L, 0L);
        writeShdr(bb, shOff + 64, 1, 1, 6L, trampOff, trampOff, 0xF00L, 0, 0, 16L, 0L);
        writeShdr(bb, shOff + 128, 7, 1, 3L, dataOff, dataOff, 0x100L, 0, 0, 8L, 0L);
        writeShdr(bb, shOff + 192, 13, 1, 2L, rodataOff, rodataOff, 0x80L, 0, 0, 8L, 0L);
        writeShdr(bb, shOff + 256, 21, 11, 2L, dynsymOff, dynsymOff, symBytes, 5, 1, 8L, 24L);
        writeShdr(bb, shOff + 320, 29, 3, 2L, dynstrOff, dynstrOff, strTab.length, 0, 0, 1L, 0L);
        writeShdr(bb, shOff + 384, 37, 2, 0L, 0L, symtabOff, symBytes, 7, 1, 8L, 24L);
        writeShdr(bb, shOff + 448, 45, 3, 0L, 0L, strtabOff, strTab.length, 0, 0, 1L, 0L);
        writeShdr(bb, shOff + 512, 53, 3, 0L, 0L, shstrtabOff, shstr.length, 0, 0, 1L, 0L);
        return img;
    }

    private static byte[] buildStrTab(Map<String, Long> funcTargets, Map<String, Long> dataValues) {
        ByteArrayOutputStream strBos = new ByteArrayOutputStream();
        strBos.write(0);
        for (String name : funcTargets.keySet()) {
            byte[] nb = name.getBytes(StandardCharsets.UTF_8);
            strBos.write(nb, 0, nb.length);
            strBos.write(0);
        }
        for (String name : dataValues.keySet()) {
            byte[] nb = name.getBytes(StandardCharsets.UTF_8);
            strBos.write(nb, 0, nb.length);
            strBos.write(0);
        }
        return strBos.toByteArray();
    }

    private static int populateLinkerSymbols(
            ByteBuffer bb,
            long base,
            Map<String, Long> funcTargets,
            Map<String, Long> dataValues,
            int dynstrOff,
            byte[] img,
            int dynsymOff,
            int symtabOff,
            int trampOff,
            int dataOff,
            Map<String, Long> outVirtualAddrs
    ) {
        int idx = 1;
        int strCursor = 1;
        int funcIdx = 0;
        for (Map.Entry<String, Long> entry : funcTargets.entrySet()) {
            String sym = entry.getKey();
            int tOff = trampOff + funcIdx * 16;
            if ("rtld_db_dlactivity".equals(sym)) {
                bb.putInt(tOff, 0xd503201f);
                bb.putInt(tOff + 4, 0xd65f03c0);
                bb.putLong(tOff + 8, 0L);
            } else {
                bb.putInt(tOff, 0x58000049);
                bb.putInt(tOff + 4, 0xd61f0120);
                bb.putLong(tOff + 8, entry.getValue());
            }
            writeElf64Sym(bb, dynsymOff + idx * 24, strCursor, (byte) 0x12, (short) 1, tOff, 16L);
            outVirtualAddrs.put(sym, base + tOff);
            strCursor += sym.getBytes(StandardCharsets.UTF_8).length + 1;
            idx++;
            funcIdx++;
        }
        int dataIdx = 0;
        for (Map.Entry<String, Long> entry : dataValues.entrySet()) {
            String sym = entry.getKey();
            int dOff = dataOff + dataIdx * 8;
            bb.putLong(dOff, entry.getValue());
            writeElf64Sym(bb, dynsymOff + idx * 24, strCursor, (byte) 0x11, (short) 2, dOff, 8L);
            outVirtualAddrs.put(sym, base + dOff);
            strCursor += sym.getBytes(StandardCharsets.UTF_8).length + 1;
            idx++;
            dataIdx++;
        }
        System.arraycopy(img, dynsymOff, img, symtabOff, idx * 24);
        return idx;
    }

    private static void writeElf64Sym(
            ByteBuffer bb, int off, int stName, byte stInfo, short stShndx, long stValue, long stSize
    ) {
        bb.putInt(off, stName);
        bb.put(off + 4, stInfo);
        bb.put(off + 5, (byte) 0);
        bb.putShort(off + 6, stShndx);
        bb.putLong(off + 8, stValue);
        bb.putLong(off + 16, stSize);
    }

    private static void writeElfHashAndDyn(
            ByteBuffer bb, int dynOff, int hashOff, int strOff, int strLen, int symOff, int nSym
    ) {
        bb.putInt(hashOff, 1);
        bb.putInt(hashOff + 4, nSym);
        bb.putInt(hashOff + 8, 1);
        for (int i = 1; i < nSym - 1; i++) {
            bb.putInt(hashOff + 12 + i * 4, i + 1);
        }
        int d = dynOff;
        d = putDyn(bb, d, 4L, hashOff);
        d = putDyn(bb, d, 5L, strOff);
        d = putDyn(bb, d, 6L, symOff);
        d = putDyn(bb, d, 10L, strLen);
        d = putDyn(bb, d, 11L, 24L);
        putDyn(bb, d, 0L, 0L);
    }

    private static void writeShdr(
            ByteBuffer bb,
            int off,
            int name,
            int type,
            long flags,
            long addr,
            long offset,
            long size,
            int link,
            int info,
            long addralign,
            long entsize
    ) {
        bb.putInt(off, name);
        bb.putInt(off + 4, type);
        bb.putLong(off + 8, flags);
        bb.putLong(off + 16, addr);
        bb.putLong(off + 24, offset);
        bb.putLong(off + 32, size);
        bb.putInt(off + 40, link);
        bb.putInt(off + 44, info);
        bb.putLong(off + 48, addralign);
        bb.putLong(off + 56, entsize);
    }

    private static void writePhdr(
            ByteBuffer bb, int off, int type, int flags, long offset, long vaddr, long filesz, long memsz, long align
    ) {
        bb.putInt(off, type);
        bb.putInt(off + 4, flags);
        bb.putLong(off + 8, offset);
        bb.putLong(off + 16, vaddr);
        bb.putLong(off + 24, vaddr);
        bb.putLong(off + 32, filesz);
        bb.putLong(off + 40, memsz);
        bb.putLong(off + 48, align);
    }

    private static int putDyn(ByteBuffer bb, int off, long tag, long val) {
        bb.putLong(off, tag);
        bb.putLong(off + 8, val);
        return off + 16;
    }

    public long getDlopenCount() {
        return this.dlopenCount == null ? 0L : this.dlopenCount.get();
    }

    public long getDlsymCount() {
        return this.dlsymCount == null ? 0L : this.dlsymCount.get();
    }
}
