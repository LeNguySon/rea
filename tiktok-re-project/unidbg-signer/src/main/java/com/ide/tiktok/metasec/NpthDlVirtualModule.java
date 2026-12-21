package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;
import com.sun.jna.Pointer;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Virtual NDK Module for ByteDance's `libnpth_dl.so` (listed in DT_NEEDED of `libmetasec_ov.so`).
 * Implements `npth_dlopen(const char *filename, int flags)` and `npth_dlsym(void *handle, const char *symbol)`
 * using Unidbg Arm64Svc trampolines forwarding to `Memory.dlopen` and `Module.findSymbolByName`.
 */
public final class NpthDlVirtualModule extends VirtualModule<VM> {
    private final Map<Long, Module> handleToModule = new ConcurrentHashMap<>();
    private final AtomicLong nextFakeHandle = new AtomicLong(0x75409000L);
    private final AtomicLong dlopenCount = new AtomicLong(0);
    private final AtomicLong dlsymCount = new AtomicLong(0);

    public NpthDlVirtualModule(Emulator<?> emulator, VM vm) {
        super(emulator, vm, "libnpth_dl.so");
    }

    @Override
    protected void onInitialize(Emulator<?> emulator, VM vm, Map<String, UnidbgPointer> symbols) {
        SvcMemory svcMemory = emulator.getSvcMemory();

        symbols.put("npth_dlopen", svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emu) {
                RegisterContext ctx = emu.getContext();
                Pointer filenamePtr = ctx.getPointerArg(0);
                String filename = filenamePtr != null ? filenamePtr.getString(0) : "";
                dlopenCount.incrementAndGet();
                if (filename == null || filename.isEmpty()) {
                    return 0L;
                }
                String shortName = filename.contains("/")
                        ? filename.substring(filename.lastIndexOf('/') + 1)
                        : filename;
                if (shortName.endsWith(".so")) {
                    shortName = shortName.substring(0, shortName.length() - 3);
                }
                Memory mem = emu.getMemory();
                Module mod = mem.findModule(shortName);
                if (mod == null) {
                    mod = mem.findModule(filename);
                }
                if (mod != null) {
                    long h = mod.base != 0L ? mod.base : nextFakeHandle.getAndAdd(0x1000L);
                    handleToModule.put(h, mod);
                    return h;
                }
                return 0L;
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
                try {
                    Symbol globalSym = emu.getMemory().dlsym(handle, symName);
                    if (globalSym != null) {
                        return globalSym.getAddress();
                    }
                } catch (Throwable ignored) {
                }
                return 0L;
            }
        }));
    }

    public long getDlopenCount() {
        return this.dlopenCount.get();
    }

    public long getDlsymCount() {
        return this.dlsymCount.get();
    }
}
