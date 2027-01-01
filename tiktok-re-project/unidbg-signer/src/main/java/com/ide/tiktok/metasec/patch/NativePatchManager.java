package com.ide.tiktok.metasec.patch;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.hook.HookContext;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.hook.hookzz.Dobby;
import com.github.unidbg.pointer.UnidbgPointer;
import com.ide.tiktok.metasec.ApkVersionSignatureSpec;
import com.ide.tiktok.metasec.NpthDlVirtualModule;
import com.ide.tiktok.metasec.UnidbgAuditTraceLogger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Isolated Layer-2 Native Patch Manager for declarative, fail-closed, auditable binary patches.
 * Supports INLINE_ARM64 (MOVZ/MOVN X0; RET), HOOK_REPLACE (arm64_svc trampoline or Dobby),
 * and VIRTUAL_SYMBOL (registered on NpthDlVirtualModule). Defaults to 0 active patches.
 * Note: Dobby inline hooks cannot be unhooked in Unidbg 0.9.9 and are reported separately.
 */
public final class NativePatchManager {
    private static final int ARM64_RET = 0xD65F03C0;
    private static final int ARM64_LDR_X16_PC_8 = 0x58000050;
    private static final int ARM64_BR_X16 = 0xD61F0200;

    private record SavedBytes(String patchId, String mode, String targetSo, String target, long address, byte[] original) {}
    private record SavedVirtualSym(String patchId, String mode, String targetSo, String symbol, NpthDlVirtualModule mod) {}

    private final List<SavedBytes> savedPatches = new ArrayList<>();
    private final List<SavedVirtualSym> savedVirtualSyms = new ArrayList<>();
    private final List<String> appliedPatchIds = new ArrayList<>();
    private final List<String> nonRevertibleDobbyIds = new ArrayList<>();
    private Backend activeBackend;
    private UnidbgAuditTraceLogger activeLogger;

    public List<String> getAppliedPatchIds() {
        return List.copyOf(this.appliedPatchIds);
    }

    public int apply(
            Emulator<?> emulator,
            Module module,
            Path soFile,
            ApkVersionSignatureSpec.Spec spec,
            String libraryName,
            PatchConfig config,
            NpthDlVirtualModule npthDl,
            UnidbgAuditTraceLogger auditLogger) {
        if (config == null || !config.hasEnabledRulesFor(libraryName)) {
            return 0;
        }
        config.validateForBinary(spec, libraryName, soFile);
        this.activeBackend = emulator.getBackend();
        this.activeLogger = auditLogger;
        List<PatchConfig.PatchRule> rules = config.enabledRulesFor(libraryName);
        int applied = 0;
        try {
            for (PatchConfig.PatchRule rule : rules) {
                emitAudit(auditLogger, rule, libraryName, rule.returnValue(), "registered", null);
                switch (rule.mode()) {
                    case INLINE_ARM64 -> applyInlineArm64(module, libraryName, rule, auditLogger);
                    case HOOK_REPLACE -> applyHookReplace(emulator, module, libraryName, rule, auditLogger);
                    case VIRTUAL_SYMBOL -> applyVirtualSymbol(emulator, npthDl, libraryName, rule, auditLogger);
                }
                this.appliedPatchIds.add(rule.patchId());
                applied++;
            }
        } catch (RuntimeException | Error err) {
            revertAll();
            throw err;
        }
        return applied;
    }

    private void applyInlineArm64(
            Module module,
            String libraryName,
            PatchConfig.PatchRule rule,
            UnidbgAuditTraceLogger logger) {
        if (rule.expectedBytesHex().isEmpty()) {
            throw new IllegalStateException("INLINE_ARM64 rule '" + rule.patchId() + "' requires expected_bytes_hex");
        }
        byte[] patch = encodeMovX0AndRet(rule.returnValue());
        long addr = resolveTargetAddress(module, rule, patch.length);
        byte[] orig = verifyExpectedBytes(addr, rule, patch.length);
        this.activeBackend.mem_write(addr, patch);
        flushJit(addr, patch.length);
        this.savedPatches.add(new SavedBytes(
                rule.patchId(), rule.mode().name(), libraryName, rule.targetLabel(), addr, orig));
        emitAudit(logger, rule, libraryName, rule.returnValue(), "applied",
                Map.of("address", "0x" + Long.toHexString(addr), "size", patch.length));
    }

    private void applyHookReplace(
            Emulator<?> emulator,
            Module module,
            String libraryName,
            PatchConfig.PatchRule rule,
            UnidbgAuditTraceLogger logger) {
        if (rule.symbol() == null && rule.expectedBytesHex().isEmpty()) {
            throw new IllegalStateException(
                    "Offset-based HOOK_REPLACE rule '" + rule.patchId() + "' requires expected_bytes_hex");
        }
        long addr = resolveTargetAddress(module, rule, 16);
        if ("dobby".equalsIgnoreCase(rule.hookEngine())) {
            verifyExpectedBytes(addr, rule, 4);
            Dobby.getInstance(emulator).replace(addr, new ReplaceCallback() {
                @Override
                public HookStatus onCall(Emulator<?> emu, HookContext context, long originFunction) {
                    emitAudit(logger, rule, libraryName, rule.returnValue(), "invoked", captureArgs(emu));
                    return HookStatus.LR(emu, rule.returnValue());
                }
            });
            this.nonRevertibleDobbyIds.add(rule.patchId());
            emitAudit(logger, rule, libraryName, rule.returnValue(), "applied",
                    Map.of("address", "0x" + Long.toHexString(addr), "hook_engine", "dobby"));
            return;
        }
        byte[] orig = verifyExpectedBytes(addr, rule, 16);
        UnidbgPointer svcPtr = emulator.getSvcMemory().registerSvc(new Arm64Svc(rule.patchId()) {
            @Override
            public long handle(Emulator<?> emu) {
                emitAudit(logger, rule, libraryName, rule.returnValue(), "invoked", captureArgs(emu));
                return rule.returnValue();
            }
        });
        byte[] trampoline = encodeArm64Trampoline(svcPtr.peer);
        this.activeBackend.mem_write(addr, trampoline);
        flushJit(addr, trampoline.length);
        this.savedPatches.add(new SavedBytes(
                rule.patchId(), rule.mode().name(), libraryName, rule.targetLabel(), addr, orig));
        emitAudit(logger, rule, libraryName, rule.returnValue(), "applied",
                Map.of("address", "0x" + Long.toHexString(addr), "hook_engine", "arm64_svc"));
    }

    private void applyVirtualSymbol(
            Emulator<?> emulator,
            NpthDlVirtualModule npthDl,
            String libraryName,
            PatchConfig.PatchRule rule,
            UnidbgAuditTraceLogger logger) {
        if (npthDl == null) {
            throw new IllegalStateException("VIRTUAL_SYMBOL requires NpthDlVirtualModule for rule '" + rule.patchId() + "'");
        }
        if (rule.symbol() == null || rule.symbol().isBlank()) {
            throw new IllegalStateException("VIRTUAL_SYMBOL rule '" + rule.patchId() + "' requires symbol");
        }
        UnidbgPointer svcPtr = emulator.getSvcMemory().registerSvc(new Arm64Svc(rule.patchId()) {
            @Override
            public long handle(Emulator<?> emu) {
                emitAudit(logger, rule, libraryName, rule.returnValue(), "invoked", captureArgs(emu));
                return rule.returnValue();
            }
        });
        npthDl.registerVirtualSymbol(rule.symbol(), svcPtr.peer);
        this.savedVirtualSyms.add(new SavedVirtualSym(
                rule.patchId(), rule.mode().name(), libraryName, rule.symbol(), npthDl));
        emitAudit(logger, rule, libraryName, rule.returnValue(), "applied",
                Map.of("svc_address", "0x" + Long.toHexString(svcPtr.peer)));
    }

    public void revertAll() {
        Backend bk = this.activeBackend;
        if (bk != null) {
            for (int i = this.savedPatches.size() - 1; i >= 0; i--) {
                SavedBytes sb = this.savedPatches.get(i);
                try {
                    bk.mem_write(sb.address(), sb.original());
                    flushJit(sb.address(), sb.original().length);
                    if (this.activeLogger != null) {
                        this.activeLogger.emitPatch(
                                sb.patchId(), sb.mode(), sb.targetSo(), sb.target(), 0L, "reverted", null);
                    }
                } catch (Throwable err) {
                    if (this.activeLogger != null) {
                        this.activeLogger.emitPatch(
                                sb.patchId(), sb.mode(), sb.targetSo(), sb.target(), -1L, "revert_failed",
                                Map.of("error", String.valueOf(err.getMessage())));
                    }
                }
            }
        }
        for (int i = this.savedVirtualSyms.size() - 1; i >= 0; i--) {
            SavedVirtualSym sv = this.savedVirtualSyms.get(i);
            sv.mod().unregisterVirtualSymbol(sv.symbol());
            if (this.activeLogger != null) {
                this.activeLogger.emitPatch(
                        sv.patchId(), sv.mode(), sv.targetSo(), sv.symbol(), 0L, "reverted", null);
            }
        }
        this.savedPatches.clear();
        this.savedVirtualSyms.clear();
        this.appliedPatchIds.clear();
        this.appliedPatchIds.addAll(this.nonRevertibleDobbyIds);
    }

    private long resolveTargetAddress(Module module, PatchConfig.PatchRule rule, int minBytes) {
        if (module == null) {
            throw new IllegalStateException("Module is null for rule '" + rule.patchId() + "'");
        }
        long addr;
        if (rule.symbol() != null && !rule.symbol().isBlank()) {
            Symbol sym = module.findSymbolByName(rule.symbol(), false);
            if (sym == null) {
                throw new IllegalStateException(
                        "Symbol '" + rule.symbol() + "' not found in " + module.name + " for rule '" + rule.patchId() + "'");
            }
            addr = sym.getAddress();
        } else {
            long off = rule.relativeOffset();
            if (off > module.size) {
                throw new IllegalStateException(
                        "Patch offset 0x" + Long.toHexString(off) + " out of bounds for " + module.name);
            }
            addr = module.base + off;
        }
        if ((addr & 3L) != 0L) {
            throw new IllegalStateException(
                    "Unaligned ARM64 patch address 0x" + Long.toHexString(addr) + " for rule '" + rule.patchId() + "'");
        }
        int checkLen = Math.max(minBytes, rule.expectedBytesHex().length() / 2);
        if (checkLen > module.size || addr < module.base || (addr - module.base) > module.size - checkLen) {
            throw new IllegalStateException(
                    "Patch address 0x" + Long.toHexString(addr) + " (len=" + checkLen + ") out of bounds for " + module.name);
        }
        return addr;
    }

    private byte[] verifyExpectedBytes(long addr, PatchConfig.PatchRule rule, int saveLen) {
        byte[] orig = this.activeBackend.mem_read(addr, saveLen);
        if (rule.expectedBytesHex().isEmpty()) {
            return orig;
        }
        byte[] expected = HexFormat.of().parseHex(rule.expectedBytesHex());
        byte[] actual = expected.length <= orig.length
                ? Arrays.copyOf(orig, expected.length)
                : this.activeBackend.mem_read(addr, expected.length);
        if (!Arrays.equals(expected, actual)) {
            throw new IllegalStateException(
                    "Expected bytes mismatch for rule '" + rule.patchId() + "' at 0x" + Long.toHexString(addr)
                            + ": expected=" + rule.expectedBytesHex()
                            + ", actual=" + HexFormat.of().formatHex(actual));
        }
        return orig;
    }

    private void flushJit(long addr, int len) {
        try {
            this.activeBackend.removeJitCodeCache(addr, addr + len);
        } catch (Throwable ignored) {
        }
    }

    public static byte[] encodeMovX0AndRet(long value) {
        if (value < -65536L || value > 65535L) {
            throw new IllegalArgumentException("INLINE_ARM64 return_value out of range [-65536, 65535]: " + value);
        }
        int movInsn = value >= 0L
                ? (0xD2800000 | (((int) value & 0xFFFF) << 5))
                : (0x92800000 | (((int) (~value) & 0xFFFF) << 5));
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(movInsn)
                .putInt(ARM64_RET)
                .array();
    }

    public static byte[] encodeArm64Trampoline(long targetAddr) {
        return ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(ARM64_LDR_X16_PC_8)
                .putInt(ARM64_BR_X16)
                .putLong(targetAddr)
                .array();
    }

    private static Map<String, Object> captureArgs(Emulator<?> emu) {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            RegisterContext ctx = emu.getContext();
            out.put("x0", "0x" + Long.toHexString(ctx.getLongArg(0)));
            out.put("x1", "0x" + Long.toHexString(ctx.getLongArg(1)));
            out.put("x2", "0x" + Long.toHexString(ctx.getLongArg(2)));
        } catch (Throwable ignored) {
        }
        return out;
    }

    private static void emitAudit(
            UnidbgAuditTraceLogger logger,
            PatchConfig.PatchRule rule,
            String libraryName,
            long retVal,
            String event,
            Map<String, Object> extra) {
        if (logger != null) {
            logger.emitPatch(rule.patchId(), rule.mode().name(), libraryName, rule.targetLabel(), retVal, event, extra);
        }
    }
}
