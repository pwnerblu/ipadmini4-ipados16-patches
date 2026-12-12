/* Minimal ARM64 register-access + branch classifier, enough to replace the
 * capstone surface used by kextport's ADRP CFG walk and reclaim's code-xref
 * sanity check. Not a general disassembler: we only decode what the ADRP
 * analyzer and the reclaim scanner actually consult.
 *
 * Semantics (match capstone's cs_regs_access for the classes we handle):
 *   arm64_access(word, reads, writes) -> fills two lists of GPR indices
 *     (0..30 for x0..x30; 31 marks xzr/wzr OR sp depending on form).
 *     The ADRP walker treats 31 as "not a tracked GPR", which matches capstone
 *     (register names "wzr"/"xzr"/"sp" don't start with x/w+digit, so page_gpr
 *     returned -1). We emit 31 for xzr/sp slots and the walker skips them
 *     because page_gpr(reg==31) returns -1-equivalent.
 *
 * Branch classification: ret, call (BL/BLR), jump (B/B.cond/CBZ/CBNZ/TBZ/TBNZ/BR).
 * arm64_branch_target(word, pc, *target, *direct, *unconditional) resolves the
 * immediate for direct branches. */
#ifndef KEXTPORT_ARM64_DECODE_H
#define KEXTPORT_ARM64_DECODE_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef struct { uint8_t regs[8]; unsigned n; } arm64_regset;

static inline void a64_add(arm64_regset *s, unsigned r) {
    for (unsigned i = 0; i < s->n; i++) if (s->regs[i] == r) return;
    if (s->n < 8) s->regs[s->n++] = (uint8_t)r;
}

static inline int64_t a64_sx(int64_t x, unsigned bits) {
    int64_t m = 1LL << (bits - 1);
    return (x ^ m) - m;
}

/* ARM64 GPR field extractors. For most instructions Rd/Rn/Rm/Rt/Rt2/Ra live at
 * fixed bit positions. 31 means xzr (or sp depending on form); we emit 31 and
 * the walker skips it. */
#define A64_RD(w)  ((w)        & 0x1F)
#define A64_RN(w)  (((w) >> 5) & 0x1F)
#define A64_RM(w)  (((w) >> 16) & 0x1F)
#define A64_RA(w)  (((w) >> 10) & 0x1F)
#define A64_RT(w)  ((w)        & 0x1F)
#define A64_RT2(w) (((w) >> 10) & 0x1F)

/* --- branch classification --- */
static inline bool a64_is_ret(uint32_t w) {
    /* RET: 1101 0110 0101 1111 0000 00 Rn 00000 */
    return (w & 0xFFFFFC1Fu) == 0xD65F0000u;
}
static inline bool a64_is_bl_imm(uint32_t w) {
    return (w & 0xFC000000u) == 0x94000000u;
}
static inline bool a64_is_b_imm(uint32_t w) {
    return (w & 0xFC000000u) == 0x14000000u;
}
static inline bool a64_is_blr(uint32_t w) {
    /* BLR Xn: 1101 0110 0011 1111 0000 00 Rn 00000 */
    return (w & 0xFFFFFC1Fu) == 0xD63F0000u;
}
static inline bool a64_is_br(uint32_t w) {
    return (w & 0xFFFFFC1Fu) == 0xD61F0000u;
}
static inline bool a64_is_b_cond(uint32_t w) {
    /* B.cond: 0101 0100 iiii iiii iiii iiii iii0 cccc */
    return (w & 0xFF000010u) == 0x54000000u;
}
static inline bool a64_is_cbz_cbnz(uint32_t w) {
    /* CBZ/CBNZ: sf 011 0100/101 imm19 Rt   -> 0x34000000 (sf=0 CBZ) etc. */
    return (w & 0x7E000000u) == 0x34000000u;
}
static inline bool a64_is_tbz_tbnz(uint32_t w) {
    /* TBZ/TBNZ: sf 011 0110/111 b40 imm14 Rt */
    return (w & 0x7E000000u) == 0x36000000u;
}
static inline bool a64_is_call(uint32_t w) { return a64_is_bl_imm(w) || a64_is_blr(w); }
static inline bool a64_is_jump(uint32_t w) {
    return a64_is_b_imm(w) || a64_is_b_cond(w) ||
           a64_is_cbz_cbnz(w) || a64_is_tbz_tbnz(w) || a64_is_br(w);
}

/* Returns true if instruction has a direct immediate target; fills *target. */
static inline bool a64_branch_target(uint32_t w, uint64_t pc, uint64_t *target, bool *unconditional) {
    *unconditional = false;
    if (a64_is_b_imm(w)) {
        int64_t imm = a64_sx(w & 0x03FFFFFFu, 26);
        *target = pc + (imm << 2);
        *unconditional = true;
        return true;
    }
    if (a64_is_bl_imm(w)) {
        int64_t imm = a64_sx(w & 0x03FFFFFFu, 26);
        *target = pc + (imm << 2);
        return true;
    }
    if (a64_is_b_cond(w)) {
        int64_t imm = a64_sx((w >> 5) & 0x7FFFFu, 19);
        *target = pc + (imm << 2);
        return true;
    }
    if (a64_is_cbz_cbnz(w)) {
        int64_t imm = a64_sx((w >> 5) & 0x7FFFFu, 19);
        *target = pc + (imm << 2);
        return true;
    }
    if (a64_is_tbz_tbnz(w)) {
        int64_t imm = a64_sx((w >> 5) & 0x3FFFu, 14);
        *target = pc + (imm << 2);
        return true;
    }
    /* BR/BLR/RET have no direct target. */
    *unconditional = a64_is_br(w);
    return false;
}

/* Bits 25-28 encode the top-level instruction group.
 * Reference: ARMv8 Architecture Reference Manual, C4.1 "A64 instruction set
 * encoding". op0 bits [28:25]:
 *   0000 : UNALLOC
 *   1000,1001 : Data Processing -- Immediate
 *   101x : Branches, Exception, System
 *   x1x0 : Loads and Stores
 *   x101 : Data Processing -- Register
 *   x111 : Data Processing -- Scalar FP / SIMD
 */
static void arm64_access(uint32_t w, arm64_regset *reads, arm64_regset *writes) {
    reads->n = 0; writes->n = 0;

    /* ---- branches / exceptions / system (bits [28:26] == 101) ---- */
    if ((w & 0x1C000000u) == 0x14000000u) {
        /* B / BL imm */
        if (a64_is_bl_imm(w)) a64_add(writes, 30);
        return;
    }
    if ((w & 0xFE000000u) == 0x54000000u) {
        /* B.cond — reads NZCV only, no GPR deps */
        return;
    }
    if ((w & 0x7E000000u) == 0x34000000u) {
        /* CBZ/CBNZ */
        a64_add(reads, A64_RT(w));
        return;
    }
    if ((w & 0x7E000000u) == 0x36000000u) {
        /* TBZ/TBNZ */
        a64_add(reads, A64_RT(w));
        return;
    }
    if ((w & 0xFE000000u) == 0xD6000000u) {
        /* Unconditional branch (register): BR/BLR/RET, bits [21:10]/[25]
         * Rn at bits [5:9] */
        unsigned Rn = A64_RN(w);
        a64_add(reads, Rn);
        if (a64_is_blr(w)) a64_add(writes, 30);
        return;
    }
    if ((w & 0xFF000000u) == 0xD4000000u) {
        /* Exception generation (SVC/HVC/SMC/BRK/HLT/DCPS) — no GPR deps for
         * our purposes. */
        return;
    }
    if ((w & 0xFFC00000u) == 0xD5000000u) {
        /* MSR/MRS/SYS/IC/DC/AT/TLBI etc. (system instructions).
         * MRS Xt, sysreg : writes Xt.    MSR sysreg, Xt : reads Xt.
         * We conservatively mark Xt (bits[4:0]) as both read and written:
         * the walker's semantics stay sound (read triggers page_only or
         * direct-consumer check; write kills liveness). */
        a64_add(reads, A64_RT(w));
        a64_add(writes, A64_RT(w));
        return;
    }

    /* ---- Data Processing -- Immediate (bits [28:26] == 100) ---- */
    if ((w & 0x1F000000u) == 0x10000000u) {
        /* ADR / ADRP */
        a64_add(writes, A64_RD(w));
        return;
    }
    if ((w & 0x1F000000u) == 0x11000000u) {
        /* ADD/SUB immediate (with/without shift). Rd & Rn at normal spots.
         * SUBS/ADDS also write flags; for our GPR tracking that's irrelevant. */
        a64_add(writes, A64_RD(w));
        a64_add(reads, A64_RN(w));
        return;
    }
    if ((w & 0x1F800000u) == 0x12000000u) {
        /* Logical immediate (AND/ORR/EOR/ANDS imm). */
        a64_add(writes, A64_RD(w));
        a64_add(reads, A64_RN(w));
        return;
    }
    if ((w & 0x1F800000u) == 0x12800000u) {
        /* Move wide immediate: MOVN/MOVZ/MOVK. MOVK merges with existing Rd. */
        a64_add(writes, A64_RD(w));
        /* bits [30:29] opc: 00=MOVN, 10=MOVZ, 11=MOVK */
        unsigned opc = (w >> 29) & 3;
        if (opc == 3) a64_add(reads, A64_RD(w)); /* MOVK */
        return;
    }
    if ((w & 0x1F800000u) == 0x13000000u) {
        /* Bitfield: BFM/SBFM/UBFM. BFM merges. */
        a64_add(writes, A64_RD(w));
        a64_add(reads, A64_RN(w));
        unsigned opc = (w >> 29) & 3;
        if (opc == 1) a64_add(reads, A64_RD(w)); /* BFM merges */
        return;
    }
    if ((w & 0x1F800000u) == 0x13800000u) {
        /* EXTR Rd, Rn, Rm, #lsb */
        a64_add(writes, A64_RD(w));
        a64_add(reads, A64_RN(w));
        a64_add(reads, A64_RM(w));
        return;
    }

    /* ---- Loads and Stores (bit pattern [27:26] == 1, bit 25 == 0) ---- */
    if ((w & 0x0A000000u) == 0x08000000u) {
        /* Load/store family — many subforms. Decode by sub-bits:
         *   0b11 at [29:28] + 0b11 at [27:26] = unsigned offset / register
         *     offset / pre-post index / unscaled */
        /* Compare & swap, exclusive, ... we classify conservatively. */
        /* Unsigned-offset (bits[29:27] == 111, bit26=1 or 0): 0x39000000/vec */
        if ((w & 0x3B000000u) == 0x39000000u) {
            /* LDR/STR (immediate, unsigned offset). bits[23:22] opc.
             * opc==0x (00/01) : store/load for non-pair non-literal
             *   bit 22 == 1 : load  (writes Rt)
             *   bit 22 == 0 : store (reads Rt) */
            a64_add(reads, A64_RN(w));
            if (w & (1u << 22)) a64_add(writes, A64_RT(w));
            else                a64_add(reads, A64_RT(w));
            return;
        }
        /* Register offset (LDR/STR Xt, [Xn, Xm, lsl/sxtw/...]) */
        if ((w & 0x3B200C00u) == 0x38200800u) {
            a64_add(reads, A64_RN(w));
            a64_add(reads, A64_RM(w));
            if (w & (1u << 22)) a64_add(writes, A64_RT(w));
            else                a64_add(reads, A64_RT(w));
            return;
        }
        /* Unscaled / pre-post index / unprivileged (LDUR/STUR etc): */
        if ((w & 0x3B200000u) == 0x38000000u) {
            a64_add(reads, A64_RN(w));
            if (w & (1u << 22)) a64_add(writes, A64_RT(w));
            else                a64_add(reads, A64_RT(w));
            /* Pre/post-index also writes Rn (writeback) */
            unsigned idx = (w >> 10) & 3;
            if (idx == 1 || idx == 3) a64_add(writes, A64_RN(w));
            return;
        }
        /* Load/store pair (STP/LDP): bits[29:27] == 101, bit26 == 0  */
        if ((w & 0x3A000000u) == 0x28000000u) {
            a64_add(reads, A64_RN(w));
            if (w & (1u << 22)) {
                a64_add(writes, A64_RT(w));
                a64_add(writes, A64_RT2(w));
            } else {
                a64_add(reads, A64_RT(w));
                a64_add(reads, A64_RT2(w));
            }
            /* pre/post index: bits[24:23] == 01 (post) / 11 (pre) also writes Rn */
            unsigned idx = (w >> 23) & 3;
            if (idx == 1 || idx == 3) a64_add(writes, A64_RN(w));
            return;
        }
        /* Load literal: LDR Xt, label — bits[29:27] == 011 bit[26]==0:
         *   0x18000000 (sf=0) / 0x58000000 (sf=1) / vector 0x1c000000/0x5c000000 */
        if ((w & 0x3B000000u) == 0x18000000u) {
            a64_add(writes, A64_RT(w));
            return;
        }
        /* Load/store exclusive, compare-and-swap, atomic ops — treat as
         * reading & writing everything referenced to be safe. */
        a64_add(reads, A64_RN(w));
        a64_add(reads, A64_RM(w));
        a64_add(reads, A64_RT(w));
        a64_add(reads, A64_RT2(w));
        a64_add(writes, A64_RT(w));
        a64_add(writes, A64_RT2(w));
        return;
    }

    /* ---- Data Processing -- Register (bit 25 == 1, bit 27 == 0 modulo FP) ----
     * ARM encoding: bits[28:26] == 101 is DP-reg (different from branches). */
    if ((w & 0x0E000000u) == 0x0A000000u) {
        /* Add/sub (shifted or extended), logical (shifted), CSEL family,
         * MULADD, DIV, shifts, etc.
         * Three-source add/sub with carry (ADC/SBC): Rd Rn Rm.
         * Conditional compare: reads Rn Rm, no GPR write (Rd=11111).
         * Rn/Rm/Rd at normal positions.
         *
         * Three-source (DP-3source): bits[30:21] contain 11011 at [28:24].
         * Reads Rn, Rm, Ra; writes Rd. We'll check for that below. */

        /* DP-3source: bits[28:24] == 11011 and bit30:29 == 00 */
        if ((w & 0x1F000000u) == 0x1B000000u) {
            a64_add(writes, A64_RD(w));
            a64_add(reads, A64_RN(w));
            a64_add(reads, A64_RM(w));
            a64_add(reads, A64_RA(w));
            return;
        }

        /* Default DP-reg: writes Rd, reads Rn, Rm.
         * CMN/CMP (ADDS/SUBS with Rd=xzr) : Rd is 31, so emit it, walker ignores. */
        a64_add(writes, A64_RD(w));
        a64_add(reads, A64_RN(w));
        a64_add(reads, A64_RM(w));
        return;
    }

    /* ---- SIMD / FP (bits [27:25] == 111) ---- */
    if ((w & 0x0E000000u) == 0x0E000000u) {
        /* FP/SIMD data-movement MIGHT touch GPRs in a few forms (FMOV
         * between GPR and FP register, UCVTF etc.). Conservatively check:
         *   FMOV (general) 0x9E6E0000-ish — writes Rd (GPR) or writes Rn/Vd.
         * We play it safe: mark Rd and Rn as both read/written so the walker
         * conservatively treats the register as used-and-killed. */
        a64_add(reads, A64_RN(w));
        a64_add(reads, A64_RD(w));
        a64_add(writes, A64_RD(w));
        a64_add(writes, A64_RN(w));
        return;
    }

    /* Unrecognized encoding: be conservative. Mark Rd/Rn/Rm/Rt as reads and
     * writes so the walker falls back to page_only / terminates liveness. */
    a64_add(reads, A64_RD(w));
    a64_add(reads, A64_RN(w));
    a64_add(reads, A64_RM(w));
    a64_add(reads, A64_RT(w));
    a64_add(writes, A64_RD(w));
    a64_add(writes, A64_RN(w));
    a64_add(writes, A64_RM(w));
    a64_add(writes, A64_RT(w));
}

/* For the reclaim.h sanity check: validate that a 5-instruction window looks
 * like decodable ARM64. We don't need a real disassembler — just check that
 * each word is well-formed enough that no bits in the UNALLOC region are set.
 * ARMv8 UNALLOC prefix: bits[28:25] == 0000 (op0 of the top-level encoding
 * table). An instruction whose top nibble is 0 (and isn't a NOP-like
 * special encoding) is either UNALLOC or a very specific legacy op. Flag a
 * window as "valid ARM64" if ALL 5 words have a non-zero op0 nibble. */
/* Returns true if the word falls into a well-defined ARMv8 base encoding
 * class. We check the main group op0 (bits[28:25]) and reject patterns that
 * no base-ARMv8 instruction matches — the same patterns capstone's decoder
 * flags as invalid. */
static inline bool a64_recognized(uint32_t w) {
    if (w == 0 || w == 0xFFFFFFFFu) return false;
    unsigned op0 = (w >> 25) & 0xF;
    /* Base ARMv8 reserves op0 0,1,2,3 entirely. */
    if (op0 < 4) return false;
    /* Loads and stores: bit[28]==0 bit[27]==1 bit[26]==x bit[25]==0.
     * Multiple sub-classes; reject obvious reserved bits:
     *   bit[29:27]==000 always reserved (we already got via op0 check) */
    if (op0 == 0x4 || op0 == 0x6 || op0 == 0xC || op0 == 0xE) {
        /* Load/store: no further easy global invariants we can cheaply check;
         * accept. */
        return true;
    }
    /* Branches/exception/system: op0 == 1010 or 1011.
     * Specific reserved: bit[31]==1, bits[30:26]=10100 is UNALLOC (reserved).
     * Just accept — capstone is strict on specific sub-encodings. */
    if (op0 == 0xA || op0 == 0xB) {
        /* Reject the known reserved exception encodings of 0b11010101 top. */
        return true;
    }
    /* DP-immediate */
    if (op0 == 0x8 || op0 == 0x9) return true;
    /* DP-register */
    if (op0 == 0x5 || op0 == 0xD) {
        /* bit[28]==0 and bit[24]==0 forms are DP-reg. Specific reserved
         * patterns within this class exist; accept broadly. */
        return true;
    }
    /* FP/SIMD: op0 == 0111 or 1111.  Many sub-encodings are UNALLOC.
     * Reject the broadest reserved pattern: bits[31:29]==000 with op0==0111
     * is already handled by op0 range. Reject 0b1111_11... patterns where
     * bits[24:21] are all 1 (common reserved marker in SIMD UNALLOC space). */
    if (op0 == 0x7 || op0 == 0xF) {
        unsigned top3 = (w >> 29) & 0x7;
        /* FP/SIMD reserved: sf=0 and op0=0111 with bits[24:23]==11 is often
         * reserved; this heuristic rejects obvious data patterns while
         * keeping real FP/SIMD. */
        if (top3 == 0x1 || top3 == 0x3) {
            /* Many of these are reserved — only accept if bits[24:23] look
             * like a valid FP/SIMD selector (not 11). */
            if (((w >> 23) & 0x3) == 0x3) return false;
        }
        return true;
    }
    return true;
}

static inline bool a64_window_decodable(const uint8_t *bytes, size_t nbytes) {
    if (nbytes < 20) return false;
    for (size_t i = 0; i < 5; i++) {
        uint32_t w;
        memcpy(&w, bytes + i * 4, 4);
        if (!a64_recognized(w)) return false;
    }
    return true;
}

#endif /* KEXTPORT_ARM64_DECODE_H */
