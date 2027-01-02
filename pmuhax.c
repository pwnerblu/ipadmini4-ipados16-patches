/*
 * pmupatch_d2207.c
 *
 * Targeted "PMU for touch" patch for an Apple TV (tvOS 16.x, A8/t7000)
 * prelinked kernelcache used to boot an iPad mini 4 (J96).
 *
 * This is a drop-in replacement for the original pmupatch_d2207.c with all
 * hardcoded absolute VAs and fixed file-offset assumptions removed.
 *
 * What changed from the original
 * --------------------------------
 *  - OFF_BOOST_CAVE / OFF_GPIO_CAVE were fixed offsets from the mask anchor
 *    that assumed a particular TEXT_EXEC size.  They now come from the kext's
 *    actual TEXT_EXEC end, derived by parsing the embedded D2186PMU Mach-O
 *    header found at _PrelinkExecutableLoadAddr.  The caves are placed at the
 *    first aligned zero-filled word after the kext's last instruction.
 *  - OFF_BOOST_PATCH (anchor + 0x240) is unchanged: it is the distance from
 *    the mask anchor to the strb patch point, which is a structural property
 *    of the _setLDO function and is verified by SIG_BOOST_CTX before use.
 *  - BOOST_CAVE[7] (the back-branch from cave to patch_point+4) is now
 *    computed at runtime via arm64_b() so it stays correct regardless of where
 *    the cave lands relative to patch_point.
 *  - The plist-side (IONameMatch pmu,d2186→pmu,d2207) and all byte/word
 *    signatures are unchanged; they matched both 16.0b2 and 16.1.
 *
 * D2207 GPIO register encoding ([8])
 * ----------------------------------
 * The [5] mapper only fixes *which* register a PMU GPIO lives in.  The
 * D2186 code that drives it still uses the D2186 bit layout, which is wrong
 * on the D2207 and breaks WLAN reg_on (PMU GPIO 3) and BT power_enable
 * (PMU GPIO 2).  [8] rewrites 8 instructions so both paths match the
 * 15.8.8 AppleD2207PMU:
 *  - _setGPIOFunction (drives reg_on/power_enable): keep mask 0x05 -> 0x1d
 *    (stop clearing D2207 pin config bits 3-4), mode-2 bit 0x10 -> 0x40.
 *  - set-output-level: level is "reg >= 0x60" instead of bit 7; the write
 *    is (cfg & 0x1f) | 0x60 for high / cfg & 0x1f for low instead of
 *    (cfg & 7) | 0x80 / cfg & 7.
 * The 42-byte stride-2 bulk GPIO read/write is NOT converted: it is only
 * used for gpio-*-defaults device tree properties (absent on J96) and at
 * shutdown.
 *
 * Oscar (M8) power rail ([9])
 * --------------------------
 * AppleD2207PMU has 23 rails (index 0..0x16); AppleD2186PMU only has 20 and
 * its _setLDO rejects index > 0x13.  On J96 "function-oscar_power2" is
 * 'pmuL' 0x215 (index 0x15) and "function-acc_sleep_pwr" is 0x216 (0x16).
 * Creating an LDO function calls _setLDO once and fails if that fails, so
 * AppleOscarCPU::start() got a NULL oscar_power2 and returned false: no
 * AppleOscar service ever appeared.  [9] installs the complete D2207 table in
 * the zero padding after the kext's code (there is no room after the original
 * table), points _setLDO at it and raises the limit to 0x16.
 *
 * iPad Air 2 backlight ([10], only with --air2)
 * --------------------------------------------
 * The mini 4 has a separate lp8559 backlight chip.  On the Air 2 the D2207
 * drives the backlight itself: the level arrives over DWI, and the device
 * tree's "function-backlight_enable" ('bklE') points at the PMU.
 * AppleD2186PMU knows neither part, so [10] adds what the 15.8.8
 * AppleD2207PMU does:
 *  - start(): WLED control register 0x605 = (old & 0xf2) | 4, then |= 2.
 *  - 'bklE' function: register 0x604 = 0x3f (wled-enables) for on, 0 for off;
 *    reading it returns bit 0.
 * The function object is an AppleD2186PMUSTATFunction: its init only stores
 * the PMU and the property data, and its callFunction branches to the cave,
 * which handles 'bklE' and passes everything else on to the original code.
 * tvOS 16.x kernels only; other layouts are refused.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o pmupatch_d2207 pmupatch_d2207.c
 *   ./pmupatch_d2207 [-n] [-k] [-K] [-B] [-G] [-L] [--air2] [-v] in.raw [out.raw]
 *
 *   -n  dry run
 *   -k  keep RTC/watchdog personalities (default)
 *   -K  disable RTC/watchdog personalities
 *   -B  skip 5V boost trampoline
 *   -G  skip D2207 GPIO register encoding patch
 *   -L  skip rails 21..23 (leaves Oscar/M8 without power)
 *   --air2  add the iPad Air 2 (J81/J82) backlight support
 *   -v  verbose
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MH_MAGIC_64   0xfeedfacfu
#define LC_SEGMENT_64 0x19u

/* ------------------------------------------------------------------ */
/* D2186 LDO table (20 rows × 12 bytes = 240 bytes).                  */
/* ------------------------------------------------------------------ */
static const uint8_t D2186_LDO_TABLE[240] = {
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x08,0x03,0x82,0x00,0x02,0x00,
    0xb0,0x04,0x05,0xff,0xff,0x04,0x10,0x03,0x82,0x00,0x04,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x18,0x03,0x82,0x00,0x08,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x20,0x03,0x82,0x00,0x10,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x28,0x03,0x82,0x00,0x20,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x40,0x30,0x03,0x82,0x00,0x40,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x38,0x03,0x82,0x00,0x80,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x40,0x03,0x83,0x00,0x01,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x48,0x03,0x83,0x00,0x02,0x00,
    0x58,0x02,0x0c,0xff,0xff,0x00,0x50,0x03,0x83,0x00,0x04,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x58,0x03,0x83,0x00,0x08,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x83,0x00,0x00,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x68,0x03,0x83,0x00,0x20,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x01,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x02,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x04,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x10,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x20,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x92,0x00,0x40,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0x40,0x00,
};

static const uint8_t D2207_LDO_TABLE[240] = {
    0xc4,0x09,0x19,0x7f,0x7f,0x00,0x08,0x03,0x82,0x00,0x02,0x00,
    0xb0,0x04,0x05,0xff,0xff,0x04,0x10,0x03,0x82,0x00,0x04,0x00,
    0xc4,0x09,0x19,0x7f,0x7f,0x00,0x18,0x03,0x82,0x00,0x08,0x00,
    0xc4,0x09,0x19,0x7f,0x7f,0x00,0x20,0x03,0x82,0x00,0x10,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x28,0x03,0x82,0x00,0x20,0x00,
    0xc4,0x09,0x19,0x7f,0x7f,0x40,0x30,0x03,0x82,0x00,0x40,0x00,
    0xa4,0x06,0x19,0x7f,0x7f,0x00,0x38,0x03,0x82,0x00,0x80,0x00,
    0xa4,0x06,0x19,0x7f,0x7f,0x00,0x40,0x03,0x83,0x00,0x01,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x48,0x03,0x83,0x00,0x02,0x00,
    0x58,0x02,0x19,0xff,0xff,0x00,0x50,0x03,0x83,0x00,0x04,0x00,
    0xa4,0x06,0x19,0x7f,0x7f,0x00,0x58,0x03,0x83,0x00,0x08,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x83,0x00,0x00,0x00,
    0xa4,0x06,0x19,0x7f,0x7f,0x00,0x68,0x03,0x83,0x00,0x20,0x00,
    0xb0,0x04,0x19,0x7f,0x7f,0x00,0x70,0x03,0x83,0x00,0x40,0x00,
    0x88,0x13,0x32,0x1f,0x1f,0x00,0x98,0x03,0x84,0x00,0x04,0x00,
    0x88,0x13,0x32,0x1f,0x1f,0x00,0x98,0x03,0x84,0x00,0x08,0x00,
    0x88,0x13,0x32,0x1f,0x1f,0x00,0x98,0x03,0x84,0x00,0x10,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x01,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x02,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x04,0x00,
};

/* Rails 21..23: present in 15.8.8 AppleD2207PMU, absent in AppleD2186PMU. */
static const uint8_t D2207_LDO_EXTRA[36] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x10,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x85,0x00,0x20,0x00, /* oscar_power2 */
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x92,0x00,0x40,0x00, /* acc_sleep_pwr */
};

/*
 * _setLDO bound check and table address, relative to the mask anchor:
 *   -0x20  cmp  w24, #0x13        -> #0x16
 *   -0x1c  b.hi fail
 *   -0x14  adrp x26, table@PAGE   -> new table
 *   -0x10  add  x26, x26, table@PAGEOFF
 *
 * tvOS 17 keeps the rail index in x26 and rebuilds the table address at each
 * of its six uses, so there the offsets below do not apply.  When the 16.x
 * mask sequence is absent, the same sequence is searched with any index
 * register, and the bound check, table references and boost site are located
 * from the surrounding code instead.
 */
#define OFF_LDO_CMP   0x20u
#define OFF_LDO_ADRP  0x14u
#define MAX_LDO_REFS  16
#define INSN_CMP_OLD  0x71004f1fu
#define INSN_CMP_NEW  0x71005b1fu

#define LDO_ROWS  20
#define LDO_BYTES (LDO_ROWS * 12)
#define LDO_FULL_BYTES (LDO_BYTES + (int)sizeof(D2207_LDO_EXTRA))

/* ── Instruction signatures ─────────────────────────────────────────────── */

/* _setLDO mask sequence (6 words).  Words 2 and 5 hold the index register
 * (x25 here) and are updated once it is known. */
static uint32_t SIG_MASKS[6] = {
    0x529d0008u, 0x72a001e8u, 0x9ad92508u,
    0x37000088u, 0x5282ffe8u, 0x9ad92508u
};
#define NEW_MASK_A_LO  0x52810008u
#define NEW_MASK_A_HI  0x72a00fc8u
#define NEW_MASK_B     0x320043e8u
#define OLD_MOV_W1_380 0x52807001u
#define NEW_MOV_W1_391 0x52807221u

/* D2186 GPIO→register mapper (6 words).  Word 1 merges the GPIO number into
 * 0x400: "bfi w8,w1,#1,#8" up to tvOS 17, "orr w8,w8,w1,lsl #1" in tvOS 18. */
static uint32_t SIG_GPIO[6] = {
    0x52808008u, 0x331f1c28u, 0x7100503fu,
    0x5a9f9108u, 0x12003d00u, 0xd65f03c0u
};
#define SIG_GPIO_1_V18 0x2a010508u

/* Native D2207 GPIO mapper (9 instructions). */
static const uint32_t D2207_GPIO_CAVE[9] = {
    0x529fffe8u, 0x7100443fu, 0x32160029u, 0x0b01042au,
    0x110f814au, 0x1a8a3129u, 0x7100503fu, 0x1a898100u,
    0xd65f03c0u
};
#define GPIO_CAVE_WORDS 9

/*
 * D2207 GPIO register encoding.  Each block is a unique run of words inside
 * AppleD2186PMU __TEXT_EXEC; only the listed indices change.  Branches in
 * the blocks are PC-relative within the function, so they are stable.
 */
typedef struct { int idx; uint32_t old, new_; const char *what; } insn_patch_t;

/* set-output-level: from "ldrsb w8,[sp,#0xf]" through "cmp w22,#2". */
static const uint32_t SIG_GPIO_OUT[14] = {
    0x39c03fe8u, 0x7100011fu, 0x1a98b709u, 0x6b16013fu, 0x540000c1u,
    0x52800017u, 0x14000020u, 0x52805857u, 0x72bc0017u, 0x1400001fu,
    0x12000909u, 0x12800feau, 0x3300090au, 0x71000adfu
};
static const insn_patch_t GPIO_OUT_PATCH[] = {
    {  0, 0x39c03fe8u, 0x39403fe8u, "ldrsb w8 -> ldrb w8"              },
    {  1, 0x7100011fu, 0x7101811fu, "cmp w8,#0 -> cmp w8,#0x60"        },
    {  2, 0x1a98b709u, 0x1a982709u, "cinc ge -> cinc lo"               },
    { 10, 0x12000909u, 0x12001109u, "and #7 -> and #0x1f"              },
    { 11, 0x12800feau, 0x52800c0au, "mov w10,#-0x80 -> mov w10,#0x60"  },
    { 12, 0x3300090au, 0x3300110au, "bfxil #0,#3 -> bfxil #0,#5"       },
};

/* _setGPIOFunction: from "mov w9,#5" through the mode-2 strb. */
static const uint32_t SIG_GPIO_CFG[12] = {
    0x528000a9u, 0x0a090108u, 0x39003fe8u, 0x34000137u, 0x71000affu,
    0x540000a0u, 0x710006ffu, 0x54000141u, 0x321f0108u, 0x14000002u,
    0x321c0108u, 0x39003fe8u
};
static const insn_patch_t GPIO_CFG_PATCH[] = {
    {  0, 0x528000a9u, 0x528003a9u, "mov w9,#5 -> mov w9,#0x1d"        },
    { 10, 0x321c0108u, 0x321a0108u, "orr #0x10 -> orr #0x40"           },
};

#define NELEM(a) (sizeof(a)/sizeof((a)[0]))

/*
 * Boost trampoline context: 7 words read from (patch_point - 20).
 * OFF_BOOST_PATCH is the byte distance from the mask anchor to the
 * "strb w8,[sp,#0x2f]" patch point inside _setLDO.  This is a structural
 * constant of the function and is verified by SIG_BOOST_CTX before patching.
 */
#define OFF_BOOST_PATCH 0x240u

static const uint32_t SIG_BOOST_CTX[7] = {
    0x39402929u, 0x0a290108u, 0x7100029fu, 0x1a9f1129u,
    0x2a090108u, 0x3900bfe8u, 0xf9400268u
};

/* The "strb w8,[sp,#0x2f]" instruction that is the patch point. */
#define INSN_STRB_PATCH  0x3900bfe8u
/* The branch-to-cave instruction written at the patch point. */
#define INSN_B_TO_CAVE   0x14000000u   /* B #0  — filled in at runtime */

/*
 * Boost cave body (without the final back-branch, which is computed at runtime).
 * 8 words total; slot [7] is computed and written separately.
 */
#define CAVE_BODY_WORDS 7
static uint32_t BOOST_CAVE_BODY[CAVE_BODY_WORDS] = {
    0xd1003b29u,  /* sub  x9, x25, #0xe                                  */
    0xf100093fu,  /* cmp  x9, #2                                          */
    0x54000088u,  /* b.hi store          (not ldo15..17)                  */
    0x721e091fu,  /* tst  w8, #0x1c      (any of the 3 rails on?)         */
    0x54000040u,  /* b.eq store                                           */
    0x32000508u,  /* orr  w8, w8, #3     (shared boost enable)            */
    0x3900bfe8u,  /* store: strb w8,[sp,#0x2f]  (original insn)          */
    /* slot [7] = B back to patch_point+4, computed at runtime            */
};
#define CAVE_WORDS (CAVE_BODY_WORDS + 1)   /* 8 total */

/* Gap between the boost cave and GPIO cave (bytes). */
#define GPIO_CAVE_GAP  0x40u

/* ── Helpers ──────────────────────────────────────────────────────────────── */

/* ------------------------------------------------------------------ */
/* [10] iPad Air 2 backlight.                                         */
/*                                                                    */
/* Hook sites in AppleD2186PMU.  `mask` 0 = word not compared; the    */
/* hooked word itself is checked separately (original or our branch). */
/* ------------------------------------------------------------------ */
typedef struct { uint32_t word, mask; } sigw_t;
#define W(x)   { x, 0xffffffffu }
#define W_ANY  { 0, 0 }
#define W_BCC(c) { 0x54000000u|(c), 0xff00001fu }

/* start(): end of the register 0x11 update, x19 = PMU. */
static const sigw_t SIG_BL_START[] = {
    W(0x39009fe8u), /* strb w8, [sp, #0x27]     */
    W(0xf9400268u), /* ldr  x8, [x19]           */
    W(0xf942e908u), /* ldr  x8, [x8, #0x5d0]    */
    W(0x91009fe2u), /* add  x2, sp, #0x27       */
    W(0xaa1303e0u), /* mov  x0, x19             */
    W(0x52800221u), /* mov  w1, #0x11           */
    W(0x52800023u), /* mov  w3, #1              */
    W(0xd63f0100u), /* blr  x8                  */
    W_ANY,          /* strb wzr, [x19, #0x1f0]  <- hook */
    W(0xf9400288u), /* ldr  x8, [x20]           */
    W(0xf9408d08u), /* ldr  x8, [x8, #0x118]    */
};
#define IDX_BL_START 8
#define INSN_BL_START 0x3907c27fu

/* callPlatformFunction(), "get function": w8 = function code. */
static const sigw_t SIG_BL_GETFN[] = {
    W(0xf9400008u), /* ldr  x8, [x0]            */
    W(0xf9406d08u), /* ldr  x8, [x8, #0xd8]     */
    W(0xd63f0100u), /* blr  x8                  */
    W_ANY,          /* ldr  w8, [x0, #4]        <- hook */
    W(0x528e4cc9u), /* mov  w9, #0x7266         */
    W(0x72ac6d09u), /* movk w9, #0x6368, lsl 16 */
    W(0x6b09011fu), /* cmp  w8, w9              */
};
#define IDX_BL_GETFN 3
#define INSN_BL_GETFN 0xb9400408u

/* 'STAT' case; its last four words create the function object. */
static const sigw_t SIG_BL_STAT[] = {
    W(0x52882a89u), /* mov  w9, #0x4154         */
    W(0x72aa6a89u), /* movk w9, #0x5354, lsl 16 */
    W(0x6b09011fu), /* cmp  w8, w9              */
    W_BCC(1),       /* b.ne none                */
    W(0xf94002c8u), /* ldr  x8, [x22]           */
    W(0xf9405108u), /* ldr  x8, [x8, #0xa0]     */
    W(0xaa1603e0u), /* mov  x0, x22             */
    W(0xd63f0100u), /* blr  x8      getLength() */
    W(0x7100301fu), /* cmp  w0, #0xc            */
    W_BCC(3),       /* b.lo none                */
    { 0x90000000u, 0x9f00001fu }, /* adrp x0, type       */
    { 0x91000000u, 0xffc003ffu }, /* add  x0, x0, type   */
    W(0x52800701u), /* mov  w1, #0x38           */
    { 0x94000000u, 0xfc000000u }, /* bl   kalloc_type    */
};
#define IDX_BL_STAT_NEW 10

/* AppleD2186PMUSTATFunction::callFunction entry. */
static const sigw_t SIG_BL_CALL[] = {
    W_ANY,          /* sub  sp, sp, #0x40       <- hook */
    W(0xa90157f6u), /* stp  x22, x21, [sp, #0x10] */
    W(0xa9024ff4u), /* stp  x20, x19, [sp, #0x20] */
    W(0xa9037bfdu), /* stp  x29, x30, [sp, #0x30] */
    W(0x9100c3fdu), /* add  x29, sp, #0x30      */
    W(0x39003fffu), /* strb wzr, [sp, #0xf]     */
    { 0xb4000001u, 0xff00001fu }, /* cbz x1, badarg */
    W(0xaa0103f3u), /* mov  x19, x1             */
    W(0xaa0003f4u), /* mov  x20, x0             */
    W(0xf9401808u), /* ldr  x8, [x0, #0x30]     */
    W(0x39c0210au), /* ldrsb w10, [x8, #8]      */
};
#define IDX_BL_CALL 0
#define INSN_BL_CALL 0xd10103ffu

/* The cave; the BL_*_AT words are branches filled in at runtime. */
#define BL_START_BACK_AT 41
#define BL_GETFN_AT      42
#define BL_GETFN_NEW_AT  47
#define BL_GETFN_BACK_AT 48
#define BL_CALL_AT       49
#define BL_CALL_BACK_AT  56
static uint32_t BL_CAVE[] = {
    /* --- start(): x19 = PMU --- */
    0x3907c27f, /* strb wzr, [x19, #0x1f0]   (displaced) */
    0xd10043ff, /* sub  sp, sp, #0x10 */
    0x39003fff, /* strb wzr, [sp, #0xf] */
    0xf9400268, /* ldr  x8, [x19] */
    0xf942e508, /* ldr  x8, [x8, #0x5c8]     read registers */
    0x91003fe2, /* add  x2, sp, #0xf */
    0xaa1303e0, /* mov  x0, x19 */
    0x5280c0a1, /* mov  w1, #0x605 */
    0x52800023, /* mov  w3, #1 */
    0xd63f0100, /* blr  x8 */
    0x39403fe8, /* ldrb w8, [sp, #0xf] */
    0x52801e49, /* mov  w9, #0xf2 */
    0x0a090108, /* and  w8, w8, w9 */
    0x321e0108, /* orr  w8, w8, #4 */
    0x39003fe8, /* strb w8, [sp, #0xf] */
    0xf9400268, /* ldr  x8, [x19] */
    0xf942e908, /* ldr  x8, [x8, #0x5d0]     write registers */
    0x91003fe2, /* add  x2, sp, #0xf */
    0xaa1303e0, /* mov  x0, x19 */
    0x5280c0a1, /* mov  w1, #0x605 */
    0x52800023, /* mov  w3, #1 */
    0xd63f0100, /* blr  x8 */
    0x39003fff, /* strb wzr, [sp, #0xf] */
    0xf9400268, /* ldr  x8, [x19] */
    0xf942e508, /* ldr  x8, [x8, #0x5c8] */
    0x91003fe2, /* add  x2, sp, #0xf */
    0xaa1303e0, /* mov  x0, x19 */
    0x5280c0a1, /* mov  w1, #0x605 */
    0x52800023, /* mov  w3, #1 */
    0xd63f0100, /* blr  x8 */
    0x39403fe8, /* ldrb w8, [sp, #0xf] */
    0x321f0108, /* orr  w8, w8, #2 */
    0x39003fe8, /* strb w8, [sp, #0xf] */
    0xf9400268, /* ldr  x8, [x19] */
    0xf942e908, /* ldr  x8, [x8, #0x5d0] */
    0x91003fe2, /* add  x2, sp, #0xf */
    0xaa1303e0, /* mov  x0, x19 */
    0x5280c0a1, /* mov  w1, #0x605 */
    0x52800023, /* mov  w3, #1 */
    0xd63f0100, /* blr  x8 */
    0x910043ff, /* add  sp, sp, #0x10 */
    0,          /* b    start() hook + 4 */
    /* --- get function: x0 = property bytes --- */
    0xb9400408, /* ldr  w8, [x0, #4]         (displaced) */
    0x528d88a9, /* mov  w9, #0x6c45          'bklE' */
    0x72ac4d69, /* movk w9, #0x626b, lsl #16 */
    0x6b09011f, /* cmp  w8, w9 */
    0x54000041, /* b.ne 1f */
    0,          /* b    create STAT function object */
    0,          /* 1: b get function hook + 4 */
    /* --- STATFunction::callFunction(this, void *in, void *out, ...) --- */
    0xf9401808, /* ldr  x8, [x0, #0x30]      property bytes */
    0xb9400508, /* ldr  w8, [x8, #4] */
    0x528d88a9, /* mov  w9, #0x6c45 */
    0x72ac4d69, /* movk w9, #0x626b, lsl #16 */
    0x6b09011f, /* cmp  w8, w9 */
    0x54000060, /* b.eq 1f */
    0xd10103ff, /* sub  sp, sp, #0x40        (displaced) */
    0,          /* b    callFunction hook + 4 */
    0xd100c3ff, /* 1: sub sp, sp, #0x30 */
    0xa9014ff4, /* stp  x20, x19, [sp, #0x10] */
    0xa9027bfd, /* stp  x29, x30, [sp, #0x20] */
    0x910083fd, /* add  x29, sp, #0x20 */
    0xf9401400, /* ldr  x0, [x0, #0x28]      PMU */
    0xf9400008, /* ldr  x8, [x0] */
    0x39003fff, /* strb wzr, [sp, #0xf] */
    0xb4000161, /* cbz  x1, 3f */
    0xb9400029, /* ldr  w9, [x1] */
    0x34000069, /* cbz  w9, 2f */
    0x528007e9, /* mov  w9, #0x3f            wled-enables */
    0x39003fe9, /* strb w9, [sp, #0xf] */
    0xf942e908, /* 2: ldr x8, [x8, #0x5d0] */
    0x91003fe2, /* add  x2, sp, #0xf */
    0x5280c081, /* mov  w1, #0x604 */
    0x52800023, /* mov  w3, #1 */
    0xd63f0100, /* blr  x8 */
    0x1400000e, /* b    5f */
    0xb4000162, /* 3: cbz x2, 4f */
    0xaa0203f3, /* mov  x19, x2 */
    0xf942e508, /* ldr  x8, [x8, #0x5c8] */
    0x91003fe2, /* add  x2, sp, #0xf */
    0x5280c081, /* mov  w1, #0x604 */
    0x52800023, /* mov  w3, #1 */
    0xd63f0100, /* blr  x8 */
    0x39403fe8, /* ldrb w8, [sp, #0xf] */
    0x12000108, /* and  w8, w8, #1 */
    0xb9000268, /* str  w8, [x19] */
    0x14000003, /* b    5f */
    0x52805780, /* 4: mov w0, #0x2bc */
    0x72bc0000, /* movk w0, #0xe000, lsl #16 kIOReturnError */
    0xa9427bfd, /* 5: ldp x29, x30, [sp, #0x20] */
    0xa9414ff4, /* ldp  x20, x19, [sp, #0x10] */
    0x9100c3ff, /* add  sp, sp, #0x30 */
    0xd65f03c0, /* ret */
};

/* Distance from the end of AppleD2186PMU's code; leaves room for the [9] LDO
 * table, and for the [5][7] caves where they land behind the same kext. */
#define BL_CAVE_GAP 0x200u

static int verbose;

static void die(const char *s)
{
    fprintf(stderr, "error: %s\n", s);
    exit(1);
}

static uint32_t rd32(const uint8_t *p)
{
    uint32_t v; memcpy(&v, p, 4); return v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    memcpy(p, &v, 4);
}

/* Encode an AArch64 unconditional B from `from` VA to `to` VA. */
static uint32_t arm64_b(uint64_t from, uint64_t to)
{
    int64_t d = (int64_t)to - (int64_t)from;
    if ((d & 3) || d < -(1LL<<27) || d >= (1LL<<27))
        die("AArch64 branch out of range/alignment");
    return 0x14000000u | ((uint32_t)((d >> 2) & 0x03ffffffu));
}

/* Encode/decode "adrp xN, page ; add xN, xN, #off". */
static void arm64_adrp_add(uint64_t pc, uint64_t to, uint32_t rd, uint32_t out[2])
{
    int64_t pages = (int64_t)(to >> 12) - (int64_t)(pc >> 12);
    if (pages < -(1LL<<20) || pages >= (1LL<<20)) die("ADRP out of range");
    uint32_t imm = (uint32_t)(pages & 0x1fffff);
    out[0] = 0x90000000u | ((imm & 3u) << 29) | ((imm >> 2) << 5) | rd;
    out[1] = 0x91000000u | ((uint32_t)(to & 0xfffu) << 10) | (rd << 5) | rd;
}

static uint64_t arm64_adrp_add_target(uint64_t pc, uint32_t adrp, uint32_t add)
{
    uint32_t rd = adrp & 31u;
    if ((adrp & 0x9f000000u) != 0x90000000u ||
        (add & 0xffc003ffu) != (0x91000000u | (rd << 5) | rd))
        return 0;
    int64_t imm = (int64_t)((((adrp >> 5) & 0x7ffffu) << 2) | ((adrp >> 29) & 3u));
    if (imm & (1 << 20)) imm -= (1 << 21);
    return (pc & ~0xfffULL) + (uint64_t)(imm * 4096) + ((add >> 10) & 0xfffu);
}

/*
 * Mask sequence with any index register, original or already patched.
 * Returns the register, or -1 unless there is exactly one.
 */
static int find_mask_register(const uint8_t *buf, size_t lo, size_t len)
{
    int reg = -1; size_t hits = 0;
    for (size_t i = lo; i + 24 <= lo + len; i += 4) {
        uint32_t w[6];
        for (int j = 0; j < 6; j++) w[j] = rd32(buf+i+4*(size_t)j);
        int old = w[0]==SIG_MASKS[0] && w[1]==SIG_MASKS[1] && w[4]==SIG_MASKS[4];
        int new_ = w[0]==NEW_MASK_A_LO && w[1]==NEW_MASK_A_HI && w[4]==NEW_MASK_B;
        if ((!old && !new_) || w[2]!=w[5] || w[3]!=SIG_MASKS[3] ||
            ((w[2]^SIG_MASKS[2]) & ~0x001f0000u)) continue;
        reg = (int)(w[2] >> 16 & 31u); hits++;
    }
    return hits == 1 ? reg : -1;
}

static size_t count_bytes(const uint8_t *hay, size_t hlen,
                          const uint8_t *needle, size_t nlen, size_t *first)
{
    size_t n = 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && !memcmp(hay+i, needle, nlen)) {
            if (!n && first) *first = i;
            n++;
        }
    }
    return n;
}

static size_t count_words(const uint8_t *buf, size_t len,
                          const uint32_t *sig, size_t nw, size_t *first)
{
    size_t n = 0;
    for (size_t i = 0; i + 4*nw <= len; i += 4) {
        size_t k;
        for (k = 0; k < nw; k++)
            if (rd32(buf + i + 4*k) != sig[k]) break;
        if (k == nw) {
            if (!n && first) *first = i;
            n++;
        }
    }
    return n;
}

/*
 * Same, but a conditional branch that leaves the block only has to match in
 * opcode and condition: tvOS 17 moved the error path of _setGPIOFunction, so
 * its distance changed while the code around it did not.
 */
static size_t count_block(const uint8_t *buf, size_t len,
                          const uint32_t *w, size_t nw, size_t *first)
{
    size_t n = 0;
    for (size_t i = 0; i + 4*nw <= len; i += 4) {
        size_t j = 0;
        for (; j < nw; j++) {
            uint32_t have = rd32(buf+i+4*j), mask = 0xffffffffu;
            if ((w[j] & 0xff000010u) == 0x54000000u) {
                int64_t to = (int64_t)j + (((int32_t)(w[j] << 8)) >> 13);
                if (to < 0 || to >= (int64_t)nw) mask = 0xff00001fu;
            }
            if ((have ^ w[j]) & mask) break;
        }
        if (j == nw) { if (!n) *first = i; n++; }
    }
    return n;
}

/*
 * Locate an instruction block in [lo, lo+len) either in its original form or
 * with `patches` already applied.  Each form must be unique.  Returns 1 if
 * already patched, 0 if it still needs patching; *at gets the file offset.
 */
static int find_insn_block(const uint8_t *buf, size_t lo, size_t len,
                           const uint32_t *sig, size_t nw,
                           const insn_patch_t *patches, size_t np,
                           const char *name, size_t *at)
{
    uint32_t done_sig[32];
    if (nw > 32) die("internal: signature too long");
    memcpy(done_sig, sig, 4*nw);
    for (size_t i = 0; i < np; i++) {
        if (sig[patches[i].idx] != patches[i].old)
            die("internal: patch table disagrees with signature");
        done_sig[patches[i].idx] = patches[i].new_;
    }

    size_t a_old = 0, a_new = 0;
    size_t n_old = count_words(buf + lo, len, sig, nw, &a_old);
    size_t n_new = count_words(buf + lo, len, done_sig, nw, &a_new);

    if (!n_old && !n_new) {
        n_old = count_block(buf + lo, len, sig, nw, &a_old);
        n_new = count_block(buf + lo, len, done_sig, nw, &a_new);
    }

    if (n_old == 1 && n_new == 0) { *at = lo + a_old; return 0; }
    if (n_old == 0 && n_new == 1) { *at = lo + a_new; return 1; }
    fprintf(stderr, "error: %s block: original x%zu, patched x%zu "
            "(expected exactly one); refusing\n", name, n_old, n_new);
    exit(1);
}

/* ── plist helpers ──────────────────────────────────────────────────────── */

static const char *find_str(const char *h, size_t hl, const char *n)
{
    size_t nl = strlen(n);
    if (!nl || hl < nl) return NULL;
    for (size_t i = 0; i+nl <= hl; i++)
        if (h[i]==n[0] && !memcmp(h+i,n,nl)) return h+i;
    return NULL;
}

static size_t count_str(const char *h, size_t hl, const char *n)
{
    size_t c=0, nl=strlen(n);
    for (size_t i=0; i+nl<=hl; i++)
        if (h[i]==n[0] && !memcmp(h+i,n,nl)) c++;
    return c;
}

static int find_kext_entry(const char *b, size_t len, const char *needle,
                           size_t *es, size_t *ee)
{
    int depth=0; size_t start=0;
    for (size_t i=0; i<len;) {
        if (b[i]!='<'){i++;continue;}
        size_t j=i; while(j<len&&b[j]!='>') j++;
        if (j>=len) break;
        int closing=(i+1<len&&b[i+1]=='/');
        const char *name=b+i+1+closing;
        if (!strncmp(name,"dict",4)&&(name[4]=='>'||name[4]==' '||name[4]=='/')) {
            int selfclose=(b[j-1]=='/');
            if (closing) {
                if (depth>0) depth--;
                if (depth==1) {
                    size_t end=j+1;
                    if (find_str(b+start,end-start,needle)) {
                        *es=start; *ee=end; return 1;
                    }
                }
            } else if (!selfclose) {
                depth++;
                if (depth==2) start=i;
            }
        }
        i=j+1;
    }
    return 0;
}

static size_t replace_same_len(char *b, size_t len, const char *from,
                               const char *to)
{
    size_t fl=strlen(from), c=0;
    if (fl!=strlen(to)) die("internal: replacement length mismatch");
    for (size_t i=0; i+fl<=len; i++) {
        if (b[i]==from[0]&&!memcmp(b+i,from,fl)) {
            memcpy(b+i,to,fl); c++; i+=fl-1;
        }
    }
    return c;
}

/* ── Kext Mach-O lookup ──────────────────────────────────────────────────── */

/*
 * Kernel VA → file offset, using the outer kernelcache's segment table.
 * We build this table in main() by walking the outer Mach-O's load commands.
 */
#define MAX_KSEGS 32
typedef struct { uint64_t va, size, foff; } kseg_t;
static kseg_t ksegs[MAX_KSEGS];
static int    nksegs = 0;

static void build_seg_table(const uint8_t *buf, size_t bufsz)
{
    uint32_t ncmds; memcpy(&ncmds, buf+16, 4);
    size_t off=32;
    for (uint32_t i=0; i<ncmds && nksegs<MAX_KSEGS; i++) {
        if (off+8>bufsz) break;
        uint32_t cmd,csz;
        memcpy(&cmd,buf+off,4); memcpy(&csz,buf+off+4,4);
        if (csz<8||off+csz>bufsz) break;
        if (cmd==LC_SEGMENT_64) {
            uint64_t vm,vs,fo;
            memcpy(&vm,buf+off+24,8); memcpy(&vs,buf+off+32,8);
            memcpy(&fo,buf+off+40,8);
            ksegs[nksegs].va=vm; ksegs[nksegs].size=vs; ksegs[nksegs].foff=fo;
            nksegs++;
        }
        off+=csz;
    }
}

static uint64_t kva_to_foff(uint64_t va)
{
    for (int i=0; i<nksegs; i++)
        if (va>=ksegs[i].va && va<ksegs[i].va+ksegs[i].size)
            return ksegs[i].foff+(va-ksegs[i].va);
    return UINT64_MAX;
}

/*
 * Find the D2186PMU kext's TEXT_EXEC end by:
 *   1. Parsing __PRELINK_INFO to find _PrelinkExecutableLoadAddr for
 *      com.apple.driver.AppleD2186PMU.
 *   2. Mapping that VA to a file offset to reach the embedded Mach-O.
 *   3. Walking the embedded Mach-O's LC_SEGMENT_64 commands for __TEXT_EXEC.
 *   4. Returning the VA and size of __TEXT_EXEC, which lets us compute the
 *      first zero-filled word after the kext's code.
 *
 * Returns 1 on success.
 */
static int find_d2186_text_exec(const uint8_t *buf, size_t bufsz,
                                uint64_t *text_va_out, uint64_t *text_sz_out)
{
    /* Locate __PRELINK_INFO */
    uint32_t ncmds; memcpy(&ncmds, buf+16, 4);
    size_t off=32;
    size_t info_foff=0, info_fsz=0;
    for (uint32_t i=0; i<ncmds; i++) {
        if (off+8>bufsz) die("truncated load commands");
        uint32_t cmd,csz;
        memcpy(&cmd,buf+off,4); memcpy(&csz,buf+off+4,4);
        if (csz<8||off+csz>bufsz) die("invalid load command");
        if (cmd==LC_SEGMENT_64 && !strncmp((char*)buf+off+8,"__PRELINK_INFO",16)) {
            uint64_t fo,fs;
            memcpy(&fo,buf+off+40,8); memcpy(&fs,buf+off+48,8);
            info_foff=(size_t)fo; info_fsz=(size_t)fs;
            break;
        }
        off+=csz;
    }
    if (!info_fsz || info_foff+info_fsz>bufsz) {
        fprintf(stderr,"error: __PRELINK_INFO not found\n"); return 0;
    }

    const char *info=(const char*)buf+info_foff;
    size_t used=info_fsz;
    while (used && info[used-1]=='\0') used--;

    /* Find the D2186PMU kext entry and extract _PrelinkExecutableLoadAddr */
    static const char D2_ID[] =
        "<key>CFBundleIdentifier</key>"
        "<string>com.apple.driver.AppleD2186PMU</string>";

    const char *hit = find_str(info, used, D2_ID);
    if (!hit) {
        fprintf(stderr,"error: AppleD2186PMU not found in __PRELINK_INFO\n");
        return 0;
    }

    /* Search ±16 KB for _PrelinkExecutableLoadAddr */
    size_t hit_off = (size_t)(hit - info);
    size_t win_start = hit_off > 16384 ? hit_off - 16384 : 0;
    size_t win_len   = used - win_start;
    if (win_len > 32768) win_len = 32768;

    const char *win = info + win_start;

    /* Find the integer value after the key */
    static const char LA_KEY[] = "<key>_PrelinkExecutableLoadAddr</key>";
    const char *la_p = find_str(win, win_len, LA_KEY);
    if (!la_p) {
        fprintf(stderr,"error: _PrelinkExecutableLoadAddr not found near D2186PMU entry\n");
        return 0;
    }
    la_p += strlen(LA_KEY);
    /* skip to '>' of <integer ...> */
    const char *gt = memchr(la_p, '>', (size_t)(win + win_len - la_p));
    if (!gt) { fprintf(stderr,"error: bad plist integer tag\n"); return 0; }
    la_p = gt + 1;
    char *endp;
    uint64_t load_addr = strtoull(la_p, &endp, 0);
    if (endp == la_p) { fprintf(stderr,"error: bad load addr value\n"); return 0; }

    printf("[*] AppleD2186PMU _PrelinkExecutableLoadAddr = 0x%llx\n",
           (unsigned long long)load_addr);

    /* Map load_addr to file offset (kext header is in __PRELINK_TEXT). */
    uint64_t kext_foff = kva_to_foff(load_addr);
    if (kext_foff==UINT64_MAX) {
        fprintf(stderr,"error: cannot map D2186PMU load addr to file offset\n");
        return 0;
    }
    if (kext_foff+64>bufsz) {
        fprintf(stderr,"error: D2186PMU kext header outside file\n");
        return 0;
    }

    /* Parse the embedded kext Mach-O */
    const uint8_t *kext = buf + kext_foff;
    uint32_t kmagic; memcpy(&kmagic, kext, 4);
    if (kmagic != MH_MAGIC_64) {
        fprintf(stderr,"error: D2186PMU kext Mach-O bad magic %#x\n", kmagic);
        return 0;
    }
    uint32_t kncmds; memcpy(&kncmds, kext+16, 4);
    size_t koff = 32;
    for (uint32_t i=0; i<kncmds; i++) {
        if (koff+8>0x10000) break;
        uint32_t kcmd,kcsz;
        memcpy(&kcmd,kext+koff,4); memcpy(&kcsz,kext+koff+4,4);
        if (kcsz<8||koff+kcsz>0x10000) break;
        if (kcmd==LC_SEGMENT_64) {
            char segname[17];
            memcpy(segname, kext+koff+8, 16); segname[16]='\0';
            if (!strncmp(segname,"__TEXT_EXEC",16)) {
                uint64_t vm,vs;
                memcpy(&vm,kext+koff+24,8); memcpy(&vs,kext+koff+32,8);
                *text_va_out  = vm;
                *text_sz_out  = vs;
                printf("[*] AppleD2186PMU __TEXT_EXEC VA=0x%llx size=0x%llx\n",
                       (unsigned long long)vm, (unsigned long long)vs);
                return 1;
            }
        }
        koff+=kcsz;
    }

    fprintf(stderr,"error: AppleD2186PMU __TEXT_EXEC segment not found in kext Mach-O\n");
    return 0;
}

/*
 * __TEXT_EXEC of the kext whose prelink entry is ent[0..elen): reads
 * _PrelinkExecutableLoadAddr from inside that entry only, then walks the
 * embedded Mach-O.  Used by [8]; the cave placement above keeps its own
 * historical lookup so already-patched kernels stay byte-compatible.
 */
static int entry_text_exec(const uint8_t *buf, size_t bufsz,
                           const char *ent, size_t elen,
                           uint64_t *va_out, uint64_t *sz_out)
{
    static const char LA_KEY[] = "<key>_PrelinkExecutableLoadAddr</key>";
    const char *p = find_str(ent, elen, LA_KEY);
    if (!p) return 0;
    p += strlen(LA_KEY);
    const char *gt = memchr(p, '>', (size_t)(ent + elen - p));
    if (!gt) return 0;
    char *endp;
    uint64_t la = strtoull(gt + 1, &endp, 0);
    if (endp == gt + 1) return 0;

    uint64_t fo = kva_to_foff(la);
    if (fo == UINT64_MAX || fo + 32 > bufsz) return 0;
    const uint8_t *k = buf + fo;
    uint32_t magic, ncmds; memcpy(&magic, k, 4); memcpy(&ncmds, k+16, 4);
    if (magic != MH_MAGIC_64) return 0;
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd, csz;
        if (fo + off + 8 > bufsz) return 0;
        memcpy(&cmd, k+off, 4); memcpy(&csz, k+off+4, 4);
        if (csz < 8 || fo + off + csz > bufsz) return 0;
        if (cmd == LC_SEGMENT_64 && !strncmp((const char*)k+off+8, "__TEXT_EXEC", 16)) {
            memcpy(va_out, k+off+24, 8); memcpy(sz_out, k+off+32, 8);
            return 1;
        }
        off += csz;
    }
    return 0;
}

/* ── main ──────────────────────────────────────────────────────────────── */

/* Find the single place in [lo, lo+len) that matches a [10] signature. */
static size_t find_bl_site(const uint8_t *buf, size_t lo, size_t len,
                           const sigw_t *sig, size_t nw, const char *name)
{
    size_t at = 0, hits = 0;
    for (size_t p = lo; p + 4*nw <= lo + len; p += 4) {
        size_t i = 0;
        while (i < nw && (rd32(buf+p+4*i) & sig[i].mask) == sig[i].word) i++;
        if (i == nw) { at = p; hits++; }
    }
    if (hits != 1) {
        fprintf(stderr, "error: --air2: %s found x%zu (expected exactly one); "
                "kernel layout not supported, refusing\n", name, hits);
        exit(1);
    }
    return at;
}

int main(int argc, char **argv)
{
    int dry=0, keep_rtc=1, no_boost=0, no_gpioenc=0, no_rails=0, air2=0, ai=1;

    while (ai<argc && argv[ai][0]=='-' && argv[ai][1]) {
        if      (!strcmp(argv[ai],"-n")) dry=1;
        else if (!strcmp(argv[ai],"-k")) keep_rtc=1;
        else if (!strcmp(argv[ai],"-K")) keep_rtc=0;
        else if (!strcmp(argv[ai],"-B")) no_boost=1;
        else if (!strcmp(argv[ai],"-G")) no_gpioenc=1;
        else if (!strcmp(argv[ai],"-L")) no_rails=1;
        else if (!strcmp(argv[ai],"--air2")) air2=1;
        else if (!strcmp(argv[ai],"-v")) verbose=1;
        else { fprintf(stderr,"unknown option %s\n",argv[ai]); return 2; }
        ai++;
    }
    if (argc-ai<1||argc-ai>2) {
        fprintf(stderr,"usage: %s [-n] [-k] [-K] [-B] [-G] [-L] [--air2] [-v] in.raw [out.raw]\n",
                argv[0]); return 2;
    }

    const char *inpath=argv[ai];
    char outbuf[4096]; const char *outpath;
    if (argc-ai==2) outpath=argv[ai+1];
    else { snprintf(outbuf,sizeof(outbuf),"%s.pmu",inpath); outpath=outbuf; }

    FILE *f=fopen(inpath,"rb");
    if (!f) die("cannot open input");
    if (fseek(f,0,SEEK_END)) die("fseek failed");
    long fsz=ftell(f);
    if (fsz<32) die("file too small");
    if (fseek(f,0,SEEK_SET)) die("fseek failed");
    uint8_t *buf=malloc((size_t)fsz);
    if (!buf) die("out of memory");
    if (fread(buf,1,(size_t)fsz,f)!=(size_t)fsz) die("read failed");
    fclose(f);

    uint32_t hdr[8]; memcpy(hdr,buf,sizeof(hdr));
    if (hdr[0]!=MH_MAGIC_64) die("not a 64-bit little-endian Mach-O");

    /* Build the kernel VA→file-offset table. */
    build_seg_table(buf,(size_t)fsz);

    /* ---- Locate __PRELINK_INFO ---- */
    size_t off=32, info_off=0, info_sz=0;
    for (uint32_t i=0; i<hdr[4]; i++) {
        if (off+8>(size_t)fsz) die("truncated load commands");
        uint32_t cmd,csz;
        memcpy(&cmd,buf+off,4); memcpy(&csz,buf+off+4,4);
        if (csz<8||off+csz>(size_t)fsz) die("invalid load command size");
        if (cmd==LC_SEGMENT_64 &&
            !strncmp((char*)buf+off+8,"__PRELINK_INFO",16)) {
            uint64_t fo,fs;
            memcpy(&fo,buf+off+40,8); memcpy(&fs,buf+off+48,8);
            info_off=(size_t)fo; info_sz=(size_t)fs; break;
        }
        off+=csz;
    }
    if (!info_sz||info_off+info_sz>(size_t)fsz)
        die("__PRELINK_INFO segment not found / outside file");

    char *info=(char*)buf+info_off;
    size_t used=info_sz;
    while (used&&info[used-1]=='\0') used--;

    /* ---- Identify AppleD2186PMU plist entry ---- */
    size_t es,ee;
    if (!find_kext_entry(info,used,
            "<key>CFBundleIdentifier</key>"
            "<string>com.apple.driver.AppleD2186PMU</string>",&es,&ee))
        die("AppleD2186PMU prelink entry not found (is this the tvOS kernel?)");

    printf("AppleD2186PMU prelink entry: info+0x%zx..0x%zx\n",es,ee);

    char *ent=info+es; size_t elen=ee-es;

    static const char M_OLD[]="<key>IONameMatch</key><string>pmu,d2186</string>";
    static const char M_NEW[]="<key>IONameMatch</key><string>pmu,d2207</string>";
    static const char P_OLD[]="<key>IOProviderClass</key><string>AppleD2186PMU</string>";
    static const char P_NEW[]="<key>IOProviderClass</key><string>AppleD2186PMX</string>";

    int plist_done=(count_str(ent,elen,M_NEW)==1&&count_str(ent,elen,M_OLD)==0);

    /* ---- Find D2186PMU TEXT_EXEC dynamically ---- */
    uint64_t d2_text_va=0, d2_text_sz=0;
    if (!find_d2186_text_exec(buf,(size_t)fsz,&d2_text_va,&d2_text_sz))
        die("Cannot locate AppleD2186PMU __TEXT_EXEC");

    uint64_t d2_text_foff = kva_to_foff(d2_text_va);
    if (d2_text_foff==UINT64_MAX)
        die("Cannot map AppleD2186PMU TEXT_EXEC VA to file offset");

    /* ---- D2207 GPIO register encoding blocks (inside D2186 code only) ---- */
    size_t gout_at=0, gcfg_at=0, gx_foff=0, gx_sz=0;
    int gout_done=0, gcfg_done=0;
    uint64_t gx_va=0, gx_vsz=0;
    {
        if (!entry_text_exec(buf,(size_t)fsz,ent,elen,&gx_va,&gx_vsz))
            die("cannot locate AppleD2186PMU __TEXT_EXEC from its prelink entry");
        uint64_t fo=kva_to_foff(gx_va);
        if (fo==UINT64_MAX||fo+gx_vsz>(uint64_t)fsz)
            die("AppleD2186PMU __TEXT_EXEC outside file");
        gx_foff=(size_t)fo; gx_sz=(size_t)gx_vsz;
        printf("[*] [8] AppleD2186PMU __TEXT_EXEC VA=0x%llx size=0x%llx\n",
               (unsigned long long)gx_va,(unsigned long long)gx_vsz);
    }
    if (!no_gpioenc) {
        gout_done = find_insn_block(buf,gx_foff,gx_sz,
                                    SIG_GPIO_OUT,NELEM(SIG_GPIO_OUT),
                                    GPIO_OUT_PATCH,NELEM(GPIO_OUT_PATCH),
                                    "GPIO set-output",&gout_at);
        gcfg_done = find_insn_block(buf,gx_foff,gx_sz,
                                    SIG_GPIO_CFG,NELEM(SIG_GPIO_CFG),
                                    GPIO_CFG_PATCH,NELEM(GPIO_CFG_PATCH),
                                    "_setGPIOFunction",&gcfg_at);
    }
    int gpioenc_done = no_gpioenc || (gout_done && gcfg_done);

    /* ---- Code / data signatures ---- */
    size_t tab_at=0, msk_at=0, gpio_at=0;
    size_t n_tab_old = count_bytes(buf,(size_t)fsz,
                                   D2186_LDO_TABLE,LDO_BYTES,&tab_at);
    size_t n_tab_new = count_bytes(buf,(size_t)fsz,
                                   D2207_LDO_TABLE,LDO_BYTES,NULL);
    size_t n_msk  = count_words(buf,(size_t)fsz,SIG_MASKS,6,&msk_at);
    size_t n_gpio = count_words(buf,(size_t)fsz,SIG_GPIO,6,&gpio_at);
    if (n_gpio==0) {
        uint32_t v17=SIG_GPIO[1];
        SIG_GPIO[1]=SIG_GPIO_1_V18;
        n_gpio=count_words(buf+gx_foff,gx_sz,SIG_GPIO,6,&gpio_at);
        if (n_gpio) gpio_at+=gx_foff;
        else SIG_GPIO[1]=v17;      /* already patched, see below */
    }

    int tab_done=(n_tab_old==0&&n_tab_new>=1);

    /* Different index register than 16.x: adopt it and search again. */
    int relayout=0;
    if (n_msk==0) {
        int reg=find_mask_register(buf,gx_foff,gx_sz);
        if (reg>=0 && reg!=25) {
            relayout=1;
            SIG_MASKS[2]=SIG_MASKS[5]=(SIG_MASKS[2]&~0x001f0000u)|(uint32_t)reg<<16;
            BOOST_CAVE_BODY[0]=(BOOST_CAVE_BODY[0]&~0x3e0u)|(uint32_t)reg<<5;
            n_msk=count_words(buf,(size_t)fsz,SIG_MASKS,6,&msk_at);
            printf("_setLDO keeps the rail index in x%d\n",reg);
        }
    }

    printf("signatures: D2186 ldo table x%zu, D2207 table x%zu, "
           "mask anchor x%zu, gpio map x%zu\n",
           n_tab_old,n_tab_new,n_msk,n_gpio);

    if (!tab_done&&n_tab_old!=1)
        die("D2186 LDO table signature not unique/found; refusing");

    /* Tolerate already-patched mask sequence. */
    if (n_msk!=1) {
        uint32_t pat[6]={NEW_MASK_A_LO,NEW_MASK_A_HI,SIG_MASKS[2],
                         SIG_MASKS[3],NEW_MASK_B,SIG_MASKS[5]};
        if (count_words(buf,(size_t)fsz,pat,6,NULL)==1&&tab_done)
            printf("_setLDO masks already patched.\n");
        else
            die("_setLDO mask signature not unique/found; refusing");
    }

    /* Anchor = start of (original or already-patched) mask sequence. */
    size_t anchor_at=msk_at;
    if (n_msk!=1) {
        uint32_t pat[6]={NEW_MASK_A_LO,NEW_MASK_A_HI,SIG_MASKS[2],
                         SIG_MASKS[3],NEW_MASK_B,SIG_MASKS[5]};
        if (count_words(buf,(size_t)fsz,pat,6,&anchor_at)!=1)
            die("mask anchor lost");
    }

    /* ---- [9] rails 21..23: locate bound check and table reference ---- */
    size_t ldo_cmp=0, ldo_ref=0, ldo_new=0;
    uint64_t ldo_ref_va=0, ldo_new_va=0;
    uint32_t cmp_old=INSN_CMP_OLD, cmp_new=INSN_CMP_NEW;
    size_t ldo_refs[MAX_LDO_REFS], n_refs=0;
    int rails_done=no_rails;
    if (!no_rails) {
        if (anchor_at<gx_foff+OFF_LDO_CMP||anchor_at>=gx_foff+gx_sz)
            die("_setLDO is not inside AppleD2186PMU __TEXT_EXEC");
        ldo_cmp=anchor_at-OFF_LDO_CMP;
        ldo_ref=anchor_at-OFF_LDO_ADRP;
        if (relayout) {
            /* Bound check: nearest "cmp wN,#limit ; b.hi" before the masks;
             * first table reference: the ADRP+ADD between the two. */
            ldo_cmp=ldo_ref=0;
            for (size_t p=anchor_at-4; p>=gx_foff+4&&p+64>=anchor_at; p-=4) {
                uint32_t c=rd32(buf+p), lim=c&0xfffffc1fu;
                if (!ldo_ref&&arm64_adrp_add_target(0,rd32(buf+p),rd32(buf+p+4)))
                    ldo_ref=p;
                if ((lim!=(INSN_CMP_OLD&0xfffffc1fu)&&lim!=(INSN_CMP_NEW&0xfffffc1fu))||
                    (rd32(buf+p+4)&0xff00001fu)!=0x54000008u) continue;
                ldo_cmp=p;
                cmp_old=(INSN_CMP_OLD&~0x3e0u)|(c&0x3e0u);
                cmp_new=(INSN_CMP_NEW&~0x3e0u)|(c&0x3e0u);
                break;
            }
            if (!ldo_cmp||ldo_ref<=ldo_cmp)
                die("_setLDO bound check or table reference not found; refusing");
        }
        ldo_ref_va=gx_va+(ldo_ref-gx_foff);
        if ((rd32(buf+ldo_cmp+4)&0xff00001fu)!=0x54000008u)
            die("_setLDO bound check: b.hi not found; refusing");
        uint64_t tva=arm64_adrp_add_target(ldo_ref_va,rd32(buf+ldo_ref),
                                               rd32(buf+ldo_ref+4));
        uint64_t tfo=tva?kva_to_foff(tva):UINT64_MAX;
        if (tfo==UINT64_MAX||tfo+LDO_FULL_BYTES>(uint64_t)fsz)
            die("_setLDO table reference not decodable; refusing");
        /* Every reference in the driver has to follow the table. */
        for (size_t p=gx_foff; p+8<=gx_foff+gx_sz; p+=4) {
            if (arm64_adrp_add_target(gx_va+(p-gx_foff),rd32(buf+p),rd32(buf+p+4))!=tva)
                continue;
            if (n_refs==MAX_LDO_REFS) die("too many LDO table references; refusing");
            ldo_refs[n_refs++]=p;
        }
        if (!n_refs||(!relayout&&n_refs!=1))
            die("unexpected number of LDO table references; refusing");
        uint32_t cmp=rd32(buf+ldo_cmp);
        if (cmp==cmp_new) {
            if (memcmp(buf+tfo,D2207_LDO_TABLE,LDO_BYTES)||
                memcmp(buf+tfo+LDO_BYTES,D2207_LDO_EXTRA,sizeof(D2207_LDO_EXTRA)))
                die("rail limit raised but table is not the full D2207 table");
            rails_done=1;
        } else if (cmp==cmp_old) {
            if (memcmp(buf+tfo,tab_done?D2207_LDO_TABLE:D2186_LDO_TABLE,LDO_BYTES))
                die("_setLDO does not reference the expected LDO table; refusing");
            ldo_new=(gx_foff+gx_sz+15)&~(size_t)15;
            ldo_new_va=gx_va+(ldo_new-gx_foff);
            if (kva_to_foff(ldo_new_va)!=ldo_new||
                kva_to_foff(ldo_new_va+LDO_FULL_BYTES-1)!=ldo_new+LDO_FULL_BYTES-1||
                ldo_new+LDO_FULL_BYTES>(size_t)fsz)
                die("no mapped space for the D2207 LDO table");
            for (size_t i=0; i<(size_t)LDO_FULL_BYTES; i++)
                if (buf[ldo_new+i])
                    die("space for the D2207 LDO table is not zero-filled; refusing");
        } else {
            die("_setLDO bound check: unexpected instruction; refusing");
        }
    }

    /*
     * Cave placement: immediately after the kext's __TEXT_EXEC.
     * The PLK_TEXT_EXEC segment has zero-fill padding after each kext's
     * code, which we use as scratch space.
     *
     * boost cave  = first 4-word-aligned address at or after TEXT_EXEC end
     * GPIO cave   = boost cave + GPIO_CAVE_GAP
     *
     * We verify both regions are zero-filled before writing.
     */
    uint64_t text_exec_end_va   = d2_text_va + d2_text_sz;
    uint64_t text_exec_end_foff = kva_to_foff(text_exec_end_va);
    if (text_exec_end_foff==UINT64_MAX)
        die("Cannot map D2186PMU TEXT_EXEC end VA to file offset");

    /* Align to 16-byte (4-instruction) boundary. */
    text_exec_end_foff = (text_exec_end_foff + 15) & ~(size_t)15;

    size_t bc = (size_t)text_exec_end_foff;          /* boost cave foff  */
    size_t gc = bc + GPIO_CAVE_GAP;                   /* GPIO  cave foff  */

    size_t cave_need = (size_t)(GPIO_CAVE_GAP + 4*GPIO_CAVE_WORDS);
    if (bc + cave_need > (size_t)fsz)
        die("cave region outside file");
    if (ldo_new && ldo_new < bc + cave_need && bc < ldo_new + LDO_FULL_BYTES) {
        /* Both landed after the same kext: put the table behind the caves. */
        ldo_new = (bc + cave_need + 15) & ~(size_t)15;
        ldo_new_va = gx_va + (ldo_new - gx_foff);
        if (kva_to_foff(ldo_new_va + LDO_FULL_BYTES - 1) !=
            ldo_new + LDO_FULL_BYTES - 1)
            die("no mapped space for the D2207 LDO table");
        for (size_t i=0; i<(size_t)LDO_FULL_BYTES; i++)
            if (buf[ldo_new+i])
                die("space for the D2207 LDO table is not zero-filled; refusing");
    }

    /* Boost patch point: anchor + OFF_BOOST_PATCH */
    size_t bp = anchor_at + OFF_BOOST_PATCH;
    if (relayout) {
        /* Same context, compared without the patch point itself so that an
         * already installed branch is found too. */
        size_t hits = 0;
        for (size_t p = anchor_at; p + 28 <= gx_foff + gx_sz && p < anchor_at + 0x400; p += 4) {
            int same = 1;
            for (size_t i = 0; i < 7; i++)
                if (i != 5 && rd32(buf+p+4*i) != SIG_BOOST_CTX[i]) { same = 0; break; }
            if (same) { bp = p + 20; hits++; }
        }
        if (hits != 1) die("boost patch point not unique/found; refusing");
    }

    /*
     * We need the VA of the cave to compute the B instruction at the patch
     * point, and the VA of the patch point to compute the back-branch from
     * the cave.  Derive both from the kernel's segment table.
     */

    /* Find which kernel segment contains the anchor (PLK_TEXT_EXEC). */
    uint64_t plk_vm=0, plk_fo=0;
    for (int i=0; i<nksegs; i++) {
        if (anchor_at>=ksegs[i].foff &&
            anchor_at< ksegs[i].foff+ksegs[i].size) {
            plk_vm=ksegs[i].va; plk_fo=ksegs[i].foff; break;
        }
    }
    if (!plk_vm) die("cannot map anchor into a kernel segment");

    uint64_t bp_va = plk_vm + (bp - plk_fo);
    uint64_t bc_va = plk_vm + (bc - plk_fo);
    uint64_t gc_va = plk_vm + (gc - plk_fo);

    /*
     * Already-patched kernel: the D2186 mapper signature is gone, so find the
     * site by what [5] left there: "b <GPIO cave>" followed by 5 nops.
     */
    if (n_gpio == 0) {
        size_t hits = 0;
        for (size_t p = plk_fo; p + 24 <= plk_fo + 0x4000000 && p + 24 <= (size_t)fsz; p += 4) {
            uint32_t w = rd32(buf + p);
            if ((w & 0xfc000000u) != 0x14000000u) continue;
            int nops = 1;
            for (int i = 1; i < 6; i++) if (rd32(buf + p + 4*i) != 0xd503201fu) { nops = 0; break; }
            if (!nops) continue;
            int64_t imm = (int64_t)(w & 0x03ffffffu);
            if (imm & (1 << 25)) imm -= (1 << 26);
            uint64_t from = plk_vm + (p - plk_fo);
            if (from + (uint64_t)(imm * 4) == gc_va) { gpio_at = p; hits++; }
        }
        if (hits != 1)
            die("D2186 GPIO mapper gone but no unique branch to the GPIO cave found");
    }

    /* GPIO site VA */
    uint64_t gp_va = plk_vm + (gpio_at - plk_fo);

    printf("[*] boost cave: foff=0x%zx VA=0x%llx\n",
           bc,(unsigned long long)bc_va);
    printf("[*] GPIO  cave: foff=0x%zx VA=0x%llx\n",
           gc,(unsigned long long)gc_va);

    /* Compute branch instructions (all relative, so correct regardless of KASLR). */
    uint32_t b_patch_to_cave = arm64_b(bp_va, bc_va);
    uint32_t b_cave_back      = arm64_b(bc_va + (CAVE_BODY_WORDS)*4, bp_va + 4);
    uint32_t gpio_branch       = arm64_b(gp_va, gc_va);

    /* ---- Idempotency checks ---- */
    int gpio_done   = (n_gpio == 0);
    int boost_done  = 0;
    int boost_todo  = 0;

    if (!no_boost) {
        if (bc + 4*CAVE_WORDS + GPIO_CAVE_GAP + 4*GPIO_CAVE_WORDS > (size_t)fsz)
            die("cave outside file");
        if (rd32(buf+bp) == b_patch_to_cave) {
            /* Already patched; verify cave content. */
            for (int i=0; i<CAVE_BODY_WORDS; i++)
                if (rd32(buf+bc+4*i) != BOOST_CAVE_BODY[i])
                    die("boost patch present but cave content unexpected");
            if (rd32(buf+bc+4*CAVE_BODY_WORDS) != b_cave_back)
                die("boost cave back-branch mismatch (different kernel?)");
            boost_done=1;
        } else if (rd32(buf+bp) == INSN_STRB_PATCH) {
            /* Verify context before touching. */
            for (size_t i=0; i<7; i++)
                if (rd32(buf+bp-20+4*i) != SIG_BOOST_CTX[i])
                    die("boost patch point context mismatch; refusing");
            /* Verify cave is zero-filled. */
            for (size_t i=0; i<4*CAVE_WORDS+GPIO_CAVE_GAP; i++)
                if (buf[bc+i])
                    die("boost cave is not zero-filled; refusing");
            boost_todo=1;
        } else {
            die("boost patch point: unexpected instruction (wrong kernel or already modified)");
        }
    }

    if (gpio_done) {
        if (rd32(buf+gpio_at) != gpio_branch)
            die("gpio patch present but branch instruction unexpected");
        for (int i=0; i<GPIO_CAVE_WORDS; i++)
            if (rd32(buf+gc+4*i) != D2207_GPIO_CAVE[i])
                die("gpio cave content unexpected");
    } else {
        for (size_t i=0; i<6; i++)
            if (rd32(buf+gpio_at+4*i) != SIG_GPIO[i])
                die("gpio signature changed; refusing");
        for (size_t i=0; i<4*GPIO_CAVE_WORDS; i++)
            if (buf[gc+i])
                die("gpio cave not zero-filled; refusing");
    }

    /* ---- [10] Air 2 backlight: locate the hooks, build the cave ---- */
    struct { size_t at; uint32_t old, new_; const char *name; } blh[3];
    size_t bl = ((gx_foff + gx_sz + 15) & ~(size_t)15) + BL_CAVE_GAP;
    int bl_done = !air2;
    if (air2) {
        uint64_t bl_va = plk_vm + (bl - plk_fo);
        blh[0].at = 4*IDX_BL_START + find_bl_site(buf,gx_foff,gx_sz,
                        SIG_BL_START,NELEM(SIG_BL_START),"PMU start()");
        blh[1].at = 4*IDX_BL_GETFN + find_bl_site(buf,gx_foff,gx_sz,
                        SIG_BL_GETFN,NELEM(SIG_BL_GETFN),"function lookup");
        blh[2].at = 4*IDX_BL_CALL + find_bl_site(buf,gx_foff,gx_sz,
                        SIG_BL_CALL,NELEM(SIG_BL_CALL),"STAT callFunction");
        size_t mk = 4*IDX_BL_STAT_NEW + find_bl_site(buf,gx_foff,gx_sz,
                        SIG_BL_STAT,NELEM(SIG_BL_STAT),"STAT function creation");
        blh[0].old = INSN_BL_START; blh[0].name = "start()";
        blh[1].old = INSN_BL_GETFN; blh[1].name = "function lookup";
        blh[2].old = INSN_BL_CALL;  blh[2].name = "STAT callFunction";

#define BL_VA(o) (plk_vm + ((o) - plk_fo))
        blh[0].new_ = arm64_b(BL_VA(blh[0].at), bl_va);
        blh[1].new_ = arm64_b(BL_VA(blh[1].at), bl_va + 4*BL_GETFN_AT);
        blh[2].new_ = arm64_b(BL_VA(blh[2].at), bl_va + 4*BL_CALL_AT);
        BL_CAVE[BL_START_BACK_AT] =
            arm64_b(bl_va + 4*BL_START_BACK_AT, BL_VA(blh[0].at) + 4);
        BL_CAVE[BL_GETFN_NEW_AT] =
            arm64_b(bl_va + 4*BL_GETFN_NEW_AT, BL_VA(mk));
        BL_CAVE[BL_GETFN_BACK_AT] =
            arm64_b(bl_va + 4*BL_GETFN_BACK_AT, BL_VA(blh[1].at) + 4);
        BL_CAVE[BL_CALL_BACK_AT] =
            arm64_b(bl_va + 4*BL_CALL_BACK_AT, BL_VA(blh[2].at) + 4);
#undef BL_VA

        if (kva_to_foff(bl_va) != bl ||
            kva_to_foff(bl_va + sizeof(BL_CAVE) - 1) != bl + sizeof(BL_CAVE) - 1 ||
            bl + sizeof(BL_CAVE) > (size_t)fsz)
            die("--air2: no mapped space for the backlight cave");
        if (bl < bc + cave_need && bc < bl + sizeof(BL_CAVE))
            die("--air2: backlight cave overlaps the boost/GPIO caves");
        if (ldo_new && ldo_new < bl + sizeof(BL_CAVE) && bl < ldo_new + LDO_FULL_BYTES)
            die("--air2: backlight cave overlaps the LDO table");

        int n_old = 0, n_new = 0;
        for (int i=0; i<3; i++) {
            uint32_t w = rd32(buf + blh[i].at);
            n_old += w == blh[i].old; n_new += w == blh[i].new_;
        }
        if (n_new == 3) {
            if (memcmp(buf + bl, BL_CAVE, sizeof(BL_CAVE)))
                die("--air2: hooks present but cave content unexpected");
            bl_done = 1;
        } else if (n_old == 3) {
            for (size_t i=0; i<sizeof(BL_CAVE); i++)
                if (buf[bl+i]) die("--air2: backlight cave is not zero-filled; refusing");
        } else {
            die("--air2: unexpected instruction at a hook; refusing");
        }
    }

    if (plist_done&&tab_done&&n_msk==0&&n_gpio==0&&(no_boost||boost_done)&&
        gpioenc_done&&rails_done&&bl_done) {
        printf("Already fully patched. Nothing to do.\n");
        free(buf); return 0;
    }

    /* ---- [1] plist: IONameMatch ---- */
    if (!plist_done) {
        if (count_str(ent,elen,M_OLD)!=1)
            die("expected exactly one pmu,d2186 IONameMatch");
        replace_same_len(ent,elen,M_OLD,M_NEW);
        printf("[1] IONameMatch pmu,d2186 -> pmu,d2207\n");
    } else {
        printf("[1] IONameMatch already pmu,d2207\n");
    }

    if (!keep_rtc) {
        size_t c=count_str(ent,elen,P_OLD);
        if (c==2) {
            replace_same_len(ent,elen,P_OLD,P_NEW);
            printf("[6] RTC + watchdog personalities disabled\n");
        } else if (c==0&&count_str(ent,elen,P_NEW)==2) {
            printf("[6] RTC + watchdog already disabled\n");
        } else {
            die("unexpected IOProviderClass layout");
        }
    } else {
        printf("[6] -k: RTC + watchdog left enabled\n");
    }

    /* ---- [2] LDO table ---- */
    if (!tab_done) {
        memcpy(buf+tab_at, D2207_LDO_TABLE, LDO_BYTES);
        printf("[2] LDO table @file+0x%zx: %d rows -> D2207\n",tab_at,LDO_ROWS);
        if (verbose)
            for (int r=0; r<LDO_ROWS; r++)
                if (memcmp(D2186_LDO_TABLE+r*12,D2207_LDO_TABLE+r*12,12))
                    printf("      ldo%-2d row changed\n",r+1);
    } else {
        printf("[2] LDO table already D2207\n");
    }

    /* ---- [3][4] masks + 0x391 ---- */
    if (n_msk==1) {
        wr32(buf+msk_at+0,  NEW_MASK_A_LO);
        wr32(buf+msk_at+4,  NEW_MASK_A_HI);
        wr32(buf+msk_at+16, NEW_MASK_B);
        printf("[3] _setLDO masks @file+0x%zx patched\n",msk_at);

        size_t lo=msk_at>0x80?msk_at-0x80:0;
        size_t hi=msk_at+0x400; if (hi>(size_t)fsz) hi=(size_t)fsz;
        int hits=0;
        for (size_t p=lo&~3u; p+4<=hi; p+=4)
            if (rd32(buf+p)==OLD_MOV_W1_380) {
                if (verbose) printf("      0x380->0x391 @file+0x%zx\n",p);
                wr32(buf+p,NEW_MOV_W1_391); hits++;
            }
        if (hits!=2) die("expected exactly 2 'mov w1,#0x380'");
        printf("[4] special-case register 0x380 -> 0x391 (x2)\n");
    } else {
        printf("[3][4] _setLDO already patched\n");
    }

    /* ---- [5] GPIO trampoline ---- */
    if (n_gpio==1) {
        for (int i=0; i<GPIO_CAVE_WORDS; i++)
            wr32(buf+gc+4*i, D2207_GPIO_CAVE[i]);
        wr32(buf+gpio_at, gpio_branch);
        for (int i=1; i<6; i++) wr32(buf+gpio_at+4*i, 0xd503201fu); /* nop */
        printf("[5] GPIO map @file+0x%zx -> D2207 cave @file+0x%zx\n",
               gpio_at,gc);
        if (verbose)
            printf("      VA 0x%016llx -> 0x%016llx, branch 0x%08x\n",
                   (unsigned long long)gp_va,
                   (unsigned long long)gc_va, gpio_branch);
    } else {
        printf("[5] D2207 GPIO mapper already installed\n");
    }

    /* ---- [7] 5 V boost trampoline ---- */
    if (boost_todo) {
        for (int i=0; i<CAVE_BODY_WORDS; i++)
            wr32(buf+bc+4*i, BOOST_CAVE_BODY[i]);
        wr32(buf+bc+4*CAVE_BODY_WORDS, b_cave_back);   /* back-branch (dynamic) */
        wr32(buf+bp, b_patch_to_cave);                  /* patch point -> cave   */
        printf("[7] 5V boost: patch @file+0x%zx -> cave @file+0x%zx "
               "(branch 0x%08x, back 0x%08x)\n",
               bp, bc, b_patch_to_cave, b_cave_back);
    } else if (boost_done) {
        printf("[7] 5V boost trampoline already installed\n");
    } else {
        printf("[7] -B: 5V boost skipped\n");
    }

    /* ---- [8] D2207 GPIO register encoding ---- */
    if (no_gpioenc) {
        printf("[8] -G: D2207 GPIO encoding skipped\n");
    } else {
        const struct {
            size_t at; int done; const insn_patch_t *p; size_t np; const char *name;
        } blk[2] = {
            { gcfg_at, gcfg_done, GPIO_CFG_PATCH, NELEM(GPIO_CFG_PATCH), "_setGPIOFunction" },
            { gout_at, gout_done, GPIO_OUT_PATCH, NELEM(GPIO_OUT_PATCH), "GPIO set-output"  },
        };
        for (int b=0; b<2; b++) {
            if (blk[b].done) {
                printf("[8] %s already D2207-encoded\n",blk[b].name);
                continue;
            }
            for (size_t i=0; i<blk[b].np; i++) {
                size_t p=blk[b].at+4*(size_t)blk[b].p[i].idx;
                wr32(buf+p,blk[b].p[i].new_);
                if (verbose)
                    printf("      @file+0x%zx %08x -> %08x  %s\n",p,
                           blk[b].p[i].old,blk[b].p[i].new_,blk[b].p[i].what);
            }
            printf("[8] %s @file+0x%zx -> D2207 encoding (%zu insns)\n",
                   blk[b].name,blk[b].at,blk[b].np);
        }
    }

    /* ---- [9] rails 21..23 ---- */
    if (no_rails) {
        printf("[9] -L: rails 21..23 skipped (Oscar/M8 will not start)\n");
    } else if (rails_done) {
        printf("[9] rails 21..23 already installed\n");
    } else {
        memcpy(buf+ldo_new,D2207_LDO_TABLE,LDO_BYTES);
        memcpy(buf+ldo_new+LDO_BYTES,D2207_LDO_EXTRA,sizeof(D2207_LDO_EXTRA));
        for (size_t i=0; i<n_refs; i++) {
            uint32_t ref[2];
            arm64_adrp_add(gx_va+(ldo_refs[i]-gx_foff),ldo_new_va,
                           rd32(buf+ldo_refs[i])&31u,ref);
            wr32(buf+ldo_refs[i],ref[0]);
            wr32(buf+ldo_refs[i]+4,ref[1]);
        }
        wr32(buf+ldo_cmp,cmp_new);
        if (relayout) printf("[9] moved %zu table references\n",n_refs);
        printf("[9] rails 21..23: table @file+0x%zx VA=0x%llx, limit 0x13 -> 0x16\n",
               ldo_new,(unsigned long long)ldo_new_va);
        for (size_t i=0; i<n_refs; i++)
            if (arm64_adrp_add_target(gx_va+(ldo_refs[i]-gx_foff),rd32(buf+ldo_refs[i]),
                                      rd32(buf+ldo_refs[i]+4))!=ldo_new_va)
                die("post-patch: LDO table reference verification failed");
    }

    /* ---- [10] Air 2 backlight ---- */
    if (air2 && bl_done) {
        printf("[10] Air 2 backlight already installed\n");
    } else if (air2) {
        memcpy(buf + bl, BL_CAVE, sizeof(BL_CAVE));
        for (int i=0; i<3; i++) {
            wr32(buf + blh[i].at, blh[i].new_);
            if (verbose)
                printf("      @file+0x%zx %08x -> %08x  %s\n", blh[i].at,
                       blh[i].old, blh[i].new_, blh[i].name);
        }
        printf("[10] Air 2 backlight: DWI level control + 'bklE', cave @file+0x%zx "
               "(%zu insns)\n", bl, NELEM(BL_CAVE));
    }

    /* ---- post-patch verification ---- */
    if (count_bytes(buf,(size_t)fsz,D2207_LDO_TABLE,LDO_BYTES,NULL)<1)
        die("post-patch: D2207 LDO table not present");
    {
        uint32_t pat[6]={NEW_MASK_A_LO,NEW_MASK_A_HI,SIG_MASKS[2],
                         SIG_MASKS[3],NEW_MASK_B,SIG_MASKS[5]};
        if (count_words(buf,(size_t)fsz,pat,6,NULL)!=1)
            die("post-patch: mask sequence verification failed");
    }
    if (count_str(ent,elen,M_NEW)!=1)
        die("post-patch: pmu,d2207 match missing");
    if (rd32(buf+gpio_at)!=gpio_branch)
        die("post-patch: GPIO branch verification failed");
    for (int i=0; i<GPIO_CAVE_WORDS; i++)
        if (rd32(buf+gc+4*i)!=D2207_GPIO_CAVE[i])
            die("post-patch: GPIO cave verification failed");
    if (!no_boost) {
        if (rd32(buf+bp)!=b_patch_to_cave)
            die("post-patch: boost branch verification failed");
        if (rd32(buf+bc+4*CAVE_BODY_WORDS)!=b_cave_back)
            die("post-patch: boost back-branch verification failed");
    }

    if (!no_gpioenc) {
        size_t at;
        if (!find_insn_block(buf,gx_foff,gx_sz,
                             SIG_GPIO_OUT,NELEM(SIG_GPIO_OUT),
                             GPIO_OUT_PATCH,NELEM(GPIO_OUT_PATCH),
                             "GPIO set-output",&at) ||
            !find_insn_block(buf,gx_foff,gx_sz,
                             SIG_GPIO_CFG,NELEM(SIG_GPIO_CFG),
                             GPIO_CFG_PATCH,NELEM(GPIO_CFG_PATCH),
                             "_setGPIOFunction",&at))
            die("post-patch: D2207 GPIO encoding verification failed");
    }

    if (air2) {
        if (memcmp(buf + bl, BL_CAVE, sizeof(BL_CAVE)))
            die("post-patch: backlight cave verification failed");
        for (int i=0; i<3; i++)
            if (rd32(buf + blh[i].at) != blh[i].new_)
                die("post-patch: backlight hook verification failed");
    }

    printf("Verified: pmu,d2207 match, D2207 LDO table, masks, GPIO guard%s%s%s%s.\n",
           no_boost?"":", 5V boost", no_gpioenc?"":", D2207 GPIO encoding",
           no_rails?"":", rails 21..23", air2?", Air 2 backlight":"");
    printf("\nLimits: %s5V boost is set-only; D2207 %s"
           "LCM, IDAC, and charger input-current code remain absent;\n"
           "       GPIO bulk read/write still uses the D2186 42-byte layout.\n",
           no_rails?"ldo21+ rejected; ":"", air2?"":"backlight/WLED/");

    if (dry) {
        printf("Dry run; nothing written.\n");
        free(buf); return 0;
    }

    f=fopen(outpath,"wb");
    if (!f) die("cannot open output");
    if (fwrite(buf,1,(size_t)fsz,f)!=(size_t)fsz) { fclose(f); die("write failed"); }
    fclose(f);
    printf("Wrote %s\n",outpath);
    free(buf);
    return 0;
}
