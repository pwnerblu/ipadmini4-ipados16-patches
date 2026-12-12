/* Patch iPad mini 4 (19H422) /usr/libexec/oscard so it actively searches for
 * and processes AppleOscarFirmware immediately before dispatch_main. The stock
 * oscard registers XPC listeners in main() and then calls dispatch_main; the
 * firmware-matching function (originally an XPC listener body) only ran when
 * an event arrived. Reroute the BL dispatch_main through an 8-byte trampoline
 * placed in __text's pre-padding:
 *     STUB+0:  BL  FIND_FIRMWARE
 *     STUB+4:  B   DISPATCH_MAIN
 * and extend __text's section header back by 8 bytes so the trampoline is
 * covered by code signing scope.
 *
 * Usage: oscard-coldstart-patch <input oscard> <output oscard>
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEXT_SECTION   0x00B0ull       /* file offset of __text section_64 */
#define TEXT_START     0x2398ull
#define MAIN_DISPATCH  0x2984ull       /* BL dispatch_main */
#define FIND_FIRMWARE  0x2F64ull       /* firmware-matching function */
#define DISPATCH_MAIN  0x3824ull       /* dispatch_main stub */
#define TEXT_SIZE      0x11F8ull
#define TEXT_VMADDR    0x100002398ull

#define STUB           (TEXT_START - 8ull)

static uint32_t encode_branch(uint64_t source, uint64_t destination, int link) {
    int64_t offset = ((int64_t)destination - (int64_t)source) / 4;
    uint32_t opcode = link ? 0x94000000u : 0x14000000u;
    return opcode | ((uint32_t)offset & 0x03FFFFFFu);
}

static void die(const char *msg) { fprintf(stderr, "%s\n", msg); exit(1); }
static void die_errno(const char *msg) {
    fprintf(stderr, "%s: %s\n", msg, strerror(errno)); exit(1);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <input oscard> <output oscard>\n", argv[0]);
        return 1;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) die_errno(argv[1]);
    if (fseek(f, 0, SEEK_END) != 0) die_errno("seek");
    long raw_size = ftell(f);
    if (raw_size < 0) die_errno("tell");
    if (fseek(f, 0, SEEK_SET) != 0) die_errno("seek");
    size_t size = (size_t)raw_size;
    uint8_t *data = malloc(size);
    if (!data) die("out of memory");
    if (fread(data, 1, size, f) != size) die("short read");
    fclose(f);

    if (size < TEXT_SECTION + 52)
        die("input too small for __text section header");

    /* section_64 layout: 16 sectname | 16 segname | 8 addr | 8 size | 4 off | ... */
    if (memcmp(data + TEXT_SECTION,      "__text", 7) != 0) die("section name is not __text");
    if (memcmp(data + TEXT_SECTION + 16, "__TEXT", 7) != 0) die("segment name is not __TEXT");

    uint64_t addr, sect_size;
    uint32_t offset;
    memcpy(&addr,      data + TEXT_SECTION + 32, 8);
    memcpy(&sect_size, data + TEXT_SECTION + 40, 8);
    memcpy(&offset,    data + TEXT_SECTION + 48, 4);
    if (addr != TEXT_VMADDR || sect_size != TEXT_SIZE || offset != TEXT_START)
        die("oscard __text layout does not match 19H422");

    uint32_t expected_bl_main = encode_branch(MAIN_DISPATCH, DISPATCH_MAIN, 1);
    uint32_t actual;
    memcpy(&actual, data + MAIN_DISPATCH, 4);
    if (actual != expected_bl_main)
        die("main dispatch call site is not the expected BL dispatch_main");

    for (int i = 0; i < 8; i++)
        if (data[STUB + i] != 0) die("pre-__text padding already in use");

    /* Trampoline: BL find_firmware ; B dispatch_main. */
    uint32_t bl_find = encode_branch(STUB,     FIND_FIRMWARE, 1);
    uint32_t b_main  = encode_branch(STUB + 4, DISPATCH_MAIN, 0);
    memcpy(data + STUB,     &bl_find, 4);
    memcpy(data + STUB + 4, &b_main,  4);

    /* B (not BL) to the stub: dispatch_main never returns, so a link slot
     * would just waste the frame. */
    uint32_t b_stub = encode_branch(MAIN_DISPATCH, STUB, 0);
    memcpy(data + MAIN_DISPATCH, &b_stub, 4);

    /* Extend __text backwards by 8 bytes to cover the trampoline. */
    uint64_t new_addr = addr - 8;
    uint64_t new_size = sect_size + 8;
    uint32_t new_offset = (uint32_t)STUB;
    memcpy(data + TEXT_SECTION + 32, &new_addr,   8);
    memcpy(data + TEXT_SECTION + 40, &new_size,   8);
    memcpy(data + TEXT_SECTION + 48, &new_offset, 4);

    f = fopen(argv[2], "wb");
    if (!f) die_errno(argv[2]);
    if (fwrite(data, 1, size, f) != size) die("short write");
    fclose(f);
    free(data);
    return 0;
}
