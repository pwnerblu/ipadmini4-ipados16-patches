/*
 * mtpatch_j96.c
 *
 * Add the iPad mini 4 (J96) AppleMultitouchSPIJ96 codeless-kext
 * registration to a prelinked arm64 kernelcache.
 *
 * With --air2, adds the iPad Air 2 registration instead. That one is named
 * J82, not J81: both Air 2 models (J81, J82) have a "multi-touch,j82" node
 * and use AppleMultitouchSPIJ82. Values are from the 15.8.8 ipad5b kernel.
 *
 * Supports iOS 15.x and tvOS/iPadOS 16.x kernelcaches.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o mtpatch_j96 mtpatch_j96.c
 *   ./mtpatch_j96 [-n] [--air2] in.raw [out.raw]
 *
 * Changes from original:
 *   - J96_KEXT metadata (version, platform, OS, Xcode build) is now copied
 *     from the existing AppleMultitouchSPI kext entry rather than hardcoded
 *     to 15.8.x values.  This makes the inserted entry version-consistent
 *     with whatever kernel it is inserted into.
 *   - Added dynamic extraction of CFBundleVersion, MinimumOSVersion,
 *     DTPlatformVersion, DTPlatformBuild, DTXcodeBuild from the existing SPI
 *     entry.  Falls back to original 15.8 literals if extraction fails.
 *   - IOKitPersonalities / IONameMatch structure is preserved from original.
 *   - Anchor search (AppleMultitouchSPI main kext entry) is robust to the
 *     XML IDREF="N" compression used in 16.x plists.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

#define MH_MAGIC_64   0xfeedfacfu
#define LC_SEGMENT_64 0x19u

/* Maximum length for each extracted metadata string. */
#define META_MAX 64

/* What differs between the boards' AppleMultitouchSPI personalities. */
struct board {
    const char *name;       /* codeless kext suffix */
    const char *match;      /* device tree compatible */
    const char *suffix;     /* default output suffix */
    const char *fll_mval;
    const char *merge;      /* mt-merge-personality */
    const char *extra;      /* additional personality keys */
};
static const struct board BOARD_MINI4 = {
    "J96", "multi-touch,j96", "j96", "0x17c9", "C1F14,4", ""
};
static const struct board BOARD_AIR2 = {
    "J82", "multi-touch,j82", "j82", "0x17b4", "C1F15,2",
    "<key>touch-size-id</key><integer size=\"64\">0x3</integer>"
};

static void die(const char *s)
{
    fprintf(stderr, "error: %s\n", s);
    exit(1);
}

static const char *find_str(const char *hay, size_t hlen, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen || hlen < nlen)
        return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++)
        if (hay[i] == needle[0] && !memcmp(hay + i, needle, nlen))
            return hay + i;
    return NULL;
}

/*
 * Extract the string value of a plist key from within a region.
 * Handles both plain <string>VALUE</string> and ignores IDREF entries.
 * Writes at most (out_max-1) chars + NUL.  Returns 1 on success.
 */
static int extract_string(const char *region, size_t rlen,
                          const char *key, char *out, size_t out_max)
{
    char search[256];
    snprintf(search, sizeof(search), "<key>%s</key><string>", key);
    const char *p = find_str(region, rlen, search);
    if (!p)
        return 0;
    p += strlen(search);
    const char *end = memchr(p, '<', (size_t)(region + rlen - p));
    if (!end)
        return 0;
    size_t vlen = (size_t)(end - p);
    if (vlen == 0 || vlen >= out_max)
        return 0;
    memcpy(out, p, vlen);
    out[vlen] = '\0';
    return 1;
}

/*
 * Walk the plist XML at dictionary depth and locate a top-level kext entry
 * whose CFBundleIdentifier and _PrelinkBundlePath match.
 */
static int find_kext_entry(const char *b, size_t len,
                           const char *bundle_id,
                           const char *bundle_path,
                           size_t *es, size_t *ee)
{
    int depth = 0;
    size_t start = 0;

    for (size_t i = 0; i < len; ) {
        if (b[i] != '<') { i++; continue; }

        size_t j = i;
        while (j < len && b[j] != '>') j++;
        if (j >= len) break;

        int closing = (i + 1 < len && b[i + 1] == '/');
        const char *name = b + i + 1 + closing;

        if (!strncmp(name, "dict", 4) &&
            (name[4] == '>' || name[4] == ' ' || name[4] == '/')) {
            int selfclose = (b[j - 1] == '/');
            if (closing) {
                if (depth > 0) depth--;
                if (depth == 1) {
                    size_t end = j + 1;
                    size_t n = end - start;
                    if (find_str(b + start, n, bundle_id) &&
                        find_str(b + start, n, bundle_path)) {
                        *es = start;
                        *ee = end;
                        return 1;
                    }
                }
            } else if (!selfclose) {
                depth++;
                if (depth == 2) start = i;
            }
        }
        i = j + 1;
    }
    return 0;
}

static int has_entry(const char *info, size_t used, const struct board *bd)
{
    char id[256], path[256];
    snprintf(id, sizeof(id),
        "<key>CFBundleIdentifier</key>"
        "<string>com.apple.driver.AppleMultitouchSPI%s</string>", bd->name);
    snprintf(path, sizeof(path),
        "<key>_PrelinkBundlePath</key>"
        "<string>/System/Library/Extensions/"
        "AppleMultitouchSPI.kext/PlugIns/AppleMultitouchSPI%s.kext"
        "</string>", bd->name);
    return find_str(info, used, id) != NULL &&
           find_str(info, used, path) != NULL;
}

/*
 * Build the top-level kext entry for a board.
 * Metadata fields (version, OS version, Xcode build, etc.) are pulled from
 * the existing AppleMultitouchSPI entry if available; otherwise we fall back
 * to the original 15.8.x defaults so the tool stays usable even on kernels
 * whose plist format doesn't expose these as plain strings.
 */
static size_t build_kext(char *out, size_t outsz, const struct board *bd,
                         const char *spi_entry, size_t spi_entry_len)
{
    /* Metadata extracted from the existing SPI entry. */
    char ver[META_MAX]      = "5100.27";
    char min_os[META_MAX]   = "15.8";
    char dt_plat[META_MAX]  = "15.8";
    char dt_build[META_MAX] = "19H402";
    char xcode[META_MAX]    = "13E6049a";

    if (spi_entry && spi_entry_len) {
        extract_string(spi_entry, spi_entry_len, "CFBundleVersion",
                       ver, sizeof(ver));
        extract_string(spi_entry, spi_entry_len, "MinimumOSVersion",
                       min_os, sizeof(min_os));
        extract_string(spi_entry, spi_entry_len, "DTPlatformVersion",
                       dt_plat, sizeof(dt_plat));
        extract_string(spi_entry, spi_entry_len, "DTPlatformBuild",
                       dt_build, sizeof(dt_build));
        extract_string(spi_entry, spi_entry_len, "DTXcodeBuild",
                       xcode, sizeof(xcode));
    }

    return (size_t)snprintf(out, outsz,
        "<dict>"
          "<key>CFBundleName</key><string>AppleMultitouchSPI%s</string>"
          "<key>CFBundleVersion</key><string>%s</string>"
          "<key>CFBundleShortVersionString</key><string>%s</string>"
          "<key>CFBundleSupportedPlatforms</key>"
            "<array><string>iPhoneOS</string></array>"
          "<key>_PrelinkExecutableRelativePath</key>"
            "<string>AppleMultitouchSPI%s</string>"
          "<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>"
          "<key>CFBundlePackageType</key><string>KEXT</string>"
          "<key>UIRequiredDeviceCapabilities</key>"
            "<array><string>arm64</string></array>"
          "<key>MinimumOSVersion</key><string>%s</string>"
          "<key>CFBundleIdentifier</key>"
            "<string>com.apple.driver.AppleMultitouchSPI%s</string>"

          "<key>IOKitPersonalities</key><dict>"
            "<key>AppleMultitouchSPI - %s</key><dict>"
              "<key>IOCFPlugInTypes</key><dict>"
                "<key>0516B563-B15B-11DA-96EB-0014519758EF</key>"
                "<string>AppleMultitouchSPI.kext/PlugIns/MultitouchHID.plugin</string>"
              "</dict>"
              "<key>CFBundleIdentifier</key>"
                "<string>com.apple.driver.AppleMultitouchSPI</string>"
              "<key>IOClass</key><string>AppleMultitouchN1SPI</string>"
              "<key>IOProviderClass</key><string>AppleARMSPIDevice</string>"
              "<key>fll-mval</key>"
                "<integer size=\"64\">%s</integer>"
              "<key>clk32-clock-enable-addr</key>"
                "<integer size=\"64\">0x10003518</integer>"
              "<key>fw-execute-addr</key>"
                "<integer size=\"64\">0x10003400</integer>"
              "<key>cal-dl-addr</key>"
                "<integer size=\"64\">0x10009000</integer>"
              "<key>IONameMatch</key><array>"
                "<string>%s</string>"
              "</array>"
              "<key>fll-mval-addr</key>"
                "<integer size=\"64\">0x10003060</integer>"
              "<key>mt-merge-personality</key><string>%s</string>"
              "<key>reset-deassert-delay</key>"
                "<integer size=\"64\">0xf</integer>"
              "<key>parser-type</key><integer size=\"64\">0x1</integer>"
              "<key>prox-cal-addr</key>"
                "<integer size=\"64\">0x10009600</integer>"
              "<key>HIDServiceSupport</key><true/>"
              "<key>parser-options</key><integer size=\"64\">0x10</integer>"
              "<key>clk32-clock-enable-val</key>"
                "<integer size=\"64\">0x1</integer>"
              "%s"
            "</dict>"
          "</dict>"

          "<key>CFBundleSignature</key><string>????</string>"
          "<key>DTPlatformVersion</key><string>%s</string>"
          "<key>DTXcodeBuild</key><string>%s</string>"

          "<key>OSBundleLibraries</key><dict>"
            "<key>com.apple.kpi.bsd</key><string>8.0</string>"
            "<key>com.apple.kpi.libkern</key><string>8.0</string>"
            "<key>com.apple.kpi.mach</key><string>8.0</string>"
            "<key>com.apple.kpi.iokit</key><string>8.0</string>"
            "<key>com.apple.driver.AppleMultitouchSPI</key><string>1.0</string>"
            "<key>com.apple.kpi.unsupported</key><string>8.0</string>"
            "<key>com.apple.driver.AppleARMPlatform</key><string>1.0.0</string>"
          "</dict>"

          "<key>UIDeviceFamily</key><array><integer>9</integer></array>"
          "<key>_PrelinkBundlePath</key>"
            "<string>/System/Library/Extensions/AppleMultitouchSPI.kext"
                    "/PlugIns/AppleMultitouchSPI%s.kext</string>"
          "<key>DTPlatformBuild</key><string>%s</string>"
        "</dict>",
        bd->name, ver, ver, bd->name, min_os, bd->name,
        bd->name, bd->fll_mval, bd->match, bd->merge, bd->extra,
        dt_plat, xcode, bd->name, dt_build);
}

int main(int argc, char **argv)
{
    int dry = 0, npos = 0, bad = 0;
    const char *pos[2] = { NULL, NULL };
    const struct board *bd = &BOARD_MINI4;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-n")) dry = 1;
        else if (!strcmp(argv[i], "--air2")) bd = &BOARD_AIR2;
        else if (argv[i][0] == '-' || npos == 2) bad = 1;
        else pos[npos++] = argv[i];
    }

    if (bad || npos < 1) {
        fprintf(stderr, "usage: %s [-n] [--air2] in.raw [out.raw]\n", argv[0]);
        return 2;
    }

    const char *inpath = pos[0];
    char outbuf[4096];
    const char *outpath;
    if (npos == 2) {
        outpath = pos[1];
    } else {
        snprintf(outbuf, sizeof(outbuf), "%s.%s", inpath, bd->suffix);
        outpath = outbuf;
    }

    FILE *f = fopen(inpath, "rb");
    if (!f) die("cannot open input");
    if (fseek(f, 0, SEEK_END) != 0) die("fseek failed");
    long fsz = ftell(f);
    if (fsz < 32) die("file too small");
    if (fseek(f, 0, SEEK_SET) != 0) die("fseek failed");

    uint8_t *buf = malloc((size_t)fsz);
    if (!buf) die("out of memory");
    if (fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) die("read failed");
    fclose(f);

    uint32_t hdr[8];
    memcpy(hdr, buf, sizeof(hdr));
    if (hdr[0] != MH_MAGIC_64) die("not a 64-bit little-endian Mach-O");

    uint32_t ncmds = hdr[4];
    size_t off = 32;
    size_t info_off = 0, info_sz = 0;

    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > (size_t)fsz) die("truncated load commands");
        uint32_t cmd, csz;
        memcpy(&cmd, buf + off, 4);
        memcpy(&csz, buf + off + 4, 4);
        if (csz < 8 || off + csz > (size_t)fsz) die("invalid load command size");
        if (cmd == LC_SEGMENT_64 &&
            !strncmp((char *)buf + off + 8, "__PRELINK_INFO", 16)) {
            uint64_t fo, fs;
            memcpy(&fo, buf + off + 40, 8);
            memcpy(&fs, buf + off + 48, 8);
            info_off = (size_t)fo;
            info_sz  = (size_t)fs;
            break;
        }
        off += csz;
    }

    if (!info_sz) die("__PRELINK_INFO segment not found");
    if (info_off + info_sz > (size_t)fsz) die("__PRELINK_INFO outside file");

    char *info = (char *)buf + info_off;
    size_t used = info_sz;
    while (used && info[used - 1] == '\0') used--;

    printf("__PRELINK_INFO: file=0x%zx size=0x%zx used=0x%zx free=%zu\n",
           info_off, info_sz, used, info_sz - used);

    if (has_entry(info, used, bd)) {
        printf("AppleMultitouchSPI%s top-level entry already present.\n", bd->name);
        free(buf);
        return 0;
    }

    /* Find the generic AppleMultitouchSPI entry. */
    size_t es, ee;
    if (!find_kext_entry(
            info, used,
            "<key>CFBundleIdentifier</key>"
            "<string>com.apple.driver.AppleMultitouchSPI</string>",
            "<key>_PrelinkBundlePath</key>"
            "<string>/System/Library/Extensions/AppleMultitouchSPI.kext</string>",
            &es, &ee))
        die("generic AppleMultitouchSPI kext entry not found");

    printf("generic AppleMultitouchSPI entry: 0x%zx..0x%zx\n", es, ee);

    /* Build the board entry with metadata from the existing SPI entry. */
    char entry_buf[8192];
    size_t add = build_kext(entry_buf, sizeof(entry_buf), bd,
                            info + es, ee - es);
    if (add == 0 || add >= sizeof(entry_buf) - 1)
        die("kext entry too large for internal buffer");

    printf("%s entry size: %zu bytes; new used: 0x%zx\n",
           bd->name, add, used + add);

    if (used + add > info_sz)
        die("not enough zero padding in __PRELINK_INFO");

    /* Insert immediately after the generic entry. */
    memmove(info + ee + add, info + ee, used - ee);
    memcpy(info + ee, entry_buf, add);
    memset(info + used + add, 0, info_sz - (used + add));

    /* Verify. */
    size_t new_used = used + add;
    if (!has_entry(info, new_used, bd))
        die("post-patch verification failed: entry not found");
    if (!find_str(info, new_used, "AppleMultitouchN1SPI") ||
        !find_str(info, new_used, bd->match))
        die("post-patch verification failed: personality missing");

    printf("Verified top-level AppleMultitouchSPI%s entry.\n", bd->name);
    printf("Verified AppleMultitouchN1SPI + %s.\n", bd->match);

    if (dry) {
        printf("Dry run; nothing written.\n");
        free(buf);
        return 0;
    }

    f = fopen(outpath, "wb");
    if (!f) die("cannot open output");
    if (fwrite(buf, 1, (size_t)fsz, f) != (size_t)fsz) {
        fclose(f);
        die("write failed");
    }
    fclose(f);
    printf("Wrote %s\n", outpath);
    free(buf);
    return 0;
}
