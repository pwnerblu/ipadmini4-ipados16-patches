/* Copy the iOS 15 oscard LaunchDaemon into an iOS 16 launchd cache.
 * Usage: oscard-launchd-patch <16.x launchd.plist> <15.x launchd.plist>
 * Build: cc -O2 -Wall -Wextra -Werror oscard-launchd-patch.c \
 *           -framework CoreFoundation -o bin/oscard-launchd-patch
 * The destination path is replaced atomically; the source is read-only.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void cf_error(const char *operation, CFErrorRef error) {
    char message[1024] = "unknown property-list error";
    CFStringRef description = error ? CFErrorCopyDescription(error) : NULL;
    if (description) {
        (void)CFStringGetCString(description, message, sizeof(message), kCFStringEncodingUTF8);
        CFRelease(description);
    }
    fprintf(stderr, "%s: %s\n", operation, message);
    if (error) CFRelease(error);
}

static CFPropertyListRef read_plist(const char *path, struct stat *st,
                                   CFPropertyListFormat *format) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) { perror(path); return NULL; }
    if (fstat(fd, st) < 0) { perror("fstat"); close(fd); return NULL; }
    if (!S_ISREG(st->st_mode) || st->st_size <= 0 || st->st_size > LONG_MAX) {
        fprintf(stderr, "%s: expected a nonempty regular plist file\n", path);
        close(fd); return NULL;
    }
    size_t size = (size_t)st->st_size;
    UInt8 *bytes = malloc(size);
    if (!bytes) { perror("malloc"); close(fd); return NULL; }
    size_t offset = 0;
    while (offset < size) {
        ssize_t n = read(fd, bytes + offset, size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n < 0) perror(path); else fprintf(stderr, "%s: unexpected end of file\n", path);
            free(bytes); close(fd); return NULL;
        }
        offset += (size_t)n;
    }
    close(fd);
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, (CFIndex)size);
    free(bytes);
    if (!data) { fprintf(stderr, "Cannot allocate plist data\n"); return NULL; }
    CFErrorRef error = NULL;
    CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
        kCFPropertyListMutableContainersAndLeaves, format, &error);
    CFRelease(data);
    if (!plist) cf_error(path, error);
    return plist;
}

static CFMutableDictionaryRef daemons(CFPropertyListRef root, const char *path) {
    if (CFGetTypeID(root) != CFDictionaryGetTypeID()) {
        fprintf(stderr, "%s: plist root is not a dictionary\n", path); return NULL;
    }
    CFTypeRef value = CFDictionaryGetValue((CFDictionaryRef)root, CFSTR("LaunchDaemons"));
    if (!value || CFGetTypeID(value) != CFDictionaryGetTypeID()) {
        fprintf(stderr, "%s: LaunchDaemons is missing or is not a dictionary\n", path); return NULL;
    }
    return (CFMutableDictionaryRef)value;
}

static int replace_file(const char *path, const struct stat *original, CFDataRef data) {
    const char suffix[] = ".oscard-XXXXXX";
    size_t length = strlen(path);
    char *temporary = malloc(length + sizeof(suffix));
    if (!temporary) { perror("malloc"); return 1; }
    memcpy(temporary, path, length);
    memcpy(temporary + length, suffix, sizeof(suffix));
    int fd = mkstemp(temporary), result = 1;
    if (fd < 0) { perror("mkstemp"); free(temporary); return 1; }
    struct stat created;
    if (fstat(fd, &created) < 0) { perror("fstat temporary"); goto done; }
    if ((created.st_uid != original->st_uid || created.st_gid != original->st_gid) &&
        fchown(fd, original->st_uid, original->st_gid) < 0) {
        perror("preserve ownership"); goto done;
    }
    const UInt8 *bytes = CFDataGetBytePtr(data);
    size_t length_out = (size_t)CFDataGetLength(data), offset = 0;
    while (offset < length_out) {
        ssize_t n = write(fd, bytes + offset, length_out - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = EIO; perror("write temporary"); goto done; }
        offset += (size_t)n;
    }
    if (fchmod(fd, original->st_mode & 07777) < 0) { perror("preserve permissions"); goto done; }
    if (fsync(fd) < 0) { perror("fsync"); goto done; }
    if (close(fd) < 0) { fd = -1; perror("close temporary"); goto done; }
    fd = -1;
    struct stat current;
    if (lstat(path, &current) < 0) { perror(path); goto done; }
    if (current.st_dev != original->st_dev || current.st_ino != original->st_ino ||
        current.st_size != original->st_size ||
        current.st_mtimespec.tv_sec != original->st_mtimespec.tv_sec ||
        current.st_mtimespec.tv_nsec != original->st_mtimespec.tv_nsec ||
        current.st_ctimespec.tv_sec != original->st_ctimespec.tv_sec ||
        current.st_ctimespec.tv_nsec != original->st_ctimespec.tv_nsec) {
        fprintf(stderr, "%s: destination changed while patching; refusing replacement\n", path);
        goto done;
    }
    if (rename(temporary, path) < 0) { perror("replace destination"); goto done; }
    result = 0;
done:
    if (fd >= 0) close(fd);
    if (result) unlink(temporary);
    free(temporary);
    return result;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <16.x launchd.plist> <15.x launchd.plist>\n", argv[0]); return 1;
    }
    struct stat dst_stat, src_stat;
    CFPropertyListFormat format;
    CFPropertyListRef dst = read_plist(argv[1], &dst_stat, &format);
    if (!dst) return 1;
    CFPropertyListRef src = read_plist(argv[2], &src_stat, NULL);
    if (!src) { CFRelease(dst); return 1; }
    int result = 1;
    CFMutableDictionaryRef copied = NULL;
    CFDataRef serialized = NULL;
    if (dst_stat.st_dev == src_stat.st_dev && dst_stat.st_ino == src_stat.st_ino) {
        fprintf(stderr, "Destination and source must be different files\n"); goto done;
    }
    CFMutableDictionaryRef dst_daemons = daemons(dst, argv[1]), src_daemons = daemons(src, argv[2]);
    if (!dst_daemons || !src_daemons) goto done;
    CFStringRef key = CFSTR("/System/Library/LaunchDaemons/com.apple.oscard.plist");
    CFTypeRef entry = CFDictionaryGetValue(src_daemons, key);
    if (!entry || CFGetTypeID(entry) != CFDictionaryGetTypeID()) {
        fprintf(stderr, "%s: missing oscard LaunchDaemon dictionary\n", argv[2]); goto done;
    }
    CFTypeRef label = CFDictionaryGetValue((CFDictionaryRef)entry, CFSTR("Label"));
    if (!label || !CFEqual(label, CFSTR("com.apple.oscard"))) {
        fprintf(stderr, "%s: unexpected oscard Label\n", argv[2]); goto done;
    }
    copied = (CFMutableDictionaryRef)CFPropertyListCreateDeepCopy(kCFAllocatorDefault, entry,
                                                               kCFPropertyListMutableContainersAndLeaves);
    if (!copied) { fprintf(stderr, "Cannot copy oscard properties\n"); goto done; }
    CFDictionarySetValue(copied, CFSTR("RunAtLoad"), kCFBooleanTrue);
    CFTypeRef previous = CFDictionaryGetValue(dst_daemons, key);
    if (previous && CFEqual(previous, copied)) {
        printf("%s: oscard is already configured with RunAtLoad=true\n", argv[1]); result = 0; goto done;
    }
    CFDictionarySetValue(dst_daemons, key, copied);
    CFErrorRef error = NULL;
    serialized = CFPropertyListCreateData(kCFAllocatorDefault, dst, format, 0, &error);
    if (!serialized) { cf_error("Serialize destination", error); goto done; }
    if (replace_file(argv[1], &dst_stat, serialized)) goto done;
    printf("Updated %s: copied oscard LaunchDaemon from %s; RunAtLoad=true\n", argv[1], argv[2]);
    result = 0;
done:
    if (serialized) CFRelease(serialized);
    if (copied) CFRelease(copied);
    CFRelease(src); CFRelease(dst);
    return result;
}
