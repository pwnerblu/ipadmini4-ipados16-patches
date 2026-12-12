CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra

HDRS = kextport_adrp.h kextport_arm64_decode.h kextport_bindings.h \
       kextport_camera.h kextport_kcexpand.h kextport_reclaim.h kextport_ro.h

bin/kextport-tvos: kextport-tvos.c $(HDRS)
	@mkdir -p bin
	$(CC) $(CFLAGS) kextport-tvos.c -o $@

.PHONY: clean
clean:
	rm -rf bin
