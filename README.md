# iPad mini 4, iPadOS 16

This repo contains some necessary patches for iPadOS 16.x iPad mini 4 to be at least partially functional.

THIS DOES NOT CONTAIN ANYTHING FOR THE CELLULAR MINI 4 AT THE MOMENT, ONLY THE WI-FI ONLY MODEL AS THAT IS WHAT I HAVE.

| File           | Description                                                                           |
| -------------- | ------------------------------------------------------------------------------------- |
| `pmuhax.c`     | Kernel patcher that patches the tvOS 16.x A8 kernel so it can use `pmu,d2207` instead of `pmu,d2186` |
| `sandboxpatcher.c` | Transplants iPadOS sandbox profile to tvOS kernel, patches Protobox, and allows process to run unsandboxed if it has no assigned profile            |
| `touch-kextfix.c`  | Adds the iPad mini 4 (J96) AppleMultitouchSPIJ96 codeless-kext registration to a prelinked kernelcache |
| `agxextractor.c`   | Extracts AGXMetalA8 from the tvOS 16.x dyld shared cache as a standalone dylib for the rootfs (un-does cache GOT/stub/objc optimizations, iOS platform, iOS GPU family feature profile). Usage: `agxextractor <tvOS dyld cache dir> <output AGXMetalA8>` |
| `trm.c` | Disables USB restricted mode because iPadOS userland does not work with tvOS restricted mode policy |
| `wlanhashfix.c` | Fixes WLAN hashstore so mini 4 Wi-Fi firmware can load |
| `kextport/kextport-tvos.c` | Grafts iPad specific kexts (including ones specific to iPad mini 4!) and removes *some* tvOS specific kexts |

This is NOT a guide on how to install iPadOS 16.x on the iPad mini 4. Installing iPadOS 16 on the mini 4? Refer to [surrealra1n development branch](https://github.com/pwnerblu/surrealra1n/tree/development) if you want a tool to install this. Remember that not all issues are fixed. Fixes *should be* contributed directly to this repo, not surrealra1n (this is where mini 4 patches go). 

# Information

TRM patch and some patches may be based from [Refract](https://github.com/CelestialSayuki/refract) by [CelestialSayuki](https://github.com/CelestialSayuki). The implementations in this repo do not assume hardcoded offsets 
