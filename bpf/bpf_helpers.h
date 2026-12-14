/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/*
 * Minimal, self-contained subset of libbpf's bpf_helpers.h.
 *
 * Only the macros and helper declarations this project needs are provided so
 * that the XDP program can be compiled against plain UAPI-level definitions
 * without pulling in libbpf as a build dependency.
 */
#ifndef __BPF_HELPERS_H
#define __BPF_HELPERS_H

#include <stddef.h>

/* BTF-defined map helpers. */
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define SEC(name) __attribute__((section(name), used))

#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))
#define __hidden __attribute__((visibility("hidden")))

typedef unsigned char __u8;
typedef signed char __s8;
typedef unsigned short __u16;
typedef signed short __s16;
typedef unsigned int __u32;
typedef signed int __s32;
typedef unsigned long long __u64;
typedef signed long long __s64;

#ifndef NULL
#define NULL ((void *)0)
#endif

/* Map update flags. */
#define BPF_ANY 0
#define BPF_NOEXIST 1
#define BPF_EXIST 2

/* Map types used by the program. */
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_HASH 5
#define BPF_MAP_TYPE_PERCPU_ARRAY 6

/*
 * Helper functions are exposed by the kernel through the BPF call
 * instruction.  Taking the address of a "function" with a constant id tells
 * the compiler to emit a call to that helper.
 */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;

/*
 * bpf_loop() (helper id 181) executes callback up to nr_loops times from a
 * single call site.  It keeps the verifier happy with a bounded, non-unrolled
 * rule scan and needs kernel >= 5.17.
 */
static long (*bpf_loop)(__u32 nr_loops, long (*callback_fn)(__u32, void *),
			void *callback_ctx, __u64 flags) = (void *)181;

#ifndef __BYTE_ORDER__
#define __BYTE_ORDER__ __ORDER_LITTLE_ENDIAN__
#endif

static __always_inline __u16 bpf_ntohs(__u16 v)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	return __builtin_bswap16(v);
#else
	return v;
#endif
}

static __always_inline __u32 bpf_ntohl(__u32 v)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	return __builtin_bswap32(v);
#else
	return v;
#endif
}

static __always_inline __u32 bpf_htonl(__u32 v)
{
	return bpf_ntohl(v);
}

#endif /* __BPF_HELPERS_H */
