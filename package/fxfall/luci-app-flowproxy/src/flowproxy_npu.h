/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FLOWPROXY_NPU_H
#define FLOWPROXY_NPU_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/*
 * Self-contained ZTE ZX279133 / ZX279132 NPU & 32 MiB SE-DDR UAPI contract.
 * Keeps luci-app-flowproxy 100% decoupled from package/zte/ internal sources
 * (ZWRT 7-package boundary) while locking binary ABI sizes via _Static_assert.
 */

#define FP_SEDDR_DEV_PATH		"/dev/zx279133-seddr"
#define FP_NPU_CTL_DEV_PATH		"/dev/zx279133-ctl"
#define FP_TMP_ADBLOCK_BIN		"/tmp/flowproxy/adblock.bin"

#define ZTE_SEDDR_REQUIRED_SIZE		0x02000000U	/* 32 MiB */
#define ZTE_SEDDR_SUPER_MAGIC		0x5a534452U	/* "ZSDR" */
#define ZTE_SEDDR_SUPER_OFFSET		0x00000100U
#define ZTE_SEDDR_SLICES		7U
#define ZTE_SEDDR_SLICE6_OFFSET		0x01900000U	/* 7 MiB open pool */
#define ZTE_SEDDR_SLICE6_SIZE		0x00700000U
#define ZTE_SEDDR_SLICE6_TAG_RSVD	0x52535644U	/* "RSVD" */

/*
 * FlowProxy claims the top 4 MiB of Slice 6 (0x01c00000 .. 0x01ffffff),
 * leaving 3 MiB (0x01900000 .. 0x01bfffff) untouched as headroom.
 */
#define FP_SEDDR_ARENA_OFFSET		0x01c00000U
#define FP_SEDDR_ARENA_SIZE		0x00400000U	/* 4 MiB */

#define FP_SEDDR_CTRL_OFFSET		0x00000000U	/* 4 KiB control page */
#define FP_SEDDR_CTRL_SIZE		0x00001000U
#define FP_SEDDR_BANK0_OFFSET		0x00001000U	/* 1,792 KiB */
#define FP_SEDDR_BANK1_OFFSET		0x001c1000U	/* 1,792 KiB */
#define FP_SEDDR_SINGLE_BANK_MAX	0x001c0000U	/* 1,835,008 B */
#define FP_SEDDR_MERGED_BANK_MAX	0x00380000U	/* 3,670,016 B (Bank 0+1) */

#define FP_SEDDR_CTRL_MAGIC		0x46505344U	/* "FPSD" */
#define FP_SEDDR_CTRL_VERSION		2U

#define FP_AB_MAGIC			0x46504142U	/* "FPAB" */
#define FP_AB_VERSION			1U

#define FP_AB_FLAG_BLOCK_EXACT		(1U << 0)
#define FP_AB_FLAG_BLOCK_SUFFIX		(1U << 1)
#define FP_AB_FLAG_ALLOW_EXACT		(1U << 2)
#define FP_AB_FLAG_ALLOW_SUFFIX		(1U << 3)

#define FP_RECENT_RING_SLOTS		16U
#define FP_RECENT_HOST_MAX		60U

struct zte_seddr_slice_desc {
	uint32_t offset;
	uint32_t size;
	uint32_t owner_tag;
	uint32_t flags;
};

struct zte_seddr_superblock {
	uint32_t magic;
	uint32_t version;
	uint32_t phys_base;
	uint32_t total_bytes;
	struct zte_seddr_slice_desc slices[ZTE_SEDDR_SLICES];
};
_Static_assert(sizeof(struct zte_seddr_superblock) == 128,
	       "zte_seddr_superblock ABI size mismatch");

struct zte_seddr_info_v2 {
	uint32_t phys_base;
	uint32_t total_bytes;
	uint32_t flags;
	uint32_t reserved;
	uint64_t active_sdt_mask;
};
_Static_assert(sizeof(struct zte_seddr_info_v2) == 24,
	       "zte_seddr_info_v2 ABI size mismatch");

#define ZTE_SEDDR_IOC_MAGIC		'Z'
#define ZTE_SEDDR_IOC_GET_INFO_V2	_IOR(ZTE_SEDDR_IOC_MAGIC, 0x03, struct zte_seddr_info_v2)

/* /dev/zx279133-ctl UAPI subset for zero-copy hardware flow & QoS status */
#define ZTE_NPU_CTL_VERSION		2U
#define ZTE_NPU_CTL_IOC_MAGIC		'Z'

#define ZTE_NPU_FLOW_F_UPSTREAM		(1U << 0)
#define ZTE_NPU_FLOW_F_LAN_ROUTED	(1U << 1)
#define ZTE_NPU_FLOW_F_IN_DDR		(1U << 2)

struct zte_npu_flow_record {
	uint8_t  key[16];
	uint32_t flags;
	uint16_t queue;
	uint16_t meter_bucket;
	uint64_t packets;
	uint64_t bytes;
};
_Static_assert(sizeof(struct zte_npu_flow_record) == 40,
	       "zte_npu_flow_record ABI size mismatch");

struct zte_npu_flows_req {
	uint32_t version;
	uint32_t max_records;
	uint32_t count;
	uint32_t total_zcam;
	uint32_t total_ddr;
	uint32_t reserved;
	uint64_t records_ptr;
};
_Static_assert(sizeof(struct zte_npu_flows_req) == 32,
	       "zte_npu_flows_req ABI size mismatch");

#define ZTE_NPU_CTL_IOC_GET_FLOWS	_IOWR(ZTE_NPU_CTL_IOC_MAGIC, 0x03, struct zte_npu_flows_req)

struct fp_recent_blocked {
	uint32_t ts;
	char     host[FP_RECENT_HOST_MAX];
};
_Static_assert(sizeof(struct fp_recent_blocked) == 64,
	       "fp_recent_blocked must be 64-byte word aligned");

struct fp_seddr_ctrl {
	uint32_t magic;			/* FP_SEDDR_CTRL_MAGIC ("FPSD") */
	uint32_t version;		/* FP_SEDDR_CTRL_VERSION (2) */
	uint32_t active_bank;		/* 0 = Bank0, 1 = Bank1, 2 = Merged(0+1), 0xff = none */
	uint32_t adblock_bytes;		/* Active FPAB byte length */
	uint32_t adblock_rules;		/* Active pruned rule count */
	uint32_t adblock_allows;	/* Active whitelist rule count */
	uint32_t updated_at;		/* Last FPAB compile epoch */
	uint32_t recent_head;		/* Monotonic ring cursor */
	uint64_t queries_total;		/* Total DNS queries processed */
	uint64_t adblock_hits;		/* Total blocked ad queries */
	uint64_t direct_hits;		/* Total direct-domain queries */
	uint64_t aaaa_filtered;		/* Total AAAA/HTTPS NODATA synthesized */
	struct fp_recent_blocked recent[FP_RECENT_RING_SLOTS];
};
_Static_assert(sizeof(struct fp_seddr_ctrl) == 1088,
	       "fp_seddr_ctrl size must remain <= 4096 and 32-bit aligned");

struct fp_ab_header {
	uint32_t magic;			/* FP_AB_MAGIC ("FPAB") */
	uint32_t version;		/* FP_AB_VERSION (1) */
	uint32_t bucket_mask;		/* (2^k - 1), bucket_count = bucket_mask + 1 */
	uint32_t rule_count;		/* Active block rules */
	uint32_t allow_count;		/* Active allow rules */
	uint32_t pool_bytes;		/* Packed string pool size */
	uint32_t compiled_at;		/* Compile timestamp */
	uint32_t crc32;			/* Checksum over buckets + string pool */
};
_Static_assert(sizeof(struct fp_ab_header) == 32,
	       "fp_ab_header must be 32 bytes");

struct fp_ab_bucket {
	uint64_t hash64;		/* 64-bit FNV-1a (non-zero; 0 = empty) */
	uint32_t str_off;		/* Byte offset into string pool */
	uint16_t str_len;		/* Domain length (1..253) */
	uint16_t flags;			/* FP_AB_FLAG_* bitmask */
};
_Static_assert(sizeof(struct fp_ab_bucket) == 16,
	       "fp_ab_bucket must be 16 bytes");

/*
 * ARM64 Write-Combine (MT_NORMAL_NC) safe accessors:
 * NEVER invoke libc memset/memcpy/memcmp on /dev/zx279133-seddr mappings,
 * because musl's memset executes `dc zva` on >= 64B buffers which triggers
 * synchronous SIGBUS Alignment Fault on Non-Cacheable SE-DDR pages.
 */
static inline void fp_wc_fence(void)
{
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
}

static inline void fp_wc_zero32(volatile void *dst, size_t byte_len)
{
	volatile uint32_t *p = (volatile uint32_t *)dst;
	size_t words = byte_len / 4U;
	for (size_t i = 0; i < words; i++)
		p[i] = 0U;
	volatile uint8_t *tail = (volatile uint8_t *)(p + words);
	for (size_t i = 0; i < (byte_len & 3U); i++)
		tail[i] = 0U;
	fp_wc_fence();
}

static inline void fp_wc_write_bytes(volatile void *dst, const void *src, size_t byte_len)
{
	volatile uint32_t *d32 = (volatile uint32_t *)dst;
	const uint8_t *s8 = (const uint8_t *)src;
	size_t words = byte_len / 4U;

	for (size_t i = 0; i < words; i++) {
		uint32_t v;
		memcpy(&v, s8 + i * 4U, 4U);
		d32[i] = v;
	}
	volatile uint8_t *dtail = (volatile uint8_t *)(d32 + words);
	const uint8_t *stail = s8 + words * 4U;
	for (size_t i = 0; i < (byte_len & 3U); i++)
		dtail[i] = stail[i];
	fp_wc_fence();
}

static inline void fp_wc_read_bytes(void *dst, const volatile void *src, size_t byte_len)
{
	fp_wc_fence();
	const volatile uint32_t *s32 = (const volatile uint32_t *)src;
	uint8_t *d8 = (uint8_t *)dst;
	size_t words = byte_len / 4U;

	for (size_t i = 0; i < words; i++) {
		uint32_t v = s32[i];
		memcpy(d8 + i * 4U, &v, 4U);
	}
	const volatile uint8_t *stail = (const volatile uint8_t *)(s32 + words);
	uint8_t *dtail = d8 + words * 4U;
	for (size_t i = 0; i < (byte_len & 3U); i++)
		dtail[i] = stail[i];
}

static inline int fp_wc_str_eq(const volatile uint8_t *wc_str, const char *ram_str, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		uint8_t c = wc_str[i];
		uint8_t r = (uint8_t)ram_str[i];
		if (r >= 'A' && r <= 'Z')
			r = (uint8_t)(r + ('a' - 'A'));
		if (c != r)
			return 0;
	}
	return 1;
}

/* Compact 16-entry nibble CRC-32 (IEEE 802.3, 64B lookup table, zero zlib). */
static inline uint32_t fp_crc32_update(uint32_t crc, const void *data, size_t len)
{
	static const uint32_t tbl[16] = {
		0x00000000U, 0x1db71064U, 0x3b6e20c8U, 0x26d930acU,
		0x76dc4190U, 0x6b6b51f4U, 0x4db26158U, 0x5005713cU,
		0xedb88320U, 0xf00f9344U, 0xd6d6a3e8U, 0xcb61b38cU,
		0x9b64c2b0U, 0x86d3d2d4U, 0xa00ae278U, 0xbdbdf21cU
	};
	const uint8_t *p = (const uint8_t *)data;
	crc = ~crc;
	for (size_t i = 0; i < len; i++) {
		crc = tbl[(crc ^ p[i]) & 0x0fU] ^ (crc >> 4);
		crc = tbl[(crc ^ (p[i] >> 4)) & 0x0fU] ^ (crc >> 4);
	}
	return ~crc;
}

/* Non-zero 64-bit FNV-1a lowercase hash. */
static inline uint64_t fp_fnv1a64_lower(const char *s, size_t len)
{
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < len; i++) {
		uint8_t c = (uint8_t)s[i];
		if (c >= 'A' && c <= 'Z')
			c = (uint8_t)(c + ('a' - 'A'));
		h ^= (uint64_t)c;
		h *= 1099511628211ULL;
	}
	return h ? h : 1ULL;
}

struct fp_seddr_handle {
	int      fd;
	void    *base;
	size_t   size;
	uint32_t phys_base;
	int      is_hw_seddr;
};

static inline void fp_seddr_close(struct fp_seddr_handle *h)
{
	if (!h)
		return;
	if (h->base && h->base != MAP_FAILED)
		munmap(h->base, h->size);
	if (h->fd >= 0)
		close(h->fd);
	memset(h, 0, sizeof(*h));
	h->fd = -1;
}

/*
 * Open and validate ZTE 32 MiB SE-DDR Slice 6 arena (or FP_MOCK_SEDDR_FILE for
 * host unit tests). Verifies Slice 0 "ZSDR" superblock confirms Slice 6 is
 * still unowned "RSVD" before mapping 0x01c00000..0x01ffffff.
 */
static inline int fp_seddr_open(struct fp_seddr_handle *h, int writable)
{
	memset(h, 0, sizeof(*h));
	h->fd = -1;

	const char *mock_path = getenv("FP_MOCK_SEDDR_FILE");
	const char *dev_path = (mock_path && mock_path[0]) ? mock_path : FP_SEDDR_DEV_PATH;
	int oflags = (writable ? O_RDWR : O_RDONLY);
#ifdef O_CLOEXEC
	oflags |= O_CLOEXEC;
#endif

	int fd = open(dev_path, oflags);
	if (fd < 0)
		return -1;
#ifndef O_CLOEXEC
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif

	uint32_t phys = 0x91000000U;
	if (mock_path && mock_path[0]) {
		struct stat st;
		if (fstat(fd, &st) != 0 || (uint64_t)st.st_size < ZTE_SEDDR_REQUIRED_SIZE) {
			close(fd);
			return -1;
		}
		phys = 0x91000000U;
	} else {
		struct zte_seddr_info_v2 info;
		memset(&info, 0, sizeof(info));
		if (ioctl(fd, ZTE_SEDDR_IOC_GET_INFO_V2, &info) != 0 ||
		    info.total_bytes < ZTE_SEDDR_REQUIRED_SIZE) {
			close(fd);
			return -1;
		}
		phys = info.phys_base;
	}

	/* Inspect Slice 0 superblock (+0x100) to guarantee Slice 6 is unowned "RSVD". */
	long page_sz = sysconf(_SC_PAGESIZE);
	if (page_sz <= 0)
		page_sz = 4096;
	void *sb_page = mmap(NULL, (size_t)page_sz, PROT_READ, MAP_SHARED, fd, 0);
	if (sb_page == MAP_FAILED) {
		close(fd);
		return -1;
	}
	struct zte_seddr_superblock sb;
	fp_wc_read_bytes(&sb, (const volatile uint8_t *)sb_page + ZTE_SEDDR_SUPER_OFFSET, sizeof(sb));
	munmap(sb_page, (size_t)page_sz);

	if (sb.magic != ZTE_SEDDR_SUPER_MAGIC ||
	    sb.total_bytes < ZTE_SEDDR_REQUIRED_SIZE ||
	    sb.slices[6].offset != ZTE_SEDDR_SLICE6_OFFSET ||
	    sb.slices[6].size < ZTE_SEDDR_SLICE6_SIZE ||
	    sb.slices[6].owner_tag != ZTE_SEDDR_SLICE6_TAG_RSVD ||
	    sb.slices[6].flags != 0U) {
		close(fd);
		return -1;
	}

	int prot = PROT_READ | (writable ? PROT_WRITE : 0);
	void *arena = mmap(NULL, FP_SEDDR_ARENA_SIZE, prot, MAP_SHARED, fd, (off_t)FP_SEDDR_ARENA_OFFSET);
	if (arena == MAP_FAILED) {
		close(fd);
		return -1;
	}

	h->fd = fd;
	h->base = arena;
	h->size = FP_SEDDR_ARENA_SIZE;
	h->phys_base = phys;
	h->is_hw_seddr = (mock_path && mock_path[0]) ? 2 : 1;
	return 0;
}

/*
 * Return codes for fp_ab_lookup_view():
 *   1 = BLOCKED (matched_out optionally receives matched rule)
 *   0 = PASS (not matched)
 *  -1 = ALLOWED by explicit exception rule (@@||...)
 */
static inline int fp_ab_lookup_view(const volatile uint8_t *view_base, size_t view_cap,
				    const char *host, char *matched_out, size_t matched_cap)
{
	if (!view_base || view_cap < sizeof(struct fp_ab_header) || !host || !host[0])
		return 0;

	struct fp_ab_header hdr;
	fp_wc_read_bytes(&hdr, view_base, sizeof(hdr));
	if (hdr.magic != FP_AB_MAGIC || hdr.version != FP_AB_VERSION)
		return 0;

	uint64_t bcnt = (uint64_t)hdr.bucket_mask + 1ULL;
	if ((bcnt & (bcnt - 1ULL)) != 0ULL || bcnt < 16ULL || bcnt > (1ULL << 20))
		return 0;

	uint64_t buckets_bytes = bcnt * sizeof(struct fp_ab_bucket);
	uint64_t total_needed = sizeof(struct fp_ab_header) + buckets_bytes + (uint64_t)hdr.pool_bytes;
	if (total_needed > (uint64_t)view_cap)
		return 0;

	const volatile struct fp_ab_bucket *buckets =
		(const volatile struct fp_ab_bucket *)(view_base + sizeof(struct fp_ab_header));
	const volatile uint8_t *pool =
		view_base + sizeof(struct fp_ab_header) + (size_t)buckets_bytes;

	size_t hlen = strlen(host);
	while (hlen > 0 && host[hlen - 1] == '.')
		hlen--;
	if (hlen == 0 || hlen > 253)
		return 0;

	/*
	 * Longest-suffix walk from full host (`a.b.example.com`) up to TLD.
	 * The first matching level decides: child `@@||allow.example.com^`
	 * overrides parent `||example.com^` in O(labels) <= 6 probes!
	 */
	const char *cur = host;
	size_t cur_len = hlen;
	int is_exact = 1;

	for (;;) {
		uint64_t h = fp_fnv1a64_lower(cur, cur_len);
		uint32_t idx = (uint32_t)h & hdr.bucket_mask;

		for (uint32_t step = 0; step <= hdr.bucket_mask; step++) {
			const volatile struct fp_ab_bucket *b = &buckets[idx];
			/* Read two 32-bit halves safely across WC mapping */
			const volatile uint32_t *b32 = (const volatile uint32_t *)b;
			uint64_t bh = (uint64_t)b32[0] | ((uint64_t)b32[1] << 32);
			if (bh == 0ULL)
				break;
			if (bh == h) {
				uint32_t str_off = b32[2];
				uint32_t len_flags = b32[3];
				uint16_t slen = (uint16_t)(len_flags & 0xffffU);
				uint16_t flags = (uint16_t)(len_flags >> 16);

				if (slen == cur_len &&
				    (uint64_t)str_off + slen <= hdr.pool_bytes &&
				    fp_wc_str_eq(pool + str_off, cur, cur_len)) {
					uint16_t allow_mask = FP_AB_FLAG_ALLOW_SUFFIX |
							      (is_exact ? FP_AB_FLAG_ALLOW_EXACT : 0U);
					uint16_t block_mask = FP_AB_FLAG_BLOCK_SUFFIX |
							      (is_exact ? FP_AB_FLAG_BLOCK_EXACT : 0U);
					if (flags & allow_mask) {
						if (matched_out && matched_cap > 0) {
							size_t n = cur_len < matched_cap - 1 ? cur_len : matched_cap - 1;
							memcpy(matched_out, cur, n);
							matched_out[n] = '\0';
						}
						return -1;
					}
					if (flags & block_mask) {
						if (matched_out && matched_cap > 0) {
							size_t n = cur_len < matched_cap - 1 ? cur_len : matched_cap - 1;
							memcpy(matched_out, cur, n);
							matched_out[n] = '\0';
						}
						return 1;
					}
					break;
				}
			}
			idx = (idx + 1U) & hdr.bucket_mask;
		}

		const char *dot = memchr(cur, '.', cur_len);
		if (!dot)
			break;
		size_t advance = (size_t)(dot - cur) + 1U;
		if (advance >= cur_len)
			break;
		cur += advance;
		cur_len -= advance;
		is_exact = 0;
	}

	return 0;
}

static inline void fp_seddr_record_blocked(volatile struct fp_seddr_ctrl *ctrl, const char *host)
{
	if (!ctrl || ctrl->magic != FP_SEDDR_CTRL_MAGIC || !host || !host[0])
		return;
	uint32_t seq = ctrl->recent_head;
	uint32_t slot = seq % FP_RECENT_RING_SLOTS;
	struct fp_recent_blocked item;
	memset(&item, 0, sizeof(item));
	item.ts = (uint32_t)time(NULL);
	size_t n = strlen(host);
	if (n >= FP_RECENT_HOST_MAX)
		n = FP_RECENT_HOST_MAX - 1U;
	memcpy(item.host, host, n);
	fp_wc_write_bytes(&ctrl->recent[slot], &item, sizeof(item));
	ctrl->recent_head = seq + 1U;
}

#endif /* FLOWPROXY_NPU_H */
