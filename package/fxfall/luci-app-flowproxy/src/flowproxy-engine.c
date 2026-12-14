#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "flowproxy_npu.h"

/* =========================================================================
 * 1. Unified Dual-Stack Set Sanitizer (ipv4_addr / ipv6_addr / ether_addr / inet_service)
 * ========================================================================= */

struct str_vec {
	char  **items;
	size_t  len;
	size_t  cap;
};

static int vec_push(struct str_vec *v, const char *s)
{
	if (v->len == v->cap) {
		size_t ncap = v->cap ? v->cap * 2U : 1024U;
		char **nitems = realloc(v->items, ncap * sizeof(*nitems));
		if (!nitems)
			return -1;
		v->items = nitems;
		v->cap = ncap;
	}
	v->items[v->len] = strdup(s);
	if (!v->items[v->len])
		return -1;
	v->len++;
	return 0;
}

static void vec_free(struct str_vec *v)
{
	for (size_t i = 0; i < v->len; i++)
		free(v->items[i]);
	free(v->items);
	memset(v, 0, sizeof(*v));
}

static int cmp_str_ptr(const void *a, const void *b)
{
	const char *sa = *(const char * const *)a;
	const char *sb = *(const char * const *)b;
	return strcmp(sa, sb);
}

static int is_reserved_v4(uint32_t host_ip)
{
	uint8_t a = (uint8_t)(host_ip >> 24);
	uint8_t b = (uint8_t)(host_ip >> 16);
	if (a == 0 || a == 10 || a == 127 || a >= 224)
		return 1;
	if (a == 169 && b == 254)
		return 1;
	if (a == 172 && b >= 16 && b <= 31)
		return 1;
	if (a == 192 && b == 168)
		return 1;
	if (a == 100 && b >= 64 && b <= 127)
		return 1;
	return 0;
}

static int is_reserved_v6(const struct in6_addr *a6)
{
	const uint8_t *b = a6->s6_addr;
	int all_zero = 1;
	for (int i = 0; i < 15; i++) {
		if (b[i] != 0)
			all_zero = 0;
	}
	if (all_zero && (b[15] == 0 || b[15] == 1))
		return 1;
	if ((b[0] & 0xfeU) == 0xfcU)
		return 1;
	if (b[0] == 0xfeU && (b[1] & 0xc0U) == 0x80U)
		return 1;
	if (b[0] == 0xffU)
		return 1;
	if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x0dU && b[3] == 0xb8U)
		return 1;
	return 0;
}

static int strict_v4_syntax(const char *s)
{
	int dots = 0, digits = 0;
	char first = 0;
	for (const char *p = s; *p; p++) {
		if (*p == '.') {
			if (digits == 0 || digits > 3)
				return 0;
			dots++;
			digits = 0;
			first = 0;
		} else if (*p >= '0' && *p <= '9') {
			if (digits == 0)
				first = *p;
			else if (first == '0')
				return 0;
			digits++;
			if (digits > 3)
				return 0;
		} else {
			return 0;
		}
	}
	return dots == 3 && digits >= 1 && digits <= 3;
}

static int canon_v4_token(const char *tok, int public_only, char out[64])
{
	const char *dash = strchr(tok, '-');
	if (dash) {
		if (public_only || strchr(tok, '/'))
			return 0;
		char left[32], right[32];
		size_t llen = (size_t)(dash - tok);
		size_t rlen = strlen(dash + 1);
		if (!llen || llen >= sizeof(left) || !rlen || rlen >= sizeof(right))
			return 0;
		memcpy(left, tok, llen);
		left[llen] = '\0';
		memcpy(right, dash + 1, rlen + 1);
		struct in_addr a1, a2;
		if (!strict_v4_syntax(left) || !strict_v4_syntax(right) ||
		    inet_pton(AF_INET, left, &a1) != 1 || inet_pton(AF_INET, right, &a2) != 1)
			return 0;
		if (ntohl(a1.s_addr) > ntohl(a2.s_addr))
			return 0;
		char b1[INET_ADDRSTRLEN], b2[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &a1, b1, sizeof(b1));
		inet_ntop(AF_INET, &a2, b2, sizeof(b2));
		snprintf(out, 64, "%s-%s", b1, b2);
		return 1;
	}

	const char *slash = strchr(tok, '/');
	char ip_part[32];
	int plen = -1;
	if (slash) {
		size_t ilen = (size_t)(slash - tok);
		if (!ilen || ilen >= sizeof(ip_part) || !slash[1])
			return 0;
		memcpy(ip_part, tok, ilen);
		ip_part[ilen] = '\0';
		char *end = NULL;
		long p = strtol(slash + 1, &end, 10);
		if (*end || p < (public_only ? 8 : 0) || p > 32)
			return 0;
		plen = (int)p;
	} else {
		if (public_only)
			return 0;
		size_t ilen = strlen(tok);
		if (!ilen || ilen >= sizeof(ip_part))
			return 0;
		memcpy(ip_part, tok, ilen + 1);
	}

	struct in_addr a;
	if (!strict_v4_syntax(ip_part) || inet_pton(AF_INET, ip_part, &a) != 1)
		return 0;

	uint32_t h = ntohl(a.s_addr);
	if (plen >= 0) {
		uint32_t mask = (plen == 0) ? 0U : (~0U << (32 - plen));
		h &= mask;
		a.s_addr = htonl(h);
	}
	if (public_only && is_reserved_v4(h))
		return 0;

	char buf[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &a, buf, sizeof(buf));
	if (plen >= 0)
		snprintf(out, 64, "%s/%d", buf, plen);
	else
		snprintf(out, 64, "%s", buf);
	return 1;
}

static int canon_v6_token(const char *tok, int public_only, char out[128])
{
	const char *dash = strchr(tok, '-');
	if (dash) {
		if (public_only || strchr(tok, '/'))
			return 0;
		char left[64], right[64];
		size_t llen = (size_t)(dash - tok);
		size_t rlen = strlen(dash + 1);
		if (!llen || llen >= sizeof(left) || !rlen || rlen >= sizeof(right))
			return 0;
		memcpy(left, tok, llen);
		left[llen] = '\0';
		memcpy(right, dash + 1, rlen + 1);
		struct in6_addr a1, a2;
		if (inet_pton(AF_INET6, left, &a1) != 1 || inet_pton(AF_INET6, right, &a2) != 1)
			return 0;
		if (memcmp(&a1, &a2, sizeof(a1)) > 0)
			return 0;
		char b1[INET6_ADDRSTRLEN], b2[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &a1, b1, sizeof(b1));
		inet_ntop(AF_INET6, &a2, b2, sizeof(b2));
		snprintf(out, 128, "%s-%s", b1, b2);
		return 1;
	}

	const char *slash = strchr(tok, '/');
	char ip_part[64];
	int plen = -1;
	if (slash) {
		size_t ilen = (size_t)(slash - tok);
		if (!ilen || ilen >= sizeof(ip_part) || !slash[1])
			return 0;
		memcpy(ip_part, tok, ilen);
		ip_part[ilen] = '\0';
		char *end = NULL;
		long p = strtol(slash + 1, &end, 10);
		if (*end || p < (public_only ? 16 : 0) || p > 128)
			return 0;
		plen = (int)p;
	} else {
		if (public_only)
			return 0;
		size_t ilen = strlen(tok);
		if (!ilen || ilen >= sizeof(ip_part))
			return 0;
		memcpy(ip_part, tok, ilen + 1);
	}

	struct in6_addr a6;
	if (inet_pton(AF_INET6, ip_part, &a6) != 1)
		return 0;

	if (plen >= 0) {
		int full_bytes = plen / 8;
		int rem_bits = plen % 8;
		if (full_bytes < 16 && rem_bits > 0) {
			uint8_t mask = (uint8_t)(0xffU << (8 - rem_bits));
			a6.s6_addr[full_bytes] &= mask;
			full_bytes++;
		}
		for (int i = full_bytes; i < 16; i++)
			a6.s6_addr[i] = 0;
	}
	if (public_only && is_reserved_v6(&a6))
		return 0;

	char buf[INET6_ADDRSTRLEN];
	inet_ntop(AF_INET6, &a6, buf, sizeof(buf));
	if (plen >= 0)
		snprintf(out, 128, "%s/%d", buf, plen);
	else
		snprintf(out, 128, "%s", buf);
	return 1;
}

static int canon_mac_token(const char *tok, char out[32])
{
	if (strlen(tok) != 17)
		return 0;
	for (int i = 0; i < 17; i++) {
		if ((i % 3) == 2) {
			if (tok[i] != ':' && tok[i] != '-')
				return 0;
			out[i] = ':';
		} else {
			unsigned char c = (unsigned char)tok[i];
			if (!isxdigit(c))
				return 0;
			out[i] = (char)tolower(c);
		}
	}
	out[17] = '\0';
	return 1;
}

static int canon_port_token(const char *tok, char out[32])
{
	const char *dash = strchr(tok, '-');
	char *end = NULL;
	if (!dash) {
		if (!isdigit((unsigned char)tok[0]))
			return 0;
		long p = strtol(tok, &end, 10);
		if (*end || p < 1 || p > 65535)
			return 0;
		snprintf(out, 32, "%ld", p);
		return 1;
	}
	if (!isdigit((unsigned char)tok[0]) || !isdigit((unsigned char)dash[1]))
		return 0;
	long lo = strtol(tok, &end, 10);
	if (end != dash || lo < 1 || lo > 65535)
		return 0;
	long hi = strtol(dash + 1, &end, 10);
	if (*end || hi < lo || hi > 65535)
		return 0;
	if (lo == hi)
		snprintf(out, 32, "%ld", lo);
	else
		snprintf(out, 32, "%ld-%ld", lo, hi);
	return 1;
}

static int sanitize_stream(FILE *f, const char *stype, int public_only,
			   int strict_mode, struct str_vec *out)
{
	char line[4096];
	while (fgets(line, sizeof(line), f)) {
		char *hash = strchr(line, '#');
		if (hash)
			*hash = '\0';
		for (char *p = line; *p; p++) {
			if (*p == '\r' || *p == '\n' || *p == ',' || *p == ';' || *p == '\t')
				*p = ' ';
		}
		char *save = NULL;
		for (char *tok = strtok_r(line, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
			char norm[128];
			int ok = 0;
			if (!strcmp(stype, "ipv4_addr"))
				ok = canon_v4_token(tok, public_only, norm);
			else if (!strcmp(stype, "ipv6_addr"))
				ok = canon_v6_token(tok, public_only, norm);
			else if (!strcmp(stype, "ether_addr"))
				ok = canon_mac_token(tok, norm);
			else if (!strcmp(stype, "inet_service"))
				ok = canon_port_token(tok, norm);

			if (!ok) {
				if (strict_mode)
					return -1;
				continue;
			}
			if (vec_push(out, norm) != 0)
				return -1;
		}
	}
	return 0;
}

static int cmd_sanitize_set(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: flowproxy-engine sanitize-set <type> [--strict] [--public-only] [files...]\n");
		return 2;
	}
	const char *stype = argv[2];
	if (strcmp(stype, "ipv4_addr") && strcmp(stype, "ipv6_addr") &&
	    strcmp(stype, "ether_addr") && strcmp(stype, "inet_service")) {
		fprintf(stderr, "unsupported set type: %s\n", stype);
		return 2;
	}

	int strict_mode = 0, public_only = 0;
	int argi = 3;
	while (argi < argc && strncmp(argv[argi], "--", 2) == 0) {
		if (!strcmp(argv[argi], "--strict"))
			strict_mode = 1;
		else if (!strcmp(argv[argi], "--public-only"))
			public_only = 1;
		else
			return 2;
		argi++;
	}

	struct str_vec vec = { 0 };
	int rc = 0;

	if (argi == argc) {
		rc = sanitize_stream(stdin, stype, public_only, strict_mode, &vec);
	} else {
		for (; argi < argc; argi++) {
			FILE *f = fopen(argv[argi], "r");
			if (!f) {
				vec_free(&vec);
				return 1;
			}
			rc = sanitize_stream(f, stype, public_only, strict_mode, &vec);
			fclose(f);
			if (rc != 0)
				break;
		}
	}

	if (rc != 0) {
		vec_free(&vec);
		return 1;
	}

	if (vec.len > 1)
		qsort(vec.items, vec.len, sizeof(vec.items[0]), cmp_str_ptr);

	for (size_t i = 0; i < vec.len; i++) {
		if (i > 0 && !strcmp(vec.items[i], vec.items[i - 1]))
			continue;
		puts(vec.items[i]);
	}

	vec_free(&vec);
	return 0;
}

/* =========================================================================
 * 2. Multi-Format AdBlock Compiler -> SE-DDR Slice 6 Ping-Pong Hash Table
 * ========================================================================= */

struct raw_rule {
	char    *domain;
	uint16_t len;
	uint16_t flags;
};

struct rule_list {
	struct raw_rule *items;
	size_t           len;
	size_t           cap;
};

static int rule_list_push(struct rule_list *rl, const char *dom, size_t len, uint16_t flags)
{
	if (!len || len > 253)
		return 0;
	if (rl->len >= 350000U)
		return 0;
	if (rl->len == rl->cap) {
		size_t ncap = rl->cap ? rl->cap * 2U : 4096U;
		struct raw_rule *ni = realloc(rl->items, ncap * sizeof(*ni));
		if (!ni)
			return -1;
		rl->items = ni;
		rl->cap = ncap;
	}
	char *copy = malloc(len + 1U);
	if (!copy)
		return -1;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)dom[i];
		copy[i] = (char)((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
	}
	copy[len] = '\0';
	rl->items[rl->len].domain = copy;
	rl->items[rl->len].len = (uint16_t)len;
	rl->items[rl->len].flags = flags;
	rl->len++;
	return 0;
}

static void rule_list_free(struct rule_list *rl)
{
	for (size_t i = 0; i < rl->len; i++)
		free(rl->items[i].domain);
	free(rl->items);
	memset(rl, 0, sizeof(*rl));
}

static int eq_lit_ci(const char *s, size_t len, const char *lit)
{
	return strlen(lit) == len && strncasecmp(s, lit, len) == 0;
}

static int valid_ad_domain(const char *s, size_t len)
{
	if (len < 3 || len > 253 || s[0] == '.' || s[len - 1] == '.' || s[0] == '-' || s[len - 1] == '-')
		return 0;
	int has_dot = 0, has_alpha = 0;
	int label_len = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '.') {
			if (label_len == 0 || label_len > 63)
				return 0;
			has_dot = 1;
			label_len = 0;
		} else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			has_alpha = 1;
			label_len++;
		} else if ((c >= '0' && c <= '9') || c == '-' || c == '_') {
			label_len++;
		} else {
			return 0;
		}
	}
	if (!has_dot || !has_alpha || label_len == 0 || label_len > 63)
		return 0;

	if (eq_lit_ci(s, len, "localhost") ||
	    eq_lit_ci(s, len, "localhost.localdomain") ||
	    eq_lit_ci(s, len, "broadcasthost") ||
	    eq_lit_ci(s, len, "ip6-localhost") ||
	    eq_lit_ci(s, len, "ip6-loopback") ||
	    (len >= 6 && !strncasecmp(s + len - 6, ".local", 6)) ||
	    (len >= 4 && !strncasecmp(s + len - 4, ".lan", 4)))
		return 0;

	return 1;
}

static int abp_options_dns_global_ok(const char *opt)
{
	if (!opt)
		return 1;
	if (*opt == '$')
		opt++;
	if (!*opt)
		return 1;

	const char *p = opt;
	while (*p) {
		const char *comma = strchr(p, ',');
		size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
		if (tlen > 0 &&
		    !eq_lit_ci(p, tlen, "important") &&
		    !eq_lit_ci(p, tlen, "all"))
			return 0;
		if (!comma)
			break;
		p = comma + 1;
	}
	return 1;
}

static int parse_adblock_line(char *line, uint16_t force_mode, struct rule_list *rl)
{
	while (*line && isspace((unsigned char)*line))
		line++;
	if (!*line || *line == '!' || *line == '#' || *line == '[')
		return 0;

	size_t n = strlen(line);
	while (n > 0 && isspace((unsigned char)line[n - 1]))
		line[--n] = '\0';
	if (!n)
		return 0;

	if (strstr(line, "##") || strstr(line, "#@#") || strstr(line, "#?#") || strstr(line, "#$#"))
		return 0;
	if (line[0] == '/' && line[n - 1] == '/')
		return 0;

	int is_allow = (force_mode == FP_AB_FLAG_ALLOW_SUFFIX);
	const char *p = line;
	if (p[0] == '@' && p[1] == '@') {
		is_allow = 1;
		p += 2;
	}
	if (p[0] == '|' && p[1] == '|') {
		p += 2;
		const char *end = p;
		while (*end && *end != '^' && *end != '$' && *end != '/' && *end != '*')
			end++;
		if (*end != '\0' && *end != '$' &&
		    !(*end == '^' && (end[1] == '\0' || end[1] == '$')))
			return 0;
		const char *opt = (*end == '$') ? end :
				  ((*end == '^' && end[1] == '$') ? (end + 1) : NULL);
		if (!abp_options_dns_global_ok(opt))
			return 0;
		size_t dlen = (size_t)(end - p);
		if (!valid_ad_domain(p, dlen))
			return 0;
		return rule_list_push(rl, p, dlen,
				      is_allow ? FP_AB_FLAG_ALLOW_SUFFIX : FP_AB_FLAG_BLOCK_SUFFIX);
	}

	if (!strncmp(p, "address=/", 9) || !strncmp(p, "server=/", 8) || !strncmp(p, "local=/", 7)) {
		const char *s1 = strchr(p, '/');
		if (!s1)
			return 0;
		s1++;
		const char *s2 = strchr(s1, '/');
		if (!s2)
			return 0;
		if (*s1 == '.')
			s1++;
		size_t dlen = (size_t)(s2 - s1);
		if (!valid_ad_domain(s1, dlen))
			return 0;
		if (!strcmp(s2 + 1, "#"))
			is_allow = 1;
		return rule_list_push(rl, s1, dlen,
				      is_allow ? FP_AB_FLAG_ALLOW_SUFFIX : FP_AB_FLAG_BLOCK_SUFFIX);
	}

	char *comment = strchr(line, '#');
	if (comment) {
		*comment = '\0';
		n = strlen(line);
		while (n > 0 && isspace((unsigned char)line[n - 1]))
			line[--n] = '\0';
		if (!n)
			return 0;
	}

	if (!strncmp(p, "0.0.0.0", 7) || !strncmp(p, "127.0.0.1", 9) ||
	    !strncmp(p, "::1", 3) || (p[0] == ':' && p[1] == ':' && isspace((unsigned char)p[2]))) {
		char *save = NULL;
		char *ip_tok = strtok_r(line, " \t", &save);
		if (!ip_tok || (strcmp(ip_tok, "0.0.0.0") && strcmp(ip_tok, "127.0.0.1") &&
				strcmp(ip_tok, "::") && strcmp(ip_tok, "::1")))
			return 0;
		for (char *htok = strtok_r(NULL, " \t", &save); htok; htok = strtok_r(NULL, " \t", &save)) {
			size_t dlen = strlen(htok);
			if (valid_ad_domain(htok, dlen)) {
				if (rule_list_push(rl, htok, dlen,
						   is_allow ? FP_AB_FLAG_ALLOW_EXACT : FP_AB_FLAG_BLOCK_EXACT) != 0)
					return -1;
			}
		}
		return 0;
	}

	uint16_t flag = is_allow ? FP_AB_FLAG_ALLOW_SUFFIX : FP_AB_FLAG_BLOCK_SUFFIX;
	if (!strncmp(p, "domain:", 7)) {
		p += 7;
	} else if (!strncmp(p, "full:", 5)) {
		p += 5;
		flag = is_allow ? FP_AB_FLAG_ALLOW_EXACT : FP_AB_FLAG_BLOCK_EXACT;
	} else if ((p[0] == '+' || p[0] == '*') && p[1] == '.') {
		p += 2;
	} else if (p[0] == '.') {
		p += 1;
	}

	size_t dlen = strlen(p);
	while (dlen > 0 && p[dlen - 1] == '.')
		dlen--;
	if (!valid_ad_domain(p, dlen))
		return 0;
	return rule_list_push(rl, p, dlen, flag);
}

static int cmp_raw_rule(const void *a, const void *b)
{
	const struct raw_rule *ra = (const struct raw_rule *)a;
	const struct raw_rule *rb = (const struct raw_rule *)b;
	return strcmp(ra->domain, rb->domain);
}

struct build_table {
	struct fp_ab_bucket *buckets;
	uint32_t             mask;
	char                *pool;
	uint32_t             pool_used;
	uint32_t             pool_cap;
};

static int bt_insert(struct build_table *bt, const char *dom, uint16_t len, uint16_t flags)
{
	uint64_t h = fp_fnv1a64_lower(dom, len);
	uint32_t idx = (uint32_t)h & bt->mask;

	for (uint32_t step = 0; step <= bt->mask; step++) {
		struct fp_ab_bucket *b = &bt->buckets[idx];
		if (b->hash64 == 0ULL) {
			if (bt->pool_used + len > bt->pool_cap)
				return -1;
			memcpy(bt->pool + bt->pool_used, dom, len);
			b->hash64 = h;
			b->str_off = bt->pool_used;
			b->str_len = len;
			b->flags = flags;
			bt->pool_used += len;
			return 1;
		}
		if (b->hash64 == h && b->str_len == len &&
		    memcmp(bt->pool + b->str_off, dom, len) == 0) {
			b->flags |= flags;
			return 0;
		}
		idx = (idx + 1U) & bt->mask;
	}
	return -1;
}

static uint16_t bt_find_exact(const struct build_table *bt, const char *dom, size_t len)
{
	uint64_t h = fp_fnv1a64_lower(dom, len);
	uint32_t idx = (uint32_t)h & bt->mask;
	for (uint32_t step = 0; step <= bt->mask; step++) {
		const struct fp_ab_bucket *b = &bt->buckets[idx];
		if (b->hash64 == 0ULL)
			return 0U;
		if (b->hash64 == h && b->str_len == len &&
		    memcmp(bt->pool + b->str_off, dom, len) == 0)
			return b->flags;
		idx = (idx + 1U) & bt->mask;
	}
	return 0U;
}

static int load_rules_file(const char *path, uint16_t force_mode, struct rule_list *rl)
{
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;
	char line[4096];
	while (fgets(line, sizeof(line), f)) {
		if (parse_adblock_line(line, force_mode, rl) != 0) {
			fclose(f);
			return -1;
		}
	}
	fclose(f);
	return 0;
}

static uint32_t next_pow2_buckets(size_t items)
{
	size_t target = (items * 5U) / 3U + 16U;
	uint32_t p = 64U;
	while (p < target && p < (1U << 20))
		p <<= 1;
	return p;
}

static int write_tmp_adblock_file(const char *out_path, const uint8_t *img, size_t img_len)
{
	char tmp_path[512];
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", out_path, (long)getpid());
	int fd = open(tmp_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0)
		return -1;
	size_t off = 0;
	while (off < img_len) {
		ssize_t w = write(fd, img + off, img_len - off);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			close(fd);
			unlink(tmp_path);
			return -1;
		}
		off += (size_t)w;
	}
	close(fd);
	if (rename(tmp_path, out_path) != 0) {
		unlink(tmp_path);
		return -1;
	}
	return 0;
}

static int cmd_adblock_compile(int argc, char **argv)
{
	int use_seddr = 1;
	const char *out_path = FP_TMP_ADBLOCK_BIN;
	struct rule_list rl = { 0 };

	for (int i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "--no-seddr")) {
			use_seddr = 0;
		} else if (!strcmp(argv[i], "--out") && i + 1 < argc) {
			out_path = argv[++i];
		} else if (!strcmp(argv[i], "--allow") && i + 1 < argc) {
			if (load_rules_file(argv[++i], FP_AB_FLAG_ALLOW_SUFFIX, &rl) != 0) {
				rule_list_free(&rl);
				return 1;
			}
		} else if (!strcmp(argv[i], "--block") && i + 1 < argc) {
			if (load_rules_file(argv[++i], FP_AB_FLAG_BLOCK_SUFFIX, &rl) != 0) {
				rule_list_free(&rl);
				return 1;
			}
		} else {
			if (load_rules_file(argv[i], 0U, &rl) != 0) {
				rule_list_free(&rl);
				return 1;
			}
		}
	}

	if (rl.len > 1)
		qsort(rl.items, rl.len, sizeof(rl.items[0]), cmp_raw_rule);

	size_t unique_cnt = 0;
	size_t total_str_cap = 0;
	for (size_t i = 0; i < rl.len; i++) {
		if (unique_cnt > 0 && !strcmp(rl.items[unique_cnt - 1].domain, rl.items[i].domain)) {
			rl.items[unique_cnt - 1].flags |= rl.items[i].flags;
			free(rl.items[i].domain);
			rl.items[i].domain = NULL;
		} else {
			rl.items[unique_cnt] = rl.items[i];
			if (unique_cnt != i)
				rl.items[i].domain = NULL;
			total_str_cap += rl.items[unique_cnt].len;
			unique_cnt++;
		}
	}
	rl.len = unique_cnt;

	uint32_t s1_buckets = next_pow2_buckets(rl.len);
	struct build_table s1 = {
		.buckets = calloc(s1_buckets, sizeof(struct fp_ab_bucket)),
		.mask = s1_buckets - 1U,
		.pool = malloc(total_str_cap + 16U),
		.pool_used = 0,
		.pool_cap = (uint32_t)(total_str_cap + 16U)
	};
	if (!s1.buckets || !s1.pool) {
		free(s1.buckets);
		free(s1.pool);
		rule_list_free(&rl);
		return 1;
	}

	for (size_t i = 0; i < rl.len; i++) {
		uint16_t f = rl.items[i].flags;
		if (f & FP_AB_FLAG_ALLOW_SUFFIX)
			f = FP_AB_FLAG_ALLOW_SUFFIX;
		else if (f & FP_AB_FLAG_ALLOW_EXACT)
			f &= (uint16_t)~FP_AB_FLAG_BLOCK_EXACT;
		if (f & FP_AB_FLAG_BLOCK_SUFFIX)
			f &= (uint16_t)~FP_AB_FLAG_BLOCK_EXACT;
		rl.items[i].flags = f;
		if (f)
			(void)bt_insert(&s1, rl.items[i].domain, rl.items[i].len, f);
	}

	size_t kept_cnt = 0;
	size_t kept_pool_bytes = 0;
	size_t pruned_cnt = 0;

	for (size_t i = 0; i < rl.len; i++) {
		uint16_t f = rl.items[i].flags;
		if (!f)
			continue;

		int redundant = 0;
		if (!(f & (FP_AB_FLAG_ALLOW_EXACT | FP_AB_FLAG_ALLOW_SUFFIX))) {
			const char *p = rl.items[i].domain;
			size_t rem = rl.items[i].len;
			int saw_allow = 0;
			for (;;) {
				const char *dot = memchr(p, '.', rem);
				if (!dot)
					break;
				size_t adv = (size_t)(dot - p) + 1U;
				if (adv >= rem)
					break;
				p += adv;
				rem -= adv;
				uint16_t pf = bt_find_exact(&s1, p, rem);
				if (pf & FP_AB_FLAG_ALLOW_SUFFIX) {
					saw_allow = 1;
					break;
				}
				if ((pf & FP_AB_FLAG_BLOCK_SUFFIX) && !saw_allow) {
					redundant = 1;
					break;
				}
			}
		}

		if (redundant) {
			rl.items[i].flags = 0;
			pruned_cnt++;
		} else {
			kept_cnt++;
			kept_pool_bytes += rl.items[i].len;
		}
	}

	free(s1.buckets);
	free(s1.pool);

	uint32_t final_buckets = next_pow2_buckets(kept_cnt);
	size_t buckets_bytes = (size_t)final_buckets * sizeof(struct fp_ab_bucket);
	size_t img_len = sizeof(struct fp_ab_header) + buckets_bytes + kept_pool_bytes;
	size_t padded_len = (img_len + 3U) & ~(size_t)3U;

	uint8_t *img = calloc(1, padded_len);
	if (!img) {
		rule_list_free(&rl);
		return 1;
	}

	struct build_table final_bt = {
		.buckets = (struct fp_ab_bucket *)(img + sizeof(struct fp_ab_header)),
		.mask = final_buckets - 1U,
		.pool = (char *)(img + sizeof(struct fp_ab_header) + buckets_bytes),
		.pool_used = 0,
		.pool_cap = (uint32_t)kept_pool_bytes
	};

	uint32_t block_rules = 0, allow_rules = 0;
	for (size_t i = 0; i < rl.len; i++) {
		uint16_t f = rl.items[i].flags;
		if (!f)
			continue;
		if (bt_insert(&final_bt, rl.items[i].domain, rl.items[i].len, f) < 0) {
			free(img);
			rule_list_free(&rl);
			return 1;
		}
		if (f & (FP_AB_FLAG_ALLOW_EXACT | FP_AB_FLAG_ALLOW_SUFFIX))
			allow_rules++;
		else
			block_rules++;
	}

	struct fp_ab_header hdr = {
		.magic = FP_AB_MAGIC,
		.version = FP_AB_VERSION,
		.bucket_mask = final_buckets - 1U,
		.rule_count = block_rules,
		.allow_count = allow_rules,
		.pool_bytes = final_bt.pool_used,
		.compiled_at = (uint32_t)time(NULL),
		.crc32 = 0U
	};
	hdr.crc32 = fp_crc32_update(0U, img + sizeof(struct fp_ab_header),
				    buckets_bytes + final_bt.pool_used);
	memcpy(img, &hdr, sizeof(hdr));

	const char *storage_mode = "tmpfs";
	int published = 0;

	if (use_seddr) {
		struct fp_seddr_handle sh;
		if (fp_seddr_open(&sh, 1) == 0) {
			volatile struct fp_seddr_ctrl *ctrl =
				(volatile struct fp_seddr_ctrl *)((volatile uint8_t *)sh.base + FP_SEDDR_CTRL_OFFSET);
			if (ctrl->magic != FP_SEDDR_CTRL_MAGIC || ctrl->version != FP_SEDDR_CTRL_VERSION) {
				fp_wc_zero32(ctrl, sizeof(*ctrl));
				ctrl->version = FP_SEDDR_CTRL_VERSION;
				ctrl->active_bank = 0xffU;
				ctrl->magic = FP_SEDDR_CTRL_MAGIC;
				fp_wc_fence();
			}

			if (padded_len <= FP_SEDDR_SINGLE_BANK_MAX) {
				uint32_t cur_bank = ctrl->active_bank;
				uint32_t next_bank = (cur_bank == 0U) ? 1U : 0U;
				uint32_t bank_off = (next_bank == 0U) ? FP_SEDDR_BANK0_OFFSET : FP_SEDDR_BANK1_OFFSET;
				volatile uint8_t *bank_dst = (volatile uint8_t *)sh.base + bank_off;

				/* Two-phase WC commit: invalidate magic, write payload, seal FPAB header last */
				*(volatile uint32_t *)bank_dst = 0U;
				fp_wc_fence();
				fp_wc_write_bytes(bank_dst + sizeof(hdr),
						  img + sizeof(hdr),
						  padded_len - sizeof(hdr));
				fp_wc_write_bytes(bank_dst, &hdr, sizeof(hdr));
				ctrl->adblock_bytes = (uint32_t)padded_len;
				ctrl->adblock_rules = block_rules;
				ctrl->adblock_allows = allow_rules;
				ctrl->updated_at = hdr.compiled_at;
				fp_wc_fence();
				ctrl->active_bank = next_bank;
				fp_wc_fence();

				unlink(out_path);
				storage_mode = "seddr";
				published = 1;
			} else if (padded_len <= FP_SEDDR_MERGED_BANK_MAX) {
				volatile uint8_t *bank_dst = (volatile uint8_t *)sh.base + FP_SEDDR_BANK0_OFFSET;

				ctrl->active_bank = 0xffU;
				*(volatile uint32_t *)bank_dst = 0U;
				fp_wc_fence();
				fp_wc_write_bytes(bank_dst + sizeof(hdr),
						  img + sizeof(hdr),
						  padded_len - sizeof(hdr));
				fp_wc_write_bytes(bank_dst, &hdr, sizeof(hdr));
				ctrl->adblock_bytes = (uint32_t)padded_len;
				ctrl->adblock_rules = block_rules;
				ctrl->adblock_allows = allow_rules;
				ctrl->updated_at = hdr.compiled_at;
				fp_wc_fence();
				ctrl->active_bank = 2U;
				fp_wc_fence();

				unlink(out_path);
				storage_mode = "seddr_merged";
				published = 1;
			} else {
				ctrl->adblock_bytes = (uint32_t)padded_len;
				ctrl->adblock_rules = block_rules;
				ctrl->adblock_allows = allow_rules;
				ctrl->updated_at = hdr.compiled_at;
				ctrl->active_bank = 0xffU;
				fp_wc_fence();
			}
			fp_seddr_close(&sh);
		}
	}

	if (!published) {
		if (write_tmp_adblock_file(out_path, img, padded_len) != 0) {
			free(img);
			rule_list_free(&rl);
			return 1;
		}
		storage_mode = "tmpfs";
	}

	printf("{\"result\":true,\"storage\":\"%s\",\"rules\":%u,\"allows\":%u,\"pruned\":%zu,\"bytes\":%zu}\n",
	       storage_mode, block_rules, allow_rules, pruned_cnt, padded_len);

	free(img);
	rule_list_free(&rl);
	return 0;
}

/* =========================================================================
 * 3. Live AdBlock Domain Query & SE-DDR Scrub Commands
 * ========================================================================= */

static void json_print_escaped(const char *s)
{
	putchar('"');
	for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
		if (*p == '"' || *p == '\\') {
			putchar('\\');
			putchar(*p);
		} else if (*p >= 0x20 && *p < 0x7f) {
			putchar(*p);
		}
	}
	putchar('"');
}

static int cmd_adblock_query(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: flowproxy-engine adblock-query <domain> [--bin <path>]\n");
		return 2;
	}
	const char *domain = argv[2];
	const char *bin_path = (argc >= 5 && !strcmp(argv[3], "--bin")) ? argv[4] : FP_TMP_ADBLOCK_BIN;

	char matched[256] = { 0 };
	int verdict = 0;
	const char *storage = "none";

	struct fp_seddr_handle sh;
	if (fp_seddr_open(&sh, 0) == 0) {
		const volatile struct fp_seddr_ctrl *ctrl =
			(const volatile struct fp_seddr_ctrl *)((const volatile uint8_t *)sh.base + FP_SEDDR_CTRL_OFFSET);
		if (ctrl->magic == FP_SEDDR_CTRL_MAGIC && ctrl->version == FP_SEDDR_CTRL_VERSION) {
			uint32_t bank = ctrl->active_bank;
			if (bank == 0U || bank == 1U) {
				uint32_t off = (bank == 0U) ? FP_SEDDR_BANK0_OFFSET : FP_SEDDR_BANK1_OFFSET;
				verdict = fp_ab_lookup_view((const volatile uint8_t *)sh.base + off,
							    FP_SEDDR_SINGLE_BANK_MAX, domain, matched, sizeof(matched));
				storage = "seddr";
			} else if (bank == 2U) {
				verdict = fp_ab_lookup_view((const volatile uint8_t *)sh.base + FP_SEDDR_BANK0_OFFSET,
							    FP_SEDDR_MERGED_BANK_MAX, domain, matched, sizeof(matched));
				storage = "seddr_merged";
			}
		}
		fp_seddr_close(&sh);
	}

	if (!strcmp(storage, "none")) {
		int fd = open(bin_path, O_RDONLY);
		if (fd >= 0) {
			struct stat st;
			if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(struct fp_ab_header)) {
				void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
				if (m != MAP_FAILED) {
					verdict = fp_ab_lookup_view((const volatile uint8_t *)m,
								    (size_t)st.st_size, domain, matched, sizeof(matched));
					storage = "tmpfs";
					munmap(m, (size_t)st.st_size);
				}
			}
			close(fd);
		}
	}

	const char *vstr = (verdict > 0) ? "block" : (verdict < 0) ? "allow" : "pass";
	printf("{\"domain\":");
	json_print_escaped(domain);
	printf(",\"verdict\":\"%s\",\"matched\":", vstr);
	json_print_escaped(matched);
	printf(",\"storage\":\"%s\"}\n", storage);
	return 0;
}

static int cmd_seddr_scrub(int argc, char **argv)
{
	int keep_telemetry = (argc >= 3 && !strcmp(argv[2], "--adblock-only"));
	unlink(FP_TMP_ADBLOCK_BIN);

	struct fp_seddr_handle sh;
	if (fp_seddr_open(&sh, 1) == 0) {
		volatile struct fp_seddr_ctrl *ctrl =
			(volatile struct fp_seddr_ctrl *)((volatile uint8_t *)sh.base + FP_SEDDR_CTRL_OFFSET);
		if (keep_telemetry && ctrl->magic == FP_SEDDR_CTRL_MAGIC) {
			ctrl->active_bank = 0xffU;
			ctrl->adblock_bytes = 0U;
			ctrl->adblock_rules = 0U;
			ctrl->adblock_allows = 0U;
			fp_wc_fence();
		} else {
			fp_wc_zero32(ctrl, FP_SEDDR_CTRL_SIZE);
		}
		fp_wc_zero32((volatile uint8_t *)sh.base + FP_SEDDR_BANK0_OFFSET, sizeof(struct fp_ab_header));
		fp_wc_zero32((volatile uint8_t *)sh.base + FP_SEDDR_BANK1_OFFSET, sizeof(struct fp_ab_header));
		fp_seddr_close(&sh);
	}
	return 0;
}

/* =========================================================================
 * 4. ZTE NPU Hardware Offload, SE-DDR Arena & Prism Coexistence Telemetry
 * ========================================================================= */

static void read_sysfs_eth_attr(const char *attr_name, char *buf, size_t cap)
{
	buf[0] = '\0';
	DIR *d = opendir("/sys/bus/platform/devices");
	if (!d)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (!strstr(de->d_name, ".ethernet"))
			continue;
		char path[512];
		snprintf(path, sizeof(path), "/sys/bus/platform/devices/%s/%s", de->d_name, attr_name);
		FILE *f = fopen(path, "r");
		if (f) {
			size_t r = fread(buf, 1, cap - 1U, f);
			buf[r] = '\0';
			fclose(f);
			break;
		}
	}
	closedir(d);
}

static unsigned long long parse_kv_ull(const char *hay, const char *key)
{
	size_t klen = strlen(key);
	const char *p = hay;
	while ((p = strstr(p, key)) != NULL) {
		if ((p == hay || isspace((unsigned char)p[-1])) && p[klen] == '=')
			return strtoull(p + klen + 1, NULL, 0);
		p += klen;
	}
	return 0ULL;
}

static void parse_kv_token(const char *hay, const char *key, char *out, size_t cap)
{
	out[0] = '\0';
	size_t klen = strlen(key);
	const char *p = hay;
	while ((p = strstr(p, key)) != NULL) {
		if ((p == hay || isspace((unsigned char)p[-1])) && p[klen] == '=') {
			const char *v = p + klen + 1;
			size_t i = 0;
			while (v[i] && !isspace((unsigned char)v[i]) && i + 1 < cap) {
				out[i] = v[i];
				i++;
			}
			out[i] = '\0';
			return;
		}
		p += klen;
	}
}

static int cmd_npu_status(void)
{
	char offload_buf[1024];
	char tun_buf[1024];
	read_sysfs_eth_attr("offload_info", offload_buf, sizeof(offload_buf));
	read_sysfs_eth_attr("npu_tun", tun_buf, sizeof(tun_buf));

	int npu_present = (offload_buf[0] != '\0') ? 1 : 0;
	int npu_ready = npu_present ? (int)parse_kv_ull(offload_buf, "ready") : 0;
	unsigned long long ikey_depth = npu_present ? parse_kv_ull(offload_buf, "ikey_depth") : 0ULL;
	char ppu_ver[32] = "";
	if (npu_present)
		parse_kv_token(offload_buf, "ppu_version", ppu_ver, sizeof(ppu_ver));

	int prism_tun_active = (tun_buf[0] != '\0' && parse_kv_ull(tun_buf, "enabled") == 1ULL) ? 1 : 0;

	uint32_t zcam_flows = 0, ddr_flows = 0;
	int ctl_fd = open(FP_NPU_CTL_DEV_PATH, O_RDONLY);
	if (ctl_fd >= 0) {
		struct zte_npu_flow_record one_rec;
		struct zte_npu_flows_req freq;
		memset(&one_rec, 0, sizeof(one_rec));
		memset(&freq, 0, sizeof(freq));
		freq.version = ZTE_NPU_CTL_VERSION;
		freq.max_records = 1U;
		freq.records_ptr = (uint64_t)(uintptr_t)&one_rec;
		if (ioctl(ctl_fd, ZTE_NPU_CTL_IOC_GET_FLOWS, &freq) == 0) {
			npu_present = 1;
			zcam_flows = freq.total_zcam;
			ddr_flows = freq.total_ddr;
		}
		close(ctl_fd);
	}

	int seddr_avail = 0;
	uint32_t seddr_phys = 0;
	uint32_t active_bank = 0xffU;
	uint32_t ab_bytes = 0, ab_rules = 0, ab_allows = 0, ab_updated = 0;
	uint64_t q_total = 0, ab_hits = 0, dir_hits = 0, aaaa_filt = 0;
	struct fp_recent_blocked recent[FP_RECENT_RING_SLOTS];
	uint32_t recent_head = 0;
	memset(recent, 0, sizeof(recent));

	struct fp_seddr_handle sh;
	if (fp_seddr_open(&sh, 0) == 0) {
		seddr_avail = 1;
		seddr_phys = sh.phys_base;
		struct fp_seddr_ctrl snap;
		fp_wc_read_bytes(&snap, (const volatile uint8_t *)sh.base + FP_SEDDR_CTRL_OFFSET, sizeof(snap));
		if (snap.magic == FP_SEDDR_CTRL_MAGIC && snap.version == FP_SEDDR_CTRL_VERSION) {
			active_bank = snap.active_bank;
			ab_bytes = snap.adblock_bytes;
			ab_rules = snap.adblock_rules;
			ab_allows = snap.adblock_allows;
			ab_updated = snap.updated_at;
			q_total = snap.queries_total;
			ab_hits = snap.adblock_hits;
			dir_hits = snap.direct_hits;
			aaaa_filt = snap.aaaa_filtered;
			recent_head = snap.recent_head;
			memcpy(recent, snap.recent, sizeof(recent));
		}
		fp_seddr_close(&sh);
	}

	const char *ab_storage = "none";
	if (active_bank == 0U || active_bank == 1U) {
		ab_storage = "seddr";
	} else if (active_bank == 2U) {
		ab_storage = "seddr_merged";
	} else {
		int fd = open(FP_TMP_ADBLOCK_BIN, O_RDONLY);
		if (fd >= 0) {
			struct fp_ab_header th;
			struct stat st;
			if (fstat(fd, &st) == 0 &&
			    read(fd, &th, sizeof(th)) == (ssize_t)sizeof(th) &&
			    th.magic == FP_AB_MAGIC) {
				ab_storage = "tmpfs";
				ab_bytes = (uint32_t)st.st_size;
				ab_rules = th.rule_count;
				ab_allows = th.allow_count;
				ab_updated = th.compiled_at;
			}
			close(fd);
		}
	}

	if (!seddr_avail) {
		FILE *tf = fopen("/tmp/flowproxy/dns-stats.txt", "r");
		if (tf) {
			unsigned long long qt = 0, ah = 0, dh = 0, af = 0;
			if (fscanf(tf, "%llu %llu %llu %llu", &qt, &ah, &dh, &af) == 4) {
				q_total = qt;
				ab_hits = ah;
				dir_hits = dh;
				aaaa_filt = af;
			}
			fclose(tf);
		}
	}

	printf("{\"npu_present\":%d,\"npu_ready\":%d,\"ppu_version\":", npu_present, npu_ready);
	json_print_escaped(ppu_ver);
	printf(",\"ikey_depth\":%llu,\"zcam_flows\":%u,\"ddr_flows\":%u,\"total_hw_flows\":%u"
	       ",\"prism_tun_active\":%d,\"seddr_avail\":%d,\"seddr_phys\":\"0x%08x\""
	       ",\"seddr_arena_kb\":%u,\"adblock_storage\":\"%s\",\"adblock_bytes\":%u"
	       ",\"adblock_rules\":%u,\"adblock_allows\":%u,\"adblock_updated\":%u"
	       ",\"queries_total\":%llu,\"adblock_hits\":%llu,\"direct_hits\":%llu"
	       ",\"aaaa_filtered\":%llu,\"recent_blocked\":[",
	       ikey_depth, zcam_flows, ddr_flows, zcam_flows + ddr_flows,
	       prism_tun_active, seddr_avail, seddr_phys,
	       seddr_avail ? (FP_SEDDR_ARENA_SIZE / 1024U) : 0U,
	       ab_storage, ab_bytes, ab_rules, ab_allows, ab_updated,
	       (unsigned long long)q_total, (unsigned long long)ab_hits,
	       (unsigned long long)dir_hits, (unsigned long long)aaaa_filt);

	int emitted = 0;
	uint32_t count = recent_head < FP_RECENT_RING_SLOTS ? recent_head : FP_RECENT_RING_SLOTS;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t idx = (recent_head - 1U - i) % FP_RECENT_RING_SLOTS;
		if (!recent[idx].host[0] || !recent[idx].ts)
			continue;
		recent[idx].host[FP_RECENT_HOST_MAX - 1U] = '\0';
		if (emitted++)
			putchar(',');
		printf("{\"ts\":%u,\"host\":", recent[idx].ts);
		json_print_escaped(recent[idx].host);
		putchar('}');
	}
	puts("]}");
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: flowproxy-engine <sanitize-set|adblock-compile|adblock-query|npu-status|seddr-scrub> ...\n");
		return 2;
	}
	if (!strcmp(argv[1], "sanitize-set"))
		return cmd_sanitize_set(argc, argv);
	if (!strcmp(argv[1], "adblock-compile"))
		return cmd_adblock_compile(argc, argv);
	if (!strcmp(argv[1], "adblock-query"))
		return cmd_adblock_query(argc, argv);
	if (!strcmp(argv[1], "npu-status"))
		return cmd_npu_status();
	if (!strcmp(argv[1], "seddr-scrub"))
		return cmd_seddr_scrub(argc, argv);

	fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
	return 2;
}
