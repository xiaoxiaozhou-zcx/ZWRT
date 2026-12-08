/* SPDX-License-Identifier: MIT */
/*
 * edge_gateway.h - integrated pure-C11 edge gateway for stunpunch
 * (reverse proxy / DDNS / ACME / relay)
 * Modules:
 *   1. Zero-copy splice(2) IPv6<->IPv4 TCP & stateful UDP port relay (relay.c)
 *   2. Non-blocking epoll + OpenSSL 3 SNI / HTTP / WebSocket reverse proxy (proxy.c)
 *   3. Native OpenSSL 3 cryptographic primitives for ACME v2 & Cloud HMAC (crypto_util.c)
 *   4. Zero-libcurl OpenSSL 3 HTTPS client (http_client.c)
 *   5. 22+1 Provider DNS API driver (dns_cloud_a.c, dns_cloud_b.c, dns_rest.c)
 *   6. UCI -> nftables/edge compiler, DDNS & RFC 8555 ACME v2 engine (cfg_compile.c, acme_ddns.c)
 */
#ifndef STUNPUNCH_EDGE_GATEWAY_H
#define STUNPUNCH_EDGE_GATEWAY_H

#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <json-c/json.h>

#define STUNPUNCH_PROXY_VERSION            "1.3.0"
#define STUNPUNCH_PROXY_RUNTIME_DIR        "/var/run/stunpunch/edge"
#define STUNPUNCH_PROXY_ETC_DIR            "/etc/stunpunch/edge"
#define STUNPUNCH_PROXY_TEXT_DIR           "/etc/stunpunch/edge/text"
#define STUNPUNCH_PROXY_DEFAULT_CONF       "/var/run/stunpunch/edge.conf"
#define STUNPUNCH_PROXY_DEFAULT_STATS      "/var/run/stunpunch/edge/stats.json"
#define STUNPUNCH_PROXY_DEFAULT_PID        "/var/run/stunpunch/edge.pid"
#define STUNPUNCH_PROXY_DEFAULT_LOG        "/var/run/stunpunch/edge/edge.log"
#define STUNPUNCH_PROXY_ACME_HTTP01_DIR    "/var/run/stunpunch/edge/acme-http01"
#define STUNPUNCH_PROXY_ACME_JOB_STATE     "/var/run/stunpunch/edge/acme_job.json"
#define STUNPUNCH_PROXY_NFT_MAIN           "/var/run/stunpunch/edge/nftables.nft"
#define STUNPUNCH_PROXY_NFT_FW4_IN         "/var/run/stunpunch/edge/fw4-input.nft"
#define STUNPUNCH_PROXY_NFT_FW4_FWD        "/var/run/stunpunch/edge/fw4-forward.nft"
#define STUNPUNCH_PROXY_DDNS_STATE         "/etc/stunpunch/edge/state/ddns.json"
#define STUNPUNCH_PROXY_CERT_STATE         "/etc/stunpunch/edge/state/certs.json"

#define STUNPUNCH_PROXY_MAX_ACL            64
#define STUNPUNCH_PROXY_MAX_RELAYS         128
#define STUNPUNCH_PROXY_MAX_CERTS          64
#define STUNPUNCH_PROXY_MAX_CERT_DOMAINS   32
#define STUNPUNCH_PROXY_MAX_PROXY_RULES    128
#define STUNPUNCH_PROXY_MAX_PROXY_PORTS    32
#define STUNPUNCH_PROXY_MAX_CONNS          1024
#define STUNPUNCH_PROXY_MAX_UDP_SESSIONS   512

#define STUNPUNCH_PROXY_HDR_BUF_SIZE       16384
#define STUNPUNCH_PROXY_IO_BUF_SIZE        32768
#define STUNPUNCH_PROXY_SPLICE_CHUNK       65536

typedef enum {
	STUNPUNCH_PROXY_FAM_DUAL = 0,
	STUNPUNCH_PROXY_FAM_IPV6 = 1,
	STUNPUNCH_PROXY_FAM_IPV4 = 2,
} stunpunch_proxy_family_t;

typedef enum {
	STUNPUNCH_PROXY_ACL_NONE = 0,
	STUNPUNCH_PROXY_ACL_ALLOW = 1,
	STUNPUNCH_PROXY_ACL_DENY = 2,
} stunpunch_proxy_acl_mode_t;

typedef enum {
	EV_RELAY_TCP_LISTEN = 1,
	EV_RELAY_UDP_LISTEN = 2,
	EV_RELAY_TCP_CLIENT = 3,
	EV_RELAY_TCP_TARGET = 4,
	EV_RELAY_UDP_TARGET = 5,
	EV_PROXY_LISTEN     = 10,
	EV_PROXY_CLIENT     = 11,
	EV_PROXY_BACKEND    = 12,
} stunpunch_proxy_ev_kind_t;

typedef struct {
	stunpunch_proxy_ev_kind_t kind;
	bool dead;
	void *owner;
} stunpunch_proxy_ev_tag_t;

typedef struct {
	uint8_t family;
	uint8_t prefix_len;
	uint8_t addr[16];
} stunpunch_proxy_cidr_t;

typedef struct {
	stunpunch_proxy_acl_mode_t mode;
	int count;
	stunpunch_proxy_cidr_t items[STUNPUNCH_PROXY_MAX_ACL];
} stunpunch_proxy_acl_t;

typedef struct {
	char name[64];
	stunpunch_proxy_family_t listen_family;
	uint16_t listen_port;
	bool enable_tcp;
	bool enable_udp;
	char target_host[128];
	uint16_t target_port;
	stunpunch_proxy_acl_t acl;
} stunpunch_proxy_relay_cfg_t;

typedef struct {
	char id[64];
	char cert_path[256];
	char key_path[256];
	SSL_CTX *ctx;
	char domains[STUNPUNCH_PROXY_MAX_CERT_DOMAINS][128];
	int domain_count;
} stunpunch_proxy_cert_entry_t;

typedef enum {
	STUNPUNCH_PROXY_PROXY_PASS = 0,
	STUNPUNCH_PROXY_PROXY_REDIRECT = 1,
	STUNPUNCH_PROXY_PROXY_TEXT = 2,
} stunpunch_proxy_proxy_mode_t;

typedef struct {
	char name[64];
	uint16_t listen_port;
	stunpunch_proxy_family_t listen_family;
	bool tls;
	char cert_id[64];
	char domain[128];
	char path_prefix[128];
	bool strip_prefix;
	stunpunch_proxy_proxy_mode_t mode;
	bool backend_tls;
	bool tls_insecure;
	char backend_host[128];
	uint16_t backend_port;
	char redirect_target[256];
	int redirect_code;
	char host_override[128];
	char basic_auth_b64[192];
	stunpunch_proxy_acl_t acl;
	bool acl_reject_close;
	char custom_headers[512]; /* '|'-delimited "Header-Name: value" entries */
	char text_file[256];      /* STUNPUNCH_PROXY_PROXY_TEXT: file containing the text template */
} stunpunch_proxy_proxy_rule_t;

typedef struct {
	char log_file[256];
	char stats_file[256];
	char acme_http01_dir[256];
	int tcp_idle_sec;
	int udp_idle_sec;

	int relay_count;
	stunpunch_proxy_relay_cfg_t *relays;

	int cert_count;
	stunpunch_proxy_cert_entry_t *certs;

	int proxy_count;
	stunpunch_proxy_proxy_rule_t *proxies;
} stunpunch_proxy_config_t;

typedef struct {
	char log_file[256];
	char stats_file[256];
	int tcp_idle_sec;
	int udp_idle_sec;
	int relay_count;
	int cert_count;
	int proxy_count;
} stunpunch_proxy_runtime_meta_t;

#define STUNPUNCH_PROXY_MAX_BIND_STATUS 64

typedef struct {
	uint16_t port;
	char kind[12];   /* "proxy" | "relay" */
	char proto[8];   /* "tcp" | "udp" */
	bool ok;
	bool v6_fallback_only;
	char error[64];
} stunpunch_proxy_bind_info_t;

typedef struct {
	uint64_t relay_tcp_total;
	uint64_t relay_tcp_active;
	uint64_t relay_udp_active;
	uint64_t relay_bytes;
	uint64_t proxy_total;
	uint64_t proxy_active;
	uint64_t proxy_bytes;
	uint64_t acl_drops;
	time_t start_time;

	int bind_count;
	stunpunch_proxy_bind_info_t binds[STUNPUNCH_PROXY_MAX_BIND_STATUS];
} stunpunch_proxy_metrics_t;

typedef struct {
	const char *method;
	const char *url;
	const char *const *headers;
	int header_count;
	const char *body;
	const char *userpwd;
	int ip_family; /* 0=any, 4=v4, 6=v6 */
	bool direct_noproxy;
	int timeout_sec;
} stunpunch_proxy_http_req_t;

typedef struct {
	bool ok;
	long status;
	char *body;
	size_t body_len;
	struct json_object *json;
	char location[512];
	char replay_nonce[256];
	char err[128];
} stunpunch_proxy_http_resp_t;

extern stunpunch_proxy_metrics_t g_metrics;

/* Common Helpers (stunpunch edge.c) */
void stunpunch_proxy_log(const char *level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void stunpunch_proxy_defer_free(void *ptr, void (*dtor)(void *));
bool stunpunch_proxy_parse_cidr(const char *str, stunpunch_proxy_cidr_t *out);
bool stunpunch_proxy_acl_check(const stunpunch_proxy_acl_t *acl, const struct sockaddr_storage *peer);
void stunpunch_proxy_format_addr(const struct sockaddr_storage *ss, char *ip_buf, size_t ip_len, uint16_t *port_out);
int stunpunch_proxy_resolve_target(const char *host, uint16_t port, int pref_family, struct sockaddr_storage *out, socklen_t *out_len);
int stunpunch_proxy_bind_listener(stunpunch_proxy_family_t fam, uint16_t port, int socktype);
int stunpunch_proxy_bind_listener_ex(stunpunch_proxy_family_t fam, uint16_t port, int socktype, bool *v6_fallback_out);
void stunpunch_proxy_record_bind_status(const char *kind, const char *proto, uint16_t port, bool ok, bool v6_fb, const char *err);
void stunpunch_proxy_clear_bind_status(const char *kind);
int stunpunch_proxy_set_nonblock_cloexec(int fd);

/* HTTP Client (http_client.c) */
int stunpunch_proxy_http_perform(const stunpunch_proxy_http_req_t *req, stunpunch_proxy_http_resp_t *resp);
void stunpunch_proxy_http_resp_free(stunpunch_proxy_http_resp_t *resp);
void stunpunch_proxy_url_encode(const char *in, char *out, size_t out_sz);

/* Crypto & TLS Helpers (crypto_util.c) */
void stunpunch_proxy_sha256_hex_buf(const void *data, size_t len, char out_hex[65]);
void stunpunch_proxy_hmac_sha256_hex_buf(const void *key, size_t klen, const void *msg, size_t mlen, char out_hex[65]);
int stunpunch_proxy_hmac_sha256_hexkey_buf(const char *hex_key, const void *msg, size_t mlen, char out_hex[65]);
void stunpunch_proxy_hmac_sha1_b64_buf(const char *key, const char *msg, char out_b64[64]);
int stunpunch_proxy_acme_keygen_file(const char *key_pem);
int stunpunch_proxy_acme_jwk_info(const char *key_pem, const char *token_opt, char *jwk_out, size_t jwk_sz,
                        char *key_auth_out, size_t ka_sz, char *dns01_out, size_t d01_sz);
char *stunpunch_proxy_acme_sign_jws_alloc(const char *key_pem, const char *prot_json, const char *payload_or_null);
char *stunpunch_proxy_acme_make_csr_alloc(const char *key_pem, const char *domains_csv);
struct json_object *stunpunch_proxy_cert_info_json(const char *cert_pem);
int stunpunch_proxy_crypto_cli(int argc, char **argv);
SSL_CTX *stunpunch_proxy_create_fallback_ssl_ctx(void);
SSL_CTX *stunpunch_proxy_create_cert_ssl_ctx(const char *cert_path, const char *key_path, char domains[][128], int *domain_cnt, int max_domains);
SSL_CTX *stunpunch_proxy_create_client_ssl_ctx(bool insecure);

/* 22+1 Provider DNS Driver */
int stunpunch_proxy_dns_record_op(bool is_delete, const char *prov, const char *id, const char *secret,
                        const char *ext_param, const char *root, const char *rr, const char *fqdn,
                        const char *rtype, const char *value, int ttl, char *err_buf, size_t err_sz);

/* Control Plane Subcommands: compile, status, ddns-sync, acme-issue, acme-renew-all, save-manual-cert */
int stunpunch_proxy_ctl_dispatch(const char *subcmd, int argc, char **argv);

/* Relay & Proxy Engines (relay.c, proxy.c) */
int stunpunch_proxy_relay_reload(int epfd, const stunpunch_proxy_config_t *cfg);
void stunpunch_proxy_relay_shutdown(int epfd);
bool stunpunch_proxy_relay_handle_event(int epfd, stunpunch_proxy_ev_tag_t *tag, uint32_t events);
void stunpunch_proxy_relay_sweep(int epfd, time_t now, int tcp_idle, int udp_idle);

int stunpunch_proxy_proxy_reload(int epfd, stunpunch_proxy_config_t *cfg);
void stunpunch_proxy_proxy_shutdown(int epfd);
bool stunpunch_proxy_proxy_handle_event(int epfd, stunpunch_proxy_ev_tag_t *tag, uint32_t events);
void stunpunch_proxy_proxy_sweep(int epfd, time_t now, int idle_sec);

#endif /* STUNPUNCH_EDGE_GATEWAY_H */
