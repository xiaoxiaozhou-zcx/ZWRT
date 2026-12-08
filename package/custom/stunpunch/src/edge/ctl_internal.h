/* SPDX-License-Identifier: MIT */
/*
 * ctl_internal.h - Shared internal declarations between cfg_compile.c & acme_ddns.c
 */
#ifndef STUNPUNCH_PROXY_CTL_INTERNAL_H
#define STUNPUNCH_PROXY_CTL_INTERNAL_H

#include "edge_gateway.h"
#include <uci.h>

void stunpunch_proxy_normalize_domain(const char *raw, char *out, size_t out_sz);

void stunpunch_proxy_split_fqdn(struct uci_package *pkg, const char *fqdn_in,
                      char *rr_out, size_t rr_sz, char *root_out, size_t root_sz);

int stunpunch_proxy_detect_ip(int family, const char *src_mode, const char *src_val,
                    char *ip_out, size_t ip_sz, char *err_out, size_t err_sz);

struct json_object *stunpunch_proxy_load_json_file_obj(const char *path);
int stunpunch_proxy_save_json_file_obj(const char *path, struct json_object *obj);

int stunpunch_proxy_cmd_compile(void);
int stunpunch_proxy_cmd_status(void);
int stunpunch_proxy_cmd_save_manual_cert(const char *id, const char *cert_tmp, const char *key_tmp);
int stunpunch_proxy_cmd_ddns_sync(const char *only_id, bool force);
int stunpunch_proxy_cmd_acme_issue(const char *cert_id, bool force);
int stunpunch_proxy_cmd_acme_renew_all(bool is_cron);

#endif /* STUNPUNCH_PROXY_CTL_INTERNAL_H */
