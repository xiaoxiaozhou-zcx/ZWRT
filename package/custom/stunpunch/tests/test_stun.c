/* quick functional test for the STUN core (dev only, not shipped) */
#include "../src/stun.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

int main(void)
{
    stun_server_t s[3];
    struct sockaddr_storage m;
    socklen_t ml = sizeof(m);
    char a[80];

    stun_parse_server("stun.miwifi.com:3478", &s[0]);
    stun_parse_server("stun.cloudflare.com:3478", &s[1]);
    stun_parse_server("stun.syncthing.net:3478", &s[2]);

    /* UDP binding */
    if (stun_binding_udp(&s[0], NULL, NULL, 0, 3000, &m, &ml) == 0) {
        addr_to_str(&m, a, sizeof(a));
        printf("[OK] udp binding via %s -> %s\n", s[0].host, a);
    } else {
        printf("[FAIL] udp binding via %s\n", s[0].host);
    }

    /* TCP binding */
    if (stun_binding_tcp(&s[1], NULL, NULL, 0, 3000, &m, &ml) == 0) {
        addr_to_str(&m, a, sizeof(a));
        printf("[OK] tcp binding via %s -> %s\n", s[1].host, a);
    } else {
        printf("[FAIL] tcp binding via %s\n", s[1].host);
    }

    /* NAT classification */
    nat_type_t t = nat_detect(s, 3, NULL, NULL, &m, &ml);
    addr_to_str(&m, a, sizeof(a));
    printf("[OK] nat type: %s / %s (mapping %s)\n",
           nat_type_name(t), nat_type_name_en(t), a);
    return 0;
}
