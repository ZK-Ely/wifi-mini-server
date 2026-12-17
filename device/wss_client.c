/*
 * wss_client.c —— 设备端 WSS 客户端：连接 Cloudflare Worker /device，带密钥鉴权，
 * 保持长连接（协议层 ping），收到 op=wol 后向局域网广播 WOL 魔术包并回执。
 *
 * 用法：
 *   wss_client --token <DEVICE_TOKEN> [--host wakeonlan.elysia.living] [--port 443]
 *              [--path /device] [--iface br0,wlan0-vxd] [--allow-mac AA:BB:CC:DD:EE:FF,...]
 *              [--ping 30] [--config /mnt/userdata/msrv/wss.conf] [--dry-run-wol]
 *
 * 依赖：mbedTLS 3.6.x（精简配置见 mbedtls_user_config.h），编译时 -DMBEDTLS_CONFIG_FILE。
 * 注意：TLS 证书校验依赖系统时间，设备无 RTC，联网后需先 SNTP 校时再运行本程序。
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>

#ifndef MBEDTLS_CONFIG_FILE
#define MBEDTLS_CONFIG_FILE "mbedtls_user_config.h"
#endif
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/error.h"
#include "mbedtls/platform.h"
#include "mbedtls/version.h"
#include "ca_certs.h"

#define WSS_HOST_DEFAULT "wakeonlan.elysia.living"
#define WSS_PORT_DEFAULT 443
#define WSS_PATH_DEFAULT "/device"
#define WSS_PING_DEFAULT 30
#define WOL_PORT 9
#define MAX_MACS 16
#define RX_BUF_SIZE 8192

static volatile int g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

/* ---------------- 配置 ---------------- */
typedef struct {
    char host[128];
    int port;
    char path[128];
    char token[256];
    char ifaces[256];       /* 逗号分隔，默认 br0,wlan0-vxd */
    char allow_macs[512];   /* 逗号分隔，空=不限 */
    int ping_interval;
    int dry_run_wol;
    char config_path[256];
} wss_cfg_t;
static wss_cfg_t g_cfg;

static void cfg_defaults(wss_cfg_t *c)
{
    memset(c, 0, sizeof(*c));
    snprintf(c->host, sizeof(c->host), "%s", WSS_HOST_DEFAULT);
    c->port = WSS_PORT_DEFAULT;
    snprintf(c->path, sizeof(c->path), "%s", WSS_PATH_DEFAULT);
    snprintf(c->ifaces, sizeof(c->ifaces), "br0,wlan0-vxd");
    c->ping_interval = WSS_PING_DEFAULT;
}

static void logmsg(const char *fmt, ...)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    fprintf(stderr, "[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static void trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
}

static void cfg_load_file(wss_cfg_t *c, const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        trim(k); trim(v);
        if (!strcmp(k, "host")) snprintf(c->host, sizeof(c->host), "%s", v);
        else if (!strcmp(k, "port")) c->port = atoi(v);
        else if (!strcmp(k, "path")) snprintf(c->path, sizeof(c->path), "%s", v);
        else if (!strcmp(k, "token")) snprintf(c->token, sizeof(c->token), "%s", v);
        else if (!strcmp(k, "ifaces") || !strcmp(k, "iface")) snprintf(c->ifaces, sizeof(c->ifaces), "%s", v);
        else if (!strcmp(k, "allow_macs")) snprintf(c->allow_macs, sizeof(c->allow_macs), "%s", v);
        else if (!strcmp(k, "ping_interval")) c->ping_interval = atoi(v);
    }
    fclose(f);
}

/* ---------------- 基础工具 ---------------- */
static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int normalize_mac(const char *in, unsigned char out[6], char txt[18])
{
    unsigned char b[6]; int n = 0;
    for (const char *p = in; *p && n < 6; ) {
        while (*p == ':' || *p == '-' || *p == ' ') p++;
        int h = hexval(p[0]), l = p[0] ? hexval(p[1]) : -1;
        if (h < 0 || l < 0) return -1;
        b[n++] = (unsigned char)((h << 4) | l);
        p += 2;
    }
    if (n != 6) return -1;
    /* 确认后面没有多余非分隔字符 */
    for (const char *p = in; *p; p++) if (*p != ':' && *p != '-' && *p != ' ' && !((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F'))) return -1;
    memcpy(out, b, 6);
    if (txt) snprintf(txt, 18, "%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]);
    return 0;
}
static int mac_allowed(const char *mac_txt)
{
    if (!g_cfg.allow_macs[0]) return 1;
    char copy[512]; snprintf(copy, sizeof(copy), "%s", g_cfg.allow_macs);
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        unsigned char b[6]; char t[18];
        if (normalize_mac(tok, b, t) == 0 && !strcmp(t, mac_txt)) return 1;
    }
    return 0;
}
static void base64_encode(const unsigned char *in, size_t len, char *out)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;
    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63]; out[o++] = tbl[(v >> 12) & 63]; out[o++] = tbl[(v >> 6) & 63]; out[o++] = tbl[v & 63];
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = tbl[(v >> 18) & 63]; out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}

/* ---------------- 极简 JSON 取值（够用即可） ---------------- */
/* 从 JSON 文本中取 "key":"value" 字符串，返回 1 成功 */
static int json_get_string(const char *json, const char *key, char *out, size_t outsz)
{
    char pat[96]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return 0;
    p++;
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < outsz) {
        if (*p == '\\' && p[1]) { p++; char c = *p; if (c == 'n') c = '\n'; else if (c == 'r') c = '\r'; else if (c == 't') c = '\t'; out[j++] = c; p++; }
        else out[j++] = *p++;
    }
    out[j] = 0;
    return 1;
}
static int json_get_bool(const char *json, const char *key, int *out)
{
    char pat[96]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (!strncmp(p, "true", 4)) { *out = 1; return 1; }
    if (!strncmp(p, "false", 5)) { *out = 0; return 1; }
    return 0;
}

/* ---------------- WOL 魔术包 ---------------- */
static int send_wol_on_iface(const char *ifname, const unsigned char mac[6])
{
    if (g_cfg.dry_run_wol) { logmsg("WOL(dry-run) iface=%s mac=%02x:%02x:%02x:%02x:%02x:%02x", ifname, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]); return 0; }
    unsigned char pkt[102];
    memset(pkt, 0xFF, 6);
    for (int i = 0; i < 16; i++) memcpy(pkt + 6 + i * 6, mac, 6);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));

    /* 计算该接口的定向广播地址；取不到则用 255.255.255.255 */
    struct sockaddr_in bcast; memset(&bcast, 0, sizeof(bcast));
    bcast.sin_family = AF_INET; bcast.sin_port = htons(WOL_PORT);
    bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl >= 0) {
        if (ioctl(ctl, SIOCGIFADDR, &ifr) == 0) {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
            struct in_addr ip = sin->sin_addr;
            if (ioctl(ctl, SIOCGIFNETMASK, &ifr) == 0) {
                struct in_addr mask = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr;
                bcast.sin_addr.s_addr = (ip.s_addr & mask.s_addr) | ~mask.s_addr;
            }
        }
        close(ctl);
    }
    int ok = 0;
    for (int i = 0; i < 3; i++) {
        ssize_t n = sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&bcast, sizeof(bcast));
        if (n == (ssize_t)sizeof(pkt)) ok++; else logmsg("WOL sendto %s (%s:%d) fail: %s", ifname, inet_ntoa(bcast.sin_addr), WOL_PORT, strerror(errno));
        usleep(50000);
    }
    close(fd);
    logmsg("WOL sent iface=%s bcast=%s count=%d/3", ifname, inet_ntoa(bcast.sin_addr), ok);
    return ok > 0 ? 0 : -1;
}
static int send_wol_all(const unsigned char mac[6], char *detail, size_t detailsz)
{
    char copy[256]; snprintf(copy, sizeof(copy), "%s", g_cfg.ifaces);
    char oklist[128] = ""; int any = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        trim(tok);
        if (!tok[0]) continue;
        if (send_wol_on_iface(tok, mac) == 0) {
            if (any) strncat(oklist, ",", sizeof(oklist) - strlen(oklist) - 1);
            strncat(oklist, tok, sizeof(oklist) - strlen(oklist) - 1);
            any = 1;
        }
    }
    if (any) snprintf(detail, detailsz, "sent on %s", oklist);
    else snprintf(detail, detailsz, "no interface succeeded");
    return any ? 0 : -1;
}

/* ---------------- mbedTLS 上下文 ---------------- */
typedef struct {
    int fd;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_context entropy;
    mbedtls_x509_crt ca;
    mbedtls_x509_crt client_cert;   /* 可选：mTLS 客户端证书 */
    mbedtls_pk_context client_key;  /* 可选：mTLS 私钥 */
    int has_client_cert;
    unsigned char rx[RX_BUF_SIZE];
    size_t rx_len;
    size_t rx_off;
    uint32_t rng;
} wss_t;

static int rng_cb(void *ctx, unsigned char *out, size_t len)
{
    wss_t *w = (wss_t *)ctx;
    for (size_t i = 0; i < len; i++) {
        w->rng ^= w->rng << 13; w->rng ^= w->rng >> 17; w->rng ^= w->rng << 5;
        out[i] = (unsigned char)(w->rng >> 24);
    }
    return 0;
}

static int net_recv_cb(void *ctx, unsigned char *buf, size_t len)
{
    wss_t *w = (wss_t *)ctx;
    int fd = w->fd;
    struct pollfd p = { fd, POLLIN, 0 };
    int pr = poll(&p, 1, 1000);
    if (pr == 0) return MBEDTLS_ERR_SSL_WANT_READ;
    if (pr < 0) { if (errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ; return MBEDTLS_ERR_NET_RECV_FAILED; }
    ssize_t n = recv(fd, buf, len, 0);
    if (n < 0) { if (errno == EINTR || errno == EAGAIN) return MBEDTLS_ERR_SSL_WANT_READ; return MBEDTLS_ERR_NET_RECV_FAILED; }
    if (n == 0) return 0;
    return (int)n;
}
static int net_send_cb(void *ctx, const unsigned char *buf, size_t len)
{
    wss_t *w = (wss_t *)ctx;
    int fd = w->fd;
    ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
    if (n < 0) { if (errno == EINTR || errno == EAGAIN) return MBEDTLS_ERR_SSL_WANT_WRITE; return MBEDTLS_ERR_NET_SEND_FAILED; }
    return (int)n;
}

static int tcp_connect(const char *host, int port, int timeout_ms)
{
    struct addrinfo hints, *res = NULL, *ai;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    char portstr[16]; snprintf(portstr, sizeof(portstr), "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0); fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int r = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (r != 0 && errno == EINPROGRESS) {
            struct pollfd p = { fd, POLLOUT, 0 };
            if (poll(&p, 1, timeout_ms) <= 0) { close(fd); fd = -1; continue; }
            int err = 0; socklen_t el = sizeof(err);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
            if (err != 0) { close(fd); fd = -1; continue; }
        } else if (r != 0) { close(fd); fd = -1; continue; }
        fcntl(fd, F_SETFL, flags);
        break;
    }
    freeaddrinfo(res);
    return fd;
}

static void wss_free(wss_t *w)
{
    mbedtls_ssl_close_notify(&w->ssl);
    if (w->fd > 0) { close(w->fd); w->fd = -1; }
    mbedtls_ssl_free(&w->ssl);
    mbedtls_ssl_config_free(&w->conf);
    mbedtls_ctr_drbg_free(&w->drbg);
    mbedtls_entropy_free(&w->entropy);
    mbedtls_x509_crt_free(&w->ca);
    if (w->has_client_cert) { mbedtls_x509_crt_free(&w->client_cert); mbedtls_pk_free(&w->client_key); }
}

/* 建立 TCP + TLS；返回 0 成功 */
static int wss_connect(wss_t *w)
{
    int rc;
    mbedtls_ssl_init(&w->ssl);
    mbedtls_ssl_config_init(&w->conf);
    mbedtls_ctr_drbg_init(&w->drbg);
    mbedtls_entropy_init(&w->entropy);
    mbedtls_x509_crt_init(&w->ca);
    w->rx_len = w->rx_off = 0;

    rc = mbedtls_x509_crt_parse(&w->ca, (const unsigned char *)CA_CERTS_PEM, sizeof(CA_CERTS_PEM));
    if (rc < 0) { logmsg("parse CA failed -0x%x", -rc); return -1; }
    logmsg("CA parsed, failures=%d", rc);
    /* 可选：如果 token 文件旁有 client.crt/client.key，则作为 mTLS 客户端证书加载 */
    char crt_path[300], key_path[300];
    snprintf(crt_path, sizeof(crt_path), "%s.client.crt", g_cfg.config_path);
    snprintf(key_path, sizeof(key_path), "%s.client.key", g_cfg.config_path);
    if (access(crt_path, R_OK) == 0 && access(key_path, R_OK) == 0) {
        mbedtls_x509_crt_init(&w->client_cert); mbedtls_pk_init(&w->client_key);
        if (mbedtls_x509_crt_parse_file(&w->client_cert, crt_path) == 0 && mbedtls_pk_parse_keyfile(&w->client_key, key_path, NULL, mbedtls_ctr_drbg_random, &w->drbg) == 0) w->has_client_cert = 1;
    }

    const char *pers = "wss-client";
    rc = mbedtls_ctr_drbg_seed(&w->drbg, mbedtls_entropy_func, &w->entropy, (const unsigned char *)pers, strlen(pers));
    if (rc != 0) { logmsg("drbg seed failed -0x%x", -rc); return -1; }
    rc = mbedtls_ssl_config_defaults(&w->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) { logmsg("ssl config failed -0x%x", -rc); return -1; }
    mbedtls_ssl_conf_authmode(&w->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&w->conf, &w->ca, NULL);
    mbedtls_ssl_conf_rng(&w->conf, mbedtls_ctr_drbg_random, &w->drbg);
    mbedtls_ssl_conf_min_tls_version(&w->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&w->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_read_timeout(&w->conf, 500);

    rc = mbedtls_ssl_setup(&w->ssl, &w->conf);
    if (rc != 0) { logmsg("ssl setup failed -0x%x", -rc); return -1; }
    rc = mbedtls_ssl_set_hostname(&w->ssl, g_cfg.host);
    if (rc != 0) { logmsg("set_hostname failed -0x%x", -rc); return -1; }
    if (w->has_client_cert) mbedtls_ssl_conf_own_cert(&w->conf, &w->client_cert, &w->client_key);

    int fd = tcp_connect(g_cfg.host, g_cfg.port, 10000);
    if (fd < 0) { logmsg("TCP connect %s:%d failed: %s", g_cfg.host, g_cfg.port, strerror(errno)); return -1; }
    w->fd = fd;
    mbedtls_ssl_set_bio(&w->ssl, w, net_send_cb, net_recv_cb, NULL);
    /* 用 rng 种子 */
    w->rng = (uint32_t)time(NULL) ^ (uint32_t)getpid() ^ 0x9E3779B9u;

    for (;;) {
        if (g_stop) { return -1; }
        rc = mbedtls_ssl_handshake(&w->ssl);
        if (rc == 0) break;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        char errbuf[128]; mbedtls_strerror(rc, errbuf, sizeof(errbuf));
        uint32_t vr = mbedtls_ssl_get_verify_result(&w->ssl);
        char vinfo[512] = ""; mbedtls_x509_crt_verify_info(vinfo, sizeof(vinfo), "  ", vr);
        logmsg("TLS handshake failed -0x%x (%s) verify_flags=0x%x info=%s", -rc, errbuf, (unsigned)vr, vinfo);
        return -1;
    }
    logmsg("TLS connected to %s:%d (%s, %s)", g_cfg.host, g_cfg.port, mbedtls_ssl_get_version(&w->ssl), mbedtls_ssl_get_ciphersuite(&w->ssl));
    return 0;
}

static int ssl_write_all(wss_t *w, const unsigned char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        if (g_stop) return -1;
        int rc = mbedtls_ssl_write(&w->ssl, buf + off, len - off);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc <= 0) { char e[128]; mbedtls_strerror(rc, e, sizeof(e)); logmsg("ssl_write failed -0x%x (%s)", -rc, e); return -1; }
        off += (size_t)rc;
    }
    return 0;
}
/* 读满 len 字节（带超时）；返回 0 成功，-1 失败/超时 */
static int ssl_read_exact(wss_t *w, unsigned char *buf, size_t len, int timeout_ms)
{
    size_t got = 0;
    struct timespec t0, now; clock_gettime(CLOCK_MONOTONIC, &t0);
    while (got < len) {
        if (g_stop) return -1;
        int rc = mbedtls_ssl_read(&w->ssl, buf + got, len - got);
        if (rc > 0) { got += (size_t)rc; continue; }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_TIMEOUT) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long el = (now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000;
            if (el > timeout_ms) return got > 0 ? -1 : -2;
            continue;
        }
        if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) { logmsg("peer closed"); return -1; }
        char e[128]; mbedtls_strerror(rc, e, sizeof(e)); logmsg("ssl_read failed -0x%x (%s)", -rc, e); return -1;
    }
    return 0;
}

/* ---------------- WebSocket 握手 ---------------- */
static int ws_handshake(wss_t *w)
{
    unsigned char keyraw[16];
    for (int i = 0; i < 16; i++) { w->rng ^= w->rng << 13; w->rng ^= w->rng >> 17; w->rng ^= w->rng << 5; keyraw[i] = (unsigned char)(w->rng >> 24); }
    char key[32]; base64_encode(keyraw, 16, key);
    char req[2048];
    int n = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: msvd-wss/1.0\r\n\r\n",
        g_cfg.path, g_cfg.host, key);
    if (n <= 0 || n >= (int)sizeof(req)) return -1;
    if (ssl_write_all(w, (const unsigned char *)req, (size_t)n) != 0) return -1;
    /* 读响应头直到 \r\n\r\n */
    char resp[4096]; size_t rl = 0; int found = 0;
    struct timespec t0, now; clock_gettime(CLOCK_MONOTONIC, &t0);
    while (rl < sizeof(resp) - 1) {
        if (g_stop) return -1;
        int rc = mbedtls_ssl_read(&w->ssl, (unsigned char *)resp + rl, sizeof(resp) - 1 - rl);
        if (rc > 0) { rl += (size_t)rc; resp[rl] = 0; if (strstr(resp, "\r\n\r\n")) { found = 1; break; } continue; }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_TIMEOUT) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long el = (now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000;
            if (el > 10000) { logmsg("handshake response timeout"); return -1; }
            continue;
        }
        logmsg("handshake read failed -0x%x", -rc); return -1;
    }
    if (!found) return -1;
    int status = 0; sscanf(resp, "HTTP/%*s %d", &status);
    if (status != 101) { logmsg("WebSocket handshake rejected: HTTP %d (%.120s)", status, strchr(resp, '\r') ? strchr(resp, '\r') + 2 : resp); return -1; }
    /* 检查 Sec-WebSocket-Accept（按 RFC6455 计算期望值） */
    char concat[128]; snprintf(concat, sizeof(concat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    unsigned char digest[20]; char accept[64];
    if (md && mbedtls_md(md, (const unsigned char *)concat, strlen(concat), digest) == 0) {
        base64_encode(digest, 20, accept);
        char hdr[128]; snprintf(hdr, sizeof(hdr), "Sec-WebSocket-Accept: %s", accept);
        if (!strstr(resp, hdr)) { logmsg("bad Sec-WebSocket-Accept"); return -1; }
    }
    logmsg("WebSocket connected (%s)", g_cfg.path);
    return 0;
}

/* ---------------- WebSocket 帧 ---------------- */
static int ws_send_frame(wss_t *w, int opcode, const unsigned char *payload, size_t len)
{
    unsigned char hdr[14]; size_t hl = 0;
    hdr[hl++] = (unsigned char)(0x80 | opcode);
    unsigned char mask[4];
    for (int i = 0; i < 4; i++) { w->rng ^= w->rng << 13; w->rng ^= w->rng >> 17; w->rng ^= w->rng << 5; mask[i] = (unsigned char)(w->rng >> 24); }
    if (len < 126) { hdr[hl++] = (unsigned char)(0x80 | len); }
    else if (len < 65536) { hdr[hl++] = 0x80 | 126; hdr[hl++] = (unsigned char)(len >> 8); hdr[hl++] = (unsigned char)len; }
    else { hdr[hl++] = 0x80 | 127; for (int i = 7; i >= 0; i--) hdr[hl++] = (unsigned char)((uint64_t)len >> (i * 8)); }
    memcpy(hdr + hl, mask, 4); hl += 4;
    unsigned char *out = malloc(hl + len);
    if (!out) return -1;
    memcpy(out, hdr, hl);
    for (size_t i = 0; i < len; i++) out[hl + i] = payload[i] ^ mask[i & 3];
    int r = ssl_write_all(w, out, hl + len);
    free(out);
    return r;
}
static int ws_send_text(wss_t *w, const char *s) { return ws_send_frame(w, 0x1, (const unsigned char *)s, strlen(s)); }
static int ws_send_ping(wss_t *w, const char *tag)
{
    unsigned char p[8]; size_t n = strlen(tag); if (n > sizeof(p)) n = sizeof(p);
    memcpy(p, tag, n);
    return ws_send_frame(w, 0x9, p, n);
}

/* 读一帧；返回 opcode（>=0）或 -1 失败。文本帧内容放入 out */
static int ws_read_frame(wss_t *w, int timeout_ms, char *out, size_t outsz)
{
    unsigned char h[2];
    int rr = ssl_read_exact(w, h, 2, timeout_ms);
    if (rr == -2) return -2; /* 暂无数据（超时），不是错误 */
    if (rr != 0) return -1;
    int opcode = h[0] & 0x0f;
    int masked = (h[1] & 0x80) != 0;
    uint64_t len = h[1] & 0x7f;
    if (len == 126) { unsigned char b[2]; if (ssl_read_exact(w, b, 2, timeout_ms) != 0) return -1; len = ((uint64_t)b[0] << 8) | b[1]; }
    else if (len == 127) { unsigned char b[8]; if (ssl_read_exact(w, b, 8, timeout_ms) != 0) return -1; len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | b[i]; }
    unsigned char mask[4];
    if (masked && ssl_read_exact(w, mask, 4, timeout_ms) != 0) return -1;
    if (len > 65536) { logmsg("frame too large %llu", (unsigned long long)len); return -1; }
    unsigned char *buf = malloc((size_t)len + 1);
    if (!buf) return -1;
    if (len && ssl_read_exact(w, buf, (size_t)len, timeout_ms) != 0) { free(buf); return -1; }
    if (masked) for (uint64_t i = 0; i < len; i++) buf[i] ^= mask[i & 3];
    buf[len] = 0;
    if (out && outsz) { size_t cp = len < outsz - 1 ? (size_t)len : outsz - 1; memcpy(out, buf, cp); out[cp] = 0; }
    free(buf);
    return opcode;
}

/* ---------------- 处理一条文本消息 ---------------- */
static void handle_text(wss_t *w, const char *text)
{
    char op[32] = "";
    if (!json_get_string(text, "op", op, sizeof(op))) return;
    if (!strcmp(op, "wol")) {
        char id[96] = "", mac_in[64] = "";
        if (!json_get_string(text, "id", id, sizeof(id)) || !json_get_string(text, "mac", mac_in, sizeof(mac_in))) { logmsg("wol message missing id/mac: %.120s", text); return; }
        unsigned char mac[6]; char mac_txt[18];
        if (normalize_mac(mac_in, mac, mac_txt) != 0) { logmsg("wol invalid mac '%s'", mac_in); return; }
        char reply[512];
        if (!mac_allowed(mac_txt)) {
            logmsg("wol mac %s rejected by allow_macs", mac_txt);
            snprintf(reply, sizeof(reply), "{\"op\":\"wol_result\",\"id\":\"%s\",\"ok\":false,\"error\":\"mac not allowed\"}", id);
            ws_send_text(w, reply); return;
        }
        logmsg("wol request id=%s mac=%s", id, mac_txt);
        char detail[256];
        int rc = send_wol_all(mac, detail, sizeof(detail));
        snprintf(reply, sizeof(reply), "{\"op\":\"wol_result\",\"id\":\"%s\",\"ok\":%s,\"detail\":\"%s\"}", id, rc == 0 ? "true" : "false", detail);
        ws_send_text(w, reply);
    }
}

/* ---------------- 单次会话：连接 + 握手 + 循环；返回后由 main 决定重连 ---------------- */
static int run_session(void)
{
    wss_t w; memset(&w, 0, sizeof(w));
    if (wss_connect(&w) != 0) { wss_free(&w); return -1; }
    if (ws_handshake(&w) != 0) { wss_free(&w); return -2; }
    /* 首包密钥鉴权：{"op":"auth","token":"<DEVICE_TOKEN>"}，等待 {"op":"auth_ok"} */
    {
        char auth[512];
        snprintf(auth, sizeof(auth), "{\"op\":\"auth\",\"token\":\"%s\"}", g_cfg.token);
        if (ws_send_text(&w, auth) != 0) { wss_free(&w); return -2; }
        int authed = 0;
        for (int tries = 0; tries < 5 && !authed; tries++) {
            char reply[1024];
            int op = ws_read_frame(&w, 5000, reply, sizeof(reply));
            if (op < 0) { logmsg("auth reply read failed / connection closed by server"); wss_free(&w); return -2; }
            if (op == 0xA) continue;
            if (op == 0x8) { logmsg("server closed during auth (code %d)", 0); wss_free(&w); return -2; }
            if (op == 0x1) {
                char rop[32] = "";
                if (json_get_string(reply, "op", rop, sizeof(rop)) && !strcmp(rop, "auth_ok")) authed = 1;
                else logmsg("unexpected auth reply: %.120s", reply);
            }
        }
        if (!authed) { logmsg("authentication failed (wrong DEVICE_TOKEN?)"); wss_free(&w); return -2; }
        logmsg("authenticated (auth_ok)");
    }
    int last_ping = (int)time(NULL);
    int rc = 0;
    for (;;) {
        if (g_stop) break;
        int now = (int)time(NULL);
        if (now - last_ping >= g_cfg.ping_interval) {
            char tag[16]; snprintf(tag, sizeof(tag), "p%d", now & 0xffff);
            if (ws_send_ping(&w, tag) != 0) { rc = -1; break; }
            last_ping = now;
            logmsg("ping sent (%s)", tag);
        }
        char msg[8192];
        int op = ws_read_frame(&w, 500, msg, sizeof(msg));
        if (op == -2) continue; /* 读超时：无消息，继续等待 */
        if (op < 0) { if (g_stop) break; rc = -1; break; }
        if (op == 0x9) { /* 服务端 ping → 回 pong（Cloudflare 一般不主动发，兼容其他实现） */ ws_send_frame(&w, 0xA, (const unsigned char *)msg, strlen(msg)); }
        else if (op == 0xA) { /* pong */ }
        else if (op == 0x1) { handle_text(&w, msg); }
        else if (op == 0x8) { logmsg("server closed WebSocket"); rc = -3; break; }
    }
    wss_free(&w);
    return rc;
}

int main(int argc, char **argv)
{
    cfg_defaults(&g_cfg);
    snprintf(g_cfg.config_path, sizeof(g_cfg.config_path), "/mnt/userdata/msrv/wss.conf");
    /* 先读配置文件（命令行参数可覆盖） */
    for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "--config") && i + 1 < argc) snprintf(g_cfg.config_path, sizeof(g_cfg.config_path), "%s", argv[++i]);
    cfg_load_file(&g_cfg, g_cfg.config_path);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) { i++; }
        else if (!strcmp(argv[i], "--host") && i + 1 < argc) snprintf(g_cfg.host, sizeof(g_cfg.host), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) g_cfg.port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--path") && i + 1 < argc) snprintf(g_cfg.path, sizeof(g_cfg.path), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--token") && i + 1 < argc) snprintf(g_cfg.token, sizeof(g_cfg.token), "%s", argv[++i]);
        else if ((!strcmp(argv[i], "--iface") || !strcmp(argv[i], "--ifaces")) && i + 1 < argc) snprintf(g_cfg.ifaces, sizeof(g_cfg.ifaces), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--allow-mac") && i + 1 < argc) snprintf(g_cfg.allow_macs, sizeof(g_cfg.allow_macs), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--ping") && i + 1 < argc) g_cfg.ping_interval = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dry-run-wol")) g_cfg.dry_run_wol = 1;
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: %s --token <DEVICE_TOKEN> [--host host] [--port 443] [--path /device]\n          [--ifaces br0,wlan0-vxd] [--allow-mac AA:BB:CC:DD:EE:FF,...] [--ping 30]\n          [--config /mnt/userdata/msrv/wss.conf] [--dry-run-wol]\n", argv[0]);
            return 0;
        }
    }
    if (!g_cfg.token[0]) { fprintf(stderr, "error: DEVICE_TOKEN not set (use --token or token= in config)\n"); return 2; }
    if (g_cfg.ping_interval < 5) g_cfg.ping_interval = 5;
    signal(SIGPIPE, SIG_IGN); signal(SIGTERM, on_sig); signal(SIGINT, on_sig);
    logmsg("wss_client starting host=%s:%d path=%s ping=%ds ifaces=%s", g_cfg.host, g_cfg.port, g_cfg.path, g_cfg.ping_interval, g_cfg.ifaces);
    int backoff = 1;
    while (!g_stop) {
        int rc = run_session();
        if (g_stop) break;
        logmsg("session ended (rc=%d), reconnect in %ds", rc, backoff);
        for (int i = 0; i < backoff && !g_stop; i++) sleep(1);
        backoff = backoff < 60 ? backoff * 2 : 60;
        if (rc == -2) backoff = 1; /* 握手被拒：较快重试（例如令牌错） */
    }
    logmsg("wss_client stopped");
    return 0;
}
