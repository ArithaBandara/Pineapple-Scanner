#include "scanner.h"

#include <sys/socket.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <stdio.h>

static bool port_expects_client_probe(int port) {
    switch (port) {
        case 80:
        case 8080:
        case 8000:
        case 443:
            return true;
        default:
            return false;
    }
}

static void send_probe(int sock, int port, const scan_config_t *cfg) {
    (void)cfg;
    static const char http_head[] =
        "HEAD / HTTP/1.0\r\nHost: scanner\r\nConnection: close\r\n\r\n";

    switch (port) {
        case 80:
        case 8080:
        case 8000:
        case 443: {
            ssize_t written = write(sock, http_head, sizeof(http_head) - 1);
            (void)written;
            break;
        }
        default:
            break;
    }
}

static void sanitize_banner(char *buf) {
    char cleaned[MAX_BANNER_LEN];
    size_t out = 0;
    bool last_was_space = false;

    for (size_t i = 0; buf[i] != '\0' && out < sizeof(cleaned) - 1; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';

        if (!isprint(c) && c != ' ') continue;

        if (c == ' ') {
            if (last_was_space || out == 0) continue;
            last_was_space = true;
        } else {
            last_was_space = false;
        }
        cleaned[out++] = (char)c;
    }
    if (out > 0 && cleaned[out - 1] == ' ') out--;
    cleaned[out] = '\0';

    snprintf(buf, MAX_BANNER_LEN, "%s", cleaned);
}

void grab_banner(const scan_config_t *cfg, int sock, int port,
                  char *out, size_t out_len) {
    if (out_len == 0) return;
    out[0] = '\0';

    if (port_expects_client_probe(port)) {
        send_probe(sock, port, cfg);
    }

    char raw[MAX_BANNER_LEN];
    ssize_t n = read(sock, raw, sizeof(raw) - 1);

    if (n > 0) {
        raw[n] = '\0';
        sanitize_banner(raw);
        strncpy(out, raw, out_len - 1);
        out[out_len - 1] = '\0';
    } else {
        strncpy(out, "(no banner)", out_len - 1);
        out[out_len - 1] = '\0';
    }
}
