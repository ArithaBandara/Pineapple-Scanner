#include "scanner.h"

#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

port_state_t probe_port(const scan_config_t *cfg, int port, int *out_sock) {
    *out_sock = -1;

    int sock = socket(cfg->family, SOCK_STREAM, 0);
    if (sock < 0) {
        return PORT_FILTERED;
    }

    if (set_nonblocking(sock) < 0) {
        close(sock);
        return PORT_FILTERED;
    }

    struct sockaddr_storage addr = cfg->target_addr;
    if (cfg->family == AF_INET) {
        ((struct sockaddr_in *)&addr)->sin_port = htons((uint16_t)port);
    } else {
        ((struct sockaddr_in6 *)&addr)->sin6_port = htons((uint16_t)port);
    }

    int rc = connect(sock, (struct sockaddr *)&addr, cfg->addr_len);
    if (rc == 0) {
        *out_sock = sock;
        return PORT_OPEN;
    }

    if (errno != EINPROGRESS) {
        close(sock);
        return PORT_CLOSED;
    }

    fd_set write_fds;
    FD_ZERO(&write_fds);
    FD_SET(sock, &write_fds);

    struct timeval tv;
    tv.tv_sec  = cfg->connect_timeout_ms / 1000;
    tv.tv_usec = (cfg->connect_timeout_ms % 1000) * 1000;

    int sel = select(sock + 1, NULL, &write_fds, NULL, &tv);

    if (sel == 0) {
        close(sock);
        return PORT_FILTERED;
    }
    if (sel < 0) {
        close(sock);
        return PORT_FILTERED;
    }

    int so_error = 0;
    socklen_t len = sizeof(so_error);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0) {
        close(sock);
        return PORT_FILTERED;
    }

    if (so_error != 0) {
        close(sock);
        return PORT_CLOSED;
    }

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags != -1) {
        fcntl(sock, F_SETFL, flags & ~O_NONBLOCK);
    }

    struct timeval rcv_tv;
    rcv_tv.tv_sec  = cfg->read_timeout_ms / 1000;
    rcv_tv.tv_usec = (cfg->read_timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &rcv_tv, sizeof(rcv_tv));

    *out_sock = sock;
    return PORT_OPEN;
}
