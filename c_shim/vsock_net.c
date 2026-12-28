#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int32_t bhv_create_guest_memfd(uint64_t len) {
    int fd = memfd_create("blood-guest-ram", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)len) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return (int32_t)fd;
}

int32_t bhv_unix_listen(const char *path) {
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (listen(fd, 32) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return (int32_t)fd;
}

int32_t bhv_unix_accept_nb(int32_t listen_fd) {
    int fd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    return (fd < 0) ? -1 : (int32_t)fd;
}

int32_t bhv_unix_connect_nb(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return (int32_t)fd;
}

// Returns >0 bytes read, 0 on EOF, -1 on EAGAIN/EWOULDBLOCK, -2 on error
int64_t bhv_fd_read_nb(int32_t fd, uint8_t *buf, uint64_t len) {
    ssize_t n = read(fd, buf, (size_t)len);
    if (n > 0) return (int64_t)n;
    if (n == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return -1;
    return -2;
}

int64_t bhv_fd_write_all(int32_t fd, const uint8_t *buf, uint64_t len) {
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, (size_t)(len - done));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                if (poll(&pfd, 1, 50) <= 0) return -1;
                continue;
            }
            return -1;
        }
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int32_t bhv_unix_send_with_fd(int32_t sock_fd, const uint8_t *msg, uint64_t msg_len, int32_t send_fd) {
    struct iovec iov = { .iov_base = (void *)msg, .iov_len = (size_t)msg_len };
    struct msghdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.msg_iov = &iov;
    hdr.msg_iovlen = 1;
    char cbuf[CMSG_SPACE(sizeof(int))];
    if (send_fd >= 0) {
        hdr.msg_control = cbuf;
        hdr.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&hdr);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        int f = (int)send_fd;
        memcpy(CMSG_DATA(cmsg), &f, sizeof(int));
    }
    ssize_t n = sendmsg(sock_fd, &hdr, MSG_NOSIGNAL);
    return (n < 0) ? -1 : (int32_t)n;
}

void bhv_sleep_ms(uint32_t ms) {
    usleep(ms * 1000U);
}

// Block in kernel poll() on up to 64 FDs until readable or timeout_ms expires
int32_t bhv_poll_fds(const int32_t *fds, uint32_t count, int32_t timeout_ms) {
    if (count == 0) {
        usleep((useconds_t)(timeout_ms * 1000));
        return 0;
    }
    if (count > 64) count = 64;
    struct pollfd pfds[64];
    for (uint32_t i = 0; i < count; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    int r = poll(pfds, count, timeout_ms);
    return (r < 0) ? 0 : (int32_t)r;
}
