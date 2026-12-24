#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <sys/pidfd.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <systemd/sd-bus.h>
#include <time.h>
#include <unistd.h>

/* The broker waits up to 31s for the phone to connect and 20s for Face ID. */
#define DEADLINE_SECONDS 55
/* The polkit dialog's "Use password" protocol, shared with pam_fprintd. */
#define SWITCH_NAME "net.reactivated.Fprint.PasswordSwitch"

static const struct sockaddr_un broker_addr = {
    .sun_family = AF_UNIX,
    .sun_path = "/run/flux-iphone-approval.sock",
};

/* One authentication: the agent that asked, and its "Use password" control. */
struct request {
    struct ucred agent;
    int pidfd;
    struct timespec deadline;
    sd_bus *bus;
    bool password_chosen;
};

static bool socket_option(int fd, int option, void *value, socklen_t size)
{
    socklen_t len = size;
    return getsockopt(fd, SOL_SOCKET, option, value, &len) == 0 && len == size;
}

static bool agent_credentials(struct ucred *peer)
{
    int domain, type;
    struct sockaddr_un addr;
    socklen_t len = sizeof(addr);

    return socket_option(STDIN_FILENO, SO_DOMAIN, &domain, sizeof(domain)) &&
           domain == AF_UNIX &&
           socket_option(STDIN_FILENO, SO_TYPE, &type, sizeof(type)) &&
           type == SOCK_STREAM &&
           getpeername(STDIN_FILENO, (struct sockaddr *)&addr, &len) == 0 &&
           socket_option(STDIN_FILENO, SO_PEERCRED, peer, sizeof(*peer)) &&
           peer->pid > 0 && peer->uid != 0;
}

static bool same_uid(int pidfd, uid_t uid)
{
    struct pidfd_info info = { .mask = PIDFD_INFO_CREDS };
    return ioctl(pidfd, PIDFD_GET_INFO, &info) == 0 &&
           (info.mask & PIDFD_INFO_CREDS) && info.ruid == uid && info.euid == uid;
}

static bool deadline_remaining(const struct timespec *deadline, struct timespec *left)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return false;
    left->tv_sec = deadline->tv_sec - now.tv_sec;
    left->tv_nsec = deadline->tv_nsec - now.tv_nsec;
    if (left->tv_nsec < 0) {
        --left->tv_sec;
        left->tv_nsec += 1000000000L;
    }
    return left->tv_sec >= 0 && (left->tv_sec || left->tv_nsec);
}

static bool is_agent(sd_bus_creds *creds, const struct request *req)
{
    struct pollfd exited = { .fd = req->pidfd, .events = POLLIN };
    pid_t pid;
    uid_t uid;
    return sd_bus_creds_get_pid(creds, &pid) >= 0 && sd_bus_creds_get_euid(creds, &uid) >= 0 &&
           pid == req->agent.pid && uid == req->agent.uid && poll(&exited, 1, 0) == 0;
}

static int use_password(sd_bus_message *message, void *userdata, sd_bus_error *error)
{
    struct request *req = userdata;
    sd_bus_creds *creds = NULL;
    (void)error;
    if (sd_bus_message_has_signature(message, "") > 0 &&
        sd_bus_query_sender_creds(message, SD_BUS_CREDS_PID | SD_BUS_CREDS_EUID, &creds) >= 0 &&
        is_agent(creds, req))
        req->password_chosen = true;
    sd_bus_creds_unref(creds);
    return 0;
}

/* An agent that speaks the protocol owns a per-process bus name and shows
 * "Use password" for this token. Other agents are sent nothing. */
static void offer_password_switch(pam_handle_t *pamh, struct request *req)
{
    sd_bus *bus = NULL;
    sd_bus_creds *creds = NULL;
    unsigned char random[16];
    char token[2 * sizeof(random) + 1], name[96], path[96];

    if (sd_bus_open_system(&bus) < 0)
        return;
    sd_bus_set_method_call_timeout(bus, 2000000);
    snprintf(name, sizeof(name), SWITCH_NAME ".Agent.p%ld", (long)req->agent.pid);
    if (sd_bus_get_name_creds(bus, name, SD_BUS_CREDS_PID | SD_BUS_CREDS_EUID, &creds) < 0 ||
        !is_agent(creds, req) ||
        getrandom(random, sizeof(random), GRND_NONBLOCK) != sizeof(random))
        goto unsupported;
    for (size_t i = 0; i < sizeof(random); i++)
        snprintf(token + 2 * i, 3, "%02x", random[i]);
    snprintf(path, sizeof(path), "/net/reactivated/Fprint/PasswordSwitch/%s", token);
    if (sd_bus_match_signal(bus, NULL, NULL, path, SWITCH_NAME, "UsePassword", use_password, req) < 0 ||
        pam_info(pamh, "fprintd:password-switch:%s", token) != PAM_SUCCESS)
        goto unsupported;
    sd_bus_creds_unref(creds);
    req->bus = bus;
    return;
unsupported:
    sd_bus_creds_unref(creds);
    sd_bus_flush_close_unref(bus);
}

/* A negative bridge fd probes only the agent and its process, without waiting. */
static bool wait_bridge(struct request *req, int bridge, short events)
{
    struct pollfd fds[] = {
        { .fd = STDIN_FILENO, .events = POLLRDHUP },
        { .fd = req->pidfd, .events = POLLIN },
        { .fd = bridge, .events = events },
        { .fd = -1 },
    };
    for (;;) {
        if (req->bus) {
            int processed;
            while ((processed = sd_bus_process(req->bus, NULL)) > 0)
                ;
            if (req->password_chosen)
                return false;
            fds[3].fd = processed < 0 ? -1 : sd_bus_get_fd(req->bus);
            fds[3].events = processed < 0 ? 0 : (short)sd_bus_get_events(req->bus);
        }
        struct timespec left = { 0 };
        if (!deadline_remaining(&req->deadline, &left))
            return false;
        if (bridge < 0)
            left = (struct timespec){ 0 };
        int ready = ppoll(fds, sizeof(fds) / sizeof(fds[0]), &left, NULL);
        if (ready < 0 && errno == EINTR)
            continue;
        /* Cancellation wins even if the broker is simultaneously readable. */
        if (ready < 0 || fds[0].revents || fds[1].revents)
            return false;
        if (bridge < 0 || fds[2].revents)
            return true;
    }
}

static bool request_approval(pam_handle_t *pamh, struct request *req, int bridge, const char *user)
{
    uid_t uid = req->agent.uid;
    if (!wait_bridge(req, -1, 0))
        return false;
    if (connect(bridge, (const struct sockaddr *)&broker_addr, sizeof(broker_addr)) < 0) {
        int error;
        if (errno != EINPROGRESS || !wait_bridge(req, bridge, POLLOUT) ||
            !socket_option(bridge, SO_ERROR, &error, sizeof(error)) || error)
            return false;
    }

    struct ucred broker;
    if (!socket_option(bridge, SO_PEERCRED, &broker, sizeof(broker)) || broker.uid != 0)
        return false;

    unsigned char request[5 + 32];
    size_t length = strnlen(user, 33);
    if (!length || length > 32)
        return false;
    uint32_t net_uid = htonl(uid);
    memcpy(request, &net_uid, sizeof(net_uid));
    request[4] = (unsigned char)length;
    memcpy(request + 5, user, length);
    size_t size = 5 + length;
    size_t sent = 0;
    while (sent < size && wait_bridge(req, bridge, POLLOUT)) {
        ssize_t n = send(bridge, request + sent, size - sent, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n <= 0)
            return false;
        sent += (size_t)n;
    }
    if (sent != size)
        return false;
    offer_password_switch(pamh, req);

    while (wait_bridge(req, bridge, POLLIN)) {
        unsigned char reply[2];
        ssize_t n = recv(bridge, reply, sizeof(reply), 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        return n == 1 && reply[0] == 0x01 && same_uid(req->pidfd, uid) &&
               wait_bridge(req, -1, 0);
    }
    return false;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags;
    (void)argc;
    (void)argv;

    const void *service, *user, *ruser;
    struct request req = { .pidfd = -1 };
    if (geteuid() != 0 ||
        pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service ||
        strcmp(service, "polkit-1") != 0 ||
        pam_get_item(pamh, PAM_USER, &user) != PAM_SUCCESS || !user ||
        pam_get_item(pamh, PAM_RUSER, &ruser) != PAM_SUCCESS ||
        (ruser && *(const char *)ruser && strcmp(user, ruser) != 0) ||
        !agent_credentials(&req.agent))
        return PAM_IGNORE;

    if (!socket_option(STDIN_FILENO, SO_PEERPIDFD, &req.pidfd, sizeof(req.pidfd)))
        return PAM_IGNORE;

    int result = PAM_IGNORE;
    struct passwd pwd, *found;
    char pwbuf[16384];
    if (!same_uid(req.pidfd, req.agent.uid) ||
        getpwnam_r(user, &pwd, pwbuf, sizeof(pwbuf), &found) != 0 || !found ||
        pwd.pw_uid != req.agent.uid)
        goto done;

    if (clock_gettime(CLOCK_MONOTONIC, &req.deadline) != 0)
        goto done;
    req.deadline.tv_sec += DEADLINE_SECONDS;
    int bridge = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (bridge >= 0) {
        if (request_approval(pamh, &req, bridge, user))
            result = PAM_SUCCESS;
        close(bridge);
    }
done:
    if (req.bus)
        sd_bus_flush_close_unref(req.bus);
    close(req.pidfd);
    return result;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}
