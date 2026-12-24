/* "Use password" in the polkit dialog must end the phone wait at once, and only
 * for the token offered to that dialog. Run with DBUS_SYSTEM_BUS_ADDRESS set to
 * a private bus. */
#include "pam_flux_ios_approve.c"

#include <stdarg.h>
#include <stdlib.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static char offered[128];

int pam_prompt(pam_handle_t *pamh, int style, char **response, const char *fmt, ...)
{
    (void)pamh;
    (void)style;
    (void)response;
    va_list args;
    va_start(args, fmt);
    vsnprintf(offered, sizeof(offered), fmt, args);
    va_end(args);
    return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *pamh, int type, const void **item)
{
    (void)pamh;
    (void)type;
    (void)item;
    return PAM_SYSTEM_ERR;
}

static void click_use_password(sd_bus *agent, const char *token)
{
    char path[96];
    snprintf(path, sizeof(path), "/net/reactivated/Fprint/PasswordSwitch/%s", token);
    CHECK(sd_bus_emit_signal(agent, path, SWITCH_NAME, "UsePassword", "") >= 0);
    CHECK(sd_bus_flush(agent) >= 0);
}

/* Waits on a broker that never answers, for up to ms. */
static long long waited(struct request *req, int ms)
{
    int broker[2];
    struct timespec start, end;
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, broker) == 0);
    CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
    req->deadline = start;
    req->deadline.tv_sec += ms / 1000;
    req->deadline.tv_nsec += (ms % 1000) * 1000000L;
    if (req->deadline.tv_nsec >= 1000000000L) {
        req->deadline.tv_sec++;
        req->deadline.tv_nsec -= 1000000000L;
    }
    CHECK(!wait_bridge(req, broker[0], POLLIN));
    CHECK(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
    close(broker[0]);
    close(broker[1]);
    return (end.tv_sec - start.tv_sec) * 1000LL + (end.tv_nsec - start.tv_nsec) / 1000000;
}

int main(void)
{
    int stdin_pair[2];
    struct request req = { .pidfd = -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, stdin_pair) == 0);
    CHECK(dup2(stdin_pair[0], STDIN_FILENO) == STDIN_FILENO);
    CHECK(socket_option(STDIN_FILENO, SO_PEERCRED, &req.agent, sizeof(req.agent)));
    CHECK(socket_option(STDIN_FILENO, SO_PEERPIDFD, &req.pidfd, sizeof(req.pidfd)));

    offer_password_switch(NULL, &req);
    CHECK(!req.bus && !offered[0]); /* a dialog without the protocol gets nothing */

    sd_bus *agent = NULL;
    char name[96];
    CHECK(sd_bus_open_system(&agent) >= 0);
    snprintf(name, sizeof(name), SWITCH_NAME ".Agent.p%ld", (long)getpid());
    CHECK(sd_bus_request_name(agent, name, 0) >= 0);

    offer_password_switch(NULL, &req);
    const char *prefix = "fprintd:password-switch:";
    CHECK(req.bus && !strncmp(offered, prefix, strlen(prefix)));
    const char *token = offered + strlen(prefix);
    CHECK(strlen(token) == 32 && strspn(token, "0123456789abcdef") == 32);

    click_use_password(agent, "00000000000000000000000000000000");
    CHECK(waited(&req, 300) >= 300 && !req.password_chosen);

    click_use_password(agent, token);
    CHECK(waited(&req, 5000) < 2000 && req.password_chosen);

    req.password_chosen = false;
    close(stdin_pair[1]); /* the dialog went away */
    CHECK(waited(&req, 5000) < 2000 && !req.password_chosen);

    puts("PASS: password switch and dialog hang-up end the phone wait");
    sd_bus_flush_close_unref(req.bus);
    sd_bus_flush_close_unref(agent);
    return 0;
}
