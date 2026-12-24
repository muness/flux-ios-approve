/* Offers the iPhone beside the polkit dialog's own two methods: first with the
 * fingerprint reader, then with the password field. PAM asks one thing at a
 * time, so the local method runs in a child process while this one watches the
 * phone; whichever answers first wins and the child is killed, which releases
 * the reader. */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef BROKER_SOCKET /* the test redirects all of these */
#define BROKER_SOCKET "/run/flux-ios-approve.sock"
#define BROKER_UID 0
#define MODULE_UID 0
#define POLKIT_PAM "/etc/pam.d/polkit-1"
#define LID_CLOSED "/usr/bin/omarchy-hw-laptop-closed"
#define MODULE_DIR "/usr/lib/security/"
#endif

#define OUR_MODULE "pam_flux_ios_approve.so"
#define BROKER_ASKING 0x02
#define BROKER_APPROVED 0x01
#define NOT_ASKING (-1)
#define DIALOG_GONE (-2)

struct agent {
    struct ucred cred;
    int pidfd;
};

/* The fingerprint rules that follow this module in polkit-1. */
struct stack {
    int rules; /* how many, so a jump can pass exactly them */
    bool lid_gate;
    bool password_next; /* system-auth follows and will check a typed password */
    bool required;      /* a fingerprint rule that is not just another way in */
    char module[256]; /* empty when there is no fingerprint rule */
    char args[256];
};

struct child {
    pid_t pid;
    int result; /* read end of its result pipe */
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

static bool agent_gone(const struct agent *agent)
{
    struct pollfd fds[] = {
        { .fd = STDIN_FILENO, .events = POLLRDHUP },
        { .fd = agent->pidfd, .events = POLLIN },
    };
    return poll(fds, 2, 0) > 0;
}

/* Takes the next word, or a whole [bracketed control]. */
static char *next_word(char **rest)
{
    char *start = *rest + strspn(*rest, " \t");
    if (!*start || *start == '\n')
        return NULL;
    char *end = *start == '[' ? strchr(start, ']') : NULL;
    end = end ? end + 1 : start + strcspn(start, " \t\n");
    *rest = *end ? end + 1 : end;
    *end = '\0';
    return start;
}

static void read_stack(struct stack *stack)
{
    FILE *file = fopen(POLKIT_PAM, "re");
    if (!file)
        return;
    char line[1024];
    bool ours_seen = false;
    while (fgets(line, sizeof(line), file)) {
        char *rest = line;
        const char *type = next_word(&rest);
        if (!type || (strcmp(type, "auth") && strcmp(type, "-auth")))
            continue;
        const char *control = next_word(&rest);
        const char *module = control ? next_word(&rest) : NULL;
        if (!module)
            break;
        const char *slash = strrchr(module, '/');
        const char *name = slash ? slash + 1 : module;
        rest[strcspn(rest, "\n")] = '\0';

        if (!ours_seen) {
            ours_seen = !strcmp(name, OUR_MODULE);
        } else if (!strcmp(name, "pam_exec.so") && strstr(rest, "omarchy-hw-laptop-closed")) {
            stack->required |= strcmp(control, "[success=1 default=ignore]") != 0;
            stack->lid_gate = true;
            stack->rules++;
        } else if (!strncmp(name, "pam_fprintd", 11) && !stack->module[0]) {
            stack->required |= strcmp(control, "sufficient") != 0;
            snprintf(stack->module, sizeof(stack->module), "%s%s", slash ? "" : MODULE_DIR, module);
            snprintf(stack->args, sizeof(stack->args), "%s", rest);
            stack->rules++;
        } else {
            stack->password_next = !strcmp(control, "include") && !strcmp(module, "system-auth");
            break;
        }
    }
    fclose(file);
}

/* Returns the connection once the broker has said it is asking the phone.
 * NOT_ASKING lets the rest of the stack run as if we were absent; DIALOG_GONE
 * means there is nobody left to run it for. */
static int ask_phone(const struct agent *agent, const char *user)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", BROKER_SOCKET);
    size_t length = strnlen(user, 33);
    if (!length || length > 32)
        return NOT_ASKING;
    unsigned char request[5 + 32];
    uint32_t net_uid = htonl(agent->cred.uid);
    memcpy(request, &net_uid, sizeof(net_uid));
    request[4] = (unsigned char)length;
    memcpy(request + 5, user, length);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return NOT_ASKING;
    struct ucred broker;
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        !socket_option(fd, SO_PEERCRED, &broker, sizeof(broker)) || broker.uid != BROKER_UID ||
        send(fd, request, 5 + length, MSG_NOSIGNAL) != (ssize_t)(5 + length))
        goto fail;

    struct pollfd fds[] = {
        { .fd = STDIN_FILENO, .events = POLLRDHUP },
        { .fd = agent->pidfd, .events = POLLIN },
        { .fd = fd, .events = POLLIN },
    };
    int ready;
    do
        ready = poll(fds, 3, 5000);
    while (ready < 0 && errno == EINTR);
    unsigned char reply;
    if (ready > 0 && !fds[0].revents && !fds[1].revents &&
        recv(fd, &reply, 1, 0) == 1 && reply == BROKER_ASKING)
        return fd;
fail:
    close(fd);
    return agent_gone(agent) ? DIALOG_GONE : NOT_ASKING;
}

static bool lid_closed(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        /* The standard streams are the dialog's protocol. */
        int null = open("/dev/null", O_RDWR);
        if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0 ||
            dup2(null, STDERR_FILENO) < 0)
            _exit(127);
        execl(LID_CLOSED, LID_CLOSED, (char *)NULL);
        _exit(127);
    }
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status);
}

/* Child: runs the stack's own fingerprint module, which talks to the dialog and
 * offers its "Use password" button. */
static void scan_finger(pam_handle_t *pamh, struct stack *stack, int out)
{
    unsigned char code = PAM_AUTHINFO_UNAVAIL;
    if (!stack->lid_gate || !lid_closed()) {
        const char *argv[16];
        int argc = 0;
        char *rest = stack->args, *word;
        while (argc < 16 && (word = next_word(&rest)))
            argv[argc++] = word;
        void *module = dlopen(stack->module, RTLD_NOW);
        int (*authenticate)(pam_handle_t *, int, int, const char **) = NULL;
        if (module)
            *(void **)&authenticate = dlsym(module, "pam_sm_authenticate");
        if (authenticate)
            code = (unsigned char)authenticate(pamh, 0, argc, argv);
    }
    if (write(out, &code, 1) != 1)
        _exit(1);
}

/* Child: asks the dialog for the password and hands it to the parent. */
static void read_password(pam_handle_t *pamh, int out)
{
    const void *item;
    if (pam_get_item(pamh, PAM_CONV, &item) != PAM_SUCCESS || !item)
        _exit(1);
    const struct pam_conv *conv = item;
    const struct pam_message message = { .msg_style = PAM_PROMPT_ECHO_OFF, .msg = "Password: " };
    const struct pam_message *messages[] = { &message };
    struct pam_response *response = NULL;
    if (conv->conv(1, messages, &response, conv->appdata_ptr) != PAM_SUCCESS || !response || !response->resp)
        _exit(1);
    size_t size = strnlen(response->resp, PAM_MAX_RESP_SIZE - 1) + 1;
    response->resp[size - 1] = '\0';
    ssize_t written = write(out, response->resp, size); /* atomic below PIPE_BUF */
    explicit_bzero(response->resp, size);
    if (written != (ssize_t)size)
        _exit(1);
}

/* Starts the fingerprint scan when stack is given, else the password prompt. */
static bool start(struct child *child, pam_handle_t *pamh, struct stack *stack, int phone)
{
    int pipes[2];
    if (pipe2(pipes, O_CLOEXEC) < 0)
        return false;
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        close(pipes[0]);
        if (phone >= 0)
            close(phone); /* so that closing ours alone ends the phone request */
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent)
            _exit(1);
        if (stack)
            scan_finger(pamh, stack, pipes[1]);
        else
            read_password(pamh, pipes[1]);
        _exit(0);
    }
    close(pipes[1]);
    if (pid < 0) {
        close(pipes[0]);
        return false;
    }
    *child = (struct child){ .pid = pid, .result = pipes[0] };
    return true;
}

static void stop(struct child *child)
{
    if (child->pid <= 0)
        return;
    kill(child->pid, SIGKILL);
    while (waitpid(child->pid, NULL, 0) < 0 && errno == EINTR)
        ;
    close(child->result);
    *child = (struct child){ .pid = -1, .result = -1 };
}

/* jump: the password result may pass the stack's fingerprint rules. */
static int race(pam_handle_t *pamh, const struct agent *agent, int *phone, struct stack *stack, bool jump)
{
    struct child child = { .pid = -1, .result = -1 };
    bool typing = !stack->module[0];
    int result = PAM_IGNORE;
    if (!start(&child, pamh, typing ? NULL : stack, *phone))
        return PAM_IGNORE;

    for (;;) {
        struct pollfd fds[] = {
            { .fd = STDIN_FILENO, .events = POLLRDHUP },
            { .fd = agent->pidfd, .events = POLLIN },
            { .fd = *phone, .events = POLLIN },
            { .fd = child.result, .events = POLLIN },
        };
        if (poll(fds, 4, -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        /* The dialog went away. Cancelling wins over a simultaneous answer. */
        if (fds[0].revents || fds[1].revents) {
            result = PAM_ABORT;
            break;
        }
        if (fds[2].revents) {
            unsigned char reply;
            if (recv(*phone, &reply, 1, 0) == 1 && reply == BROKER_APPROVED &&
                same_uid(agent->pidfd, agent->cred.uid)) {
                result = PAM_SUCCESS;
                break;
            }
            close(*phone); /* the phone gave up; the local method continues */
            *phone = -1;
        }
        if (!fds[3].revents)
            continue;
        if (!typing) {
            unsigned char code;
            if (read(child.result, &code, 1) == 1 && code == PAM_SUCCESS) {
                result = PAM_SUCCESS;
                break;
            }
            /* "Use password", no match, or no reader: the password, and still
             * the phone. */
            stop(&child);
            typing = true;
            if (!start(&child, pamh, NULL, *phone))
                break;
            continue;
        }
        char password[PAM_MAX_RESP_SIZE];
        ssize_t n = read(child.result, password, sizeof(password));
        if (n > 0 && password[n - 1] == '\0' &&
            pam_set_item(pamh, PAM_AUTHTOK, password) == PAM_SUCCESS)
            /* system-auth verifies it; jumping avoids a second scan first. */
            result = jump ? PAM_CRED_INSUFFICIENT : PAM_IGNORE;
        explicit_bzero(password, sizeof(password));
        break;
    }
    stop(&child);
    /* Nothing later in the stack should start for a dialog that has gone. */
    return result == PAM_IGNORE && agent_gone(agent) ? PAM_ABORT : result;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags;

    const void *service, *user, *ruser;
    struct agent agent = { .pidfd = -1 };
    if (geteuid() != MODULE_UID ||
        pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service ||
        strcmp(service, "polkit-1") != 0 ||
        pam_get_item(pamh, PAM_USER, &user) != PAM_SUCCESS || !user ||
        pam_get_item(pamh, PAM_RUSER, &ruser) != PAM_SUCCESS ||
        (ruser && *(const char *)ruser && strcmp(user, ruser) != 0) ||
        !agent_credentials(&agent.cred))
        return PAM_IGNORE;

    if (!socket_option(STDIN_FILENO, SO_PEERPIDFD, &agent.pidfd, sizeof(agent.pidfd)))
        return PAM_IGNORE;

    int result = PAM_IGNORE;
    struct passwd pwd, *found;
    char pwbuf[16384];
    if (!same_uid(agent.pidfd, agent.cred.uid) ||
        getpwnam_r(user, &pwd, pwbuf, sizeof(pwbuf), &found) != 0 || !found ||
        pwd.pw_uid != agent.cred.uid)
        goto done;

    int skip = 0;
    for (int i = 0; i < argc; i++)
        if (!strncmp(argv[i], "skip=", 5))
            skip = atoi(argv[i] + 5);
    struct stack stack = { 0 };
    read_stack(&stack);
    /* A required fingerprint, or a password prompt that system-auth would not
     * check next (a security key comes first), is not ours to race. */
    if (stack.required || (!stack.module[0] && !stack.password_next))
        goto done;

    /* The host may ignore SIGCHLD, which would break waiting for children. */
    struct sigaction reap = { .sa_handler = SIG_DFL }, previous;
    if (sigaction(SIGCHLD, &reap, &previous) < 0)
        goto done;
    int phone = ask_phone(&agent, user);
    if (phone == DIALOG_GONE)
        result = PAM_ABORT;
    else if (phone >= 0) {
        result = race(pamh, &agent, &phone, &stack, skip > 0 && skip == stack.rules);
        if (phone >= 0)
            close(phone);
    }
    sigaction(SIGCHLD, &previous, NULL);
done:
    close(agent.pidfd);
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
