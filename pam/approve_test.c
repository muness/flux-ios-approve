/* Runs the module against a scripted broker and dialog, with a fake fingerprint
 * module. Usage: approve_test /path/to/pam_fprintd_fake.so */
#define _GNU_SOURCE

#include <sys/types.h>

static char broker_path[108], polkit_path[128], pid_path[128];
static const char *lid_check;

#define BROKER_SOCKET broker_path
#define BROKER_UID getuid()
#define MODULE_UID getuid()
#define POLKIT_PAM polkit_path
#define LID_CLOSED lid_check
#define MODULE_DIR "/nonexistent/"

#include "pam_flux_ios_approve.c"

#include <fcntl.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: [%s] %s\n", __FILE__, __LINE__, scenario, #x); exit(1); } } while (0)

static const char *scenario = "setup";
static char username[64], authtok[PAM_MAX_RESP_SIZE];

/* A dialog conversation like polkit-agent-helper's: over standard input. */
static int converse(int count, const struct pam_message **messages, struct pam_response **responses, void *data)
{
    (void)data;
    if (count != 1 || messages[0]->msg_style != PAM_PROMPT_ECHO_OFF)
        return PAM_CONV_ERR;
    if (write(STDIN_FILENO, "PROMPT", 6) != 6)
        return PAM_CONV_ERR;
    char typed[64] = { 0 };
    if (read(STDIN_FILENO, typed, sizeof(typed) - 1) <= 0)
        return PAM_CONV_ERR;
    *responses = calloc(1, sizeof(**responses));
    (*responses)->resp = strdup(typed);
    return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *pamh, int type, const void **item)
{
    static const struct pam_conv conv = { .conv = converse };
    (void)pamh;
    if (type == PAM_CONV)
        *item = &conv;
    else if (type == PAM_SERVICE)
        *item = "polkit-1";
    else
        *item = username;
    return PAM_SUCCESS;
}

int pam_set_item(pam_handle_t *pamh, int type, const void *item)
{
    (void)pamh;
    if (type != PAM_AUTHTOK)
        return PAM_BAD_ITEM;
    snprintf(authtok, sizeof(authtok), "%s", (const char *)item);
    return PAM_SUCCESS;
}

enum phone { DECLINES, APPROVES, SILENT, GIVES_UP, APPROVES_AT_PROMPT, SLOW_TO_ANSWER, NOT_CONTACTED };
enum dialog { WAITS, TYPES, HANGS_UP };

/* Plays the broker and the dialog. Exits 0 once the module has dropped the
 * broker connection. */
static void world(int listener, int dialog_fd, enum phone phone, enum dialog dialog)
{
    int conn = accept(listener, NULL, NULL);
    unsigned char request[64];
    CHECK(conn >= 0 && read(conn, request, sizeof(request)) > 5);
    const unsigned char asking = BROKER_ASKING, approved = BROKER_APPROVED;
    if (phone == DECLINES)
        _exit(0);
    if (phone == SLOW_TO_ANSWER) {
        CHECK(shutdown(dialog_fd, SHUT_WR) == 0);
        CHECK(read(conn, request, 1) == 0);
        _exit(0);
    }
    CHECK(write(conn, &asking, 1) == 1);
    if (dialog == HANGS_UP) {
        usleep(200000);
        CHECK(shutdown(dialog_fd, SHUT_WR) == 0);
    }
    if (phone == APPROVES) {
        usleep(200000);
        CHECK(write(conn, &approved, 1) == 1);
    }
    if (phone == GIVES_UP) {
        usleep(100000);
        close(conn);
        _exit(0);
    }
    if (dialog == TYPES || phone == APPROVES_AT_PROMPT) {
        char prompt[16] = { 0 };
        CHECK(read(dialog_fd, prompt, sizeof(prompt)) == 6);
        if (phone == APPROVES_AT_PROMPT)
            CHECK(write(conn, &approved, 1) == 1);
        else
            CHECK(write(dialog_fd, "secret", 6) == 6);
    }
    CHECK(read(conn, request, 1) == 0);
    _exit(0);
}

static bool scan_stopped(void)
{
    FILE *file = fopen(pid_path, "r");
    long pid = 0;
    bool stopped = file && fscanf(file, "%ld", &pid) == 1 && kill((pid_t)pid, 0) < 0;
    if (file)
        fclose(file);
    return stopped;
}

static const char *fprintd;

/* What follows our rule; %s is the fingerprint module. */
#define GATE "auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed\n"
#define FINGER "auth      sufficient %s polkit-password-switch\n"
#define PASSWORD "auth      include system-auth\n"
static const char *const omarchy = GATE FINGER PASSWORD, *const no_gate = FINGER PASSWORD,
                  *const no_finger = PASSWORD, *const required = "auth required %s\n" PASSWORD,
                  *const security_key = "auth sufficient pam_u2f.so\n" PASSWORD;

static void write_stack(const char *rest)
{
    FILE *file = fopen(polkit_path, "w");
    CHECK(file);
    fprintf(file, "# comment\n-auth [success=done cred_insufficient=2 default=ignore] pam_flux_ios_approve.so skip=2\n");
    fprintf(file, rest, fprintd);
    fclose(file);
}

static void run(const char *name, const char *finger, bool lid_is_closed, const char *stack,
                enum phone phone, enum dialog dialog, int want, const char *want_token)
{
    scenario = name;
    setenv("FAKE_FINGER", finger, 1);
    lid_check = lid_is_closed ? "/usr/bin/true" : "/usr/bin/false";
    write_stack(stack);
    unlink(pid_path);
    authtok[0] = '\0';

    int stdin_pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, stdin_pair) == 0);
    CHECK(dup2(stdin_pair[0], STDIN_FILENO) == STDIN_FILENO);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", broker_path);
    unlink(broker_path);
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(listener, 1) == 0);
    pid_t pid = -1;
    if (phone != NOT_CONTACTED) {
        pid = fork();
        CHECK(pid >= 0);
        if (pid == 0)
            world(listener, stdin_pair[1], phone, dialog);
        close(listener);
    }

    static char handle; /* the stubs never look inside it */
    const char *argv[] = { "skip=2" };
    int got = pam_sm_authenticate((pam_handle_t *)&handle, 0, 1, argv);
    if (got != want)
        fprintf(stderr, "[%s] returned %d, want %d\n", name, got, want);
    CHECK(got == want);
    CHECK(!strcmp(authtok, want_token));
    if (phone == NOT_CONTACTED) {
        CHECK(fcntl(listener, F_SETFL, O_NONBLOCK) == 0 && accept(listener, NULL, NULL) < 0);
        close(listener);
    } else {
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    /* The reader is scanned only when the phone is being asked beside it, and
     * no scan outlives the decision, or the reader would stay claimed. */
    if (!lid_is_closed && (stack == omarchy || stack == no_gate) && phone != DECLINES && phone != SLOW_TO_ANSWER)
        CHECK(scan_stopped());
    else
        CHECK(access(pid_path, F_OK) != 0);
    CHECK(waitpid(-1, NULL, WNOHANG) < 0);
    close(stdin_pair[0]);
    close(stdin_pair[1]);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    fprintd = argv[1];
    alarm(20);
    struct passwd *self = getpwuid(getuid());
    CHECK(self);
    snprintf(username, sizeof(username), "%s", self->pw_name);
    char dir[] = "/tmp/flux-approve-test-XXXXXX";
    CHECK(mkdtemp(dir));
    snprintf(broker_path, sizeof(broker_path), "%s/broker", dir);
    snprintf(polkit_path, sizeof(polkit_path), "%s/polkit-1", dir);
    snprintf(pid_path, sizeof(pid_path), "%s/pid", dir);
    setenv("FAKE_PIDFILE", pid_path, 1);

    run("phone wins over the reader", "hang", false, omarchy, APPROVES, WAITS, PAM_SUCCESS, "");
    run("finger wins over the phone", "match", false, omarchy, SILENT, WAITS, PAM_SUCCESS, "");
    run("finger after the phone gave up", "late", false, omarchy, GIVES_UP, WAITS, PAM_SUCCESS, "");
    run("Use password, then typing", "password", false, omarchy, SILENT, TYPES, PAM_CRED_INSUFFICIENT, "secret");
    run("Use password, then the phone", "password", false, omarchy, APPROVES_AT_PROMPT, WAITS, PAM_SUCCESS, "");
    run("lid closed: password at once", "match", true, omarchy, SILENT, TYPES, PAM_CRED_INSUFFICIENT, "secret");
    run("lid closed: phone at the prompt", "match", true, omarchy, APPROVES_AT_PROMPT, WAITS, PAM_SUCCESS, "");
    run("unexpected stack: no jump", "password", false, no_gate, SILENT, TYPES, PAM_IGNORE, "secret");
    run("no fingerprint: password and phone", "match", false, no_finger, SILENT, TYPES, PAM_IGNORE, "secret");
    run("required finger: untouched", "match", false, required, NOT_CONTACTED, WAITS, PAM_IGNORE, "");
    run("security key first: untouched", "match", false, security_key, NOT_CONTACTED, WAITS, PAM_IGNORE, "");
    run("phone not asked: stack untouched", "match", false, omarchy, DECLINES, WAITS, PAM_IGNORE, "");
    run("closed before the broker answers", "match", false, omarchy, SLOW_TO_ANSWER, WAITS, PAM_ABORT, "");
    run("dialog closed", "hang", false, omarchy, SILENT, HANGS_UP, PAM_ABORT, "");

    unlink(broker_path);
    unlink(polkit_path);
    unlink(pid_path);
    rmdir(dir);
    puts("PASS: phone, fingerprint and password race as expected");
    return 0;
}
