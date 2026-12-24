/* Stands in for pam_fprintd in approve_test.c. FAKE_FINGER chooses the outcome;
 * "password" is what choosing "Use password" returns. The scan's process ID is
 * left in FAKE_PIDFILE so the test can check that it was stopped. */
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    if (argc != 1 || strcmp(argv[0], "polkit-password-switch"))
        return PAM_SERVICE_ERR;
    FILE *file = fopen(getenv("FAKE_PIDFILE"), "w");
    if (file) {
        fprintf(file, "%ld", (long)getpid());
        fclose(file);
    }
    const char *mode = getenv("FAKE_FINGER");
    if (!strcmp(mode, "hang"))
        pause();
    if (!strcmp(mode, "late"))
        usleep(400000);
    return !strcmp(mode, "password") ? PAM_AUTHINFO_UNAVAIL : PAM_SUCCESS;
}
