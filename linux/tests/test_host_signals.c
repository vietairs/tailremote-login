/* A closed terminal must end the real host as Ctrl+C does, so that it takes its address down. */

#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_folder[] = "/tmp/tr-signals-XXXXXX";

static const char *path_of(const char *name) {
    static char path[2][128];
    static int turn;
    turn ^= 1;
    snprintf(path[turn], sizeof(path[turn]), "%s/%s", g_folder, name);
    return path[turn];
}

/* Until the host has printed `text`, or has ended. */
static bool wait_for(const char *text) {
    for (int i = 0; i < 300; ++i) {
        char out[4096] = "";
        FILE *f = fopen(path_of("out"), "r");
        if (f) {
            out[fread(out, 1, sizeof(out) - 1, f)] = '\0';
            fclose(f);
        }
        if (strstr(out, text)) return true;
        usleep(50000);
    }
    return false;
}

static pid_t start_host(const char *host_bin, bool nohup) {
    (void)remove(path_of("out"));
    const pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        const int out = open(path_of("out"), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (out < 0 || dup2(out, 1) < 0 || dup2(out, 2) < 0) _exit(126);
        signal(SIGHUP, nohup ? SIG_IGN : SIG_DFL);
        setenv("TAILREMOTE_SETTINGS_PATH", path_of("settings.json"), 1);
        setenv("PATH", g_folder, 1); /* no Tailscale */
        unsetenv("WAYLAND_DISPLAY");
        execl(host_bin, host_bin, "up", "--no-serve", "--port", "47442", (char *)NULL);
        _exit(127);
    }
    assert(wait_for("Press Ctrl+C"));
    assert(access(path_of("local.key"), F_OK) == 0);
    return child;
}

static void expect_clean_end(pid_t child) {
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(wait_for("Shutting down") && access(path_of("local.key"), F_OK) != 0);
}

int main(int argc, char **argv) {
    static const char *const files[] = { "out", "settings.json", "settings.json.lock", "local.key", "local.key.lock", "local.port" };
    int status = 0;
    assert(argc == 2 && mkdtemp(g_folder));
    alarm(100);

    pid_t child = start_host(argv[1], false);
    assert(kill(child, SIGHUP) == 0);
    expect_clean_end(child);

    child = start_host(argv[1], true);
    assert(kill(child, SIGHUP) == 0);
    usleep(1000000);
    assert(waitpid(child, &status, WNOHANG) == 0);
    assert(kill(child, SIGTERM) == 0);
    expect_clean_end(child);

    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) (void)unlink(path_of(files[i]));
    (void)rmdir(g_folder);
    printf("test_host_signals: PASS\n");
    return 0;
}
