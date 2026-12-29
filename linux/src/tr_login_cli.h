#pragma once

#include "host/tr_login_store.h"

typedef enum {
    TR_LOGIN_HOST,        /* the running host answered */
    TR_LOGIN_NOT_RUNNING, /* nothing answers, or a host that follows the files by itself */
    TR_LOGIN_FAILED,
} tr_login_sent_t;

/* What `tailremote login` needs from outside. Tests replace the functions. */
typedef struct tr_login_cli {
    uint16_t port;
    /* Sends one action to the host. HOST: `reply` is an object that the caller frees.
     * FAILED: `error` is filled. */
    tr_login_sent_t (*send)(const struct tr_login_cli *cli, const char *json, tr_jv_t **reply,
                            char error[TR_LOGIN_ERROR_SIZE]);
    /* Shows the prompt and reads one line without showing it. False without a terminal. */
    bool (*ask)(const char *prompt, char *out, size_t cap);
    bool (*read_line)(char *out, size_t cap);
    bool (*hash)(const char *password, size_t n, const uint8_t salt[LOGIN_SALT_LEN],
                 uint32_t rounds, uint8_t out[LOGIN_HASH_LEN]);
} tr_login_cli_t;

/* `tailremote login ...`. Returns the exit code. */
int tr_login_cli_run(const tr_login_cli_t *cli, int argc, char **argv);
int tr_login_cli_main(int argc, char **argv);
