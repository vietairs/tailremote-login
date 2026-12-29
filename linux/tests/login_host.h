#pragma once

/* A whole host for tests, with a made-up screen, Tailscale and media engine. */

#include "host/tr_host_internal.h"
#include "tr_settings.h"

#undef NDEBUG
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define COMPUTER  LOGIN_FROM_COMPUTER
#define TAILSCALE LOGIN_FROM_TAILSCALE
#define DIRECT    LOGIN_FROM_DIRECT
#define PASSWORD  "correct horse battery staple"

typedef struct {
    int status;
    char head[4096];
    char body[32768];
    char cookie[128]; /* name=value of Set-Cookie, else "" */
} reply_t;

extern tr_host_t *t_host;
extern char t_folder[64];
extern char t_site[128];            /* what Tailscale reports */
extern atomic_uint_fast64_t t_now;  /* the clock of the login */
extern bool (*t_random)(uint8_t *out, size_t n);
extern _Thread_local char t_address[64]; /* of the caller */
extern _Thread_local const char *t_origin; /* NULL: the right one, "": none */
extern _Thread_local const char *t_extra;  /* more header lines */
extern _Thread_local const char *t_key;    /* the local key that is sent, NULL: the right one */
extern atomic_int t_hashes, t_most_hashes_at_once;
extern atomic_int t_hash_ms;
extern atomic_int t_media_closed;
extern void (*t_during_offer)(void);
extern int t_installs, t_copies;
extern bool t_serve; /* the next host uses `tailscale serve` */
extern int t_serve_stops, t_serve_stop_result;
extern bool t_update; /* a newer version is out */
extern bool t_update_command; /* and the list has a file for this computer */
/* Runs once, when the host next looks for a newer version. */
extern void (*t_during_update_check)(void);
/* Runs once, when the host next asks whether `tailscale serve` is active. */
extern void (*t_during_serve_check)(void);
/* Runs once in the next request, after its head and before its body. */
extern void (*t_before_body)(void);

/* A new, empty settings folder. */
void t_new_folder(void);
void t_remove_folder(void);
const char *t_path(const char *name);
void t_start(bool direct_mode);
void t_stop(void);

reply_t t_call(login_from_t from, const char *method, const char *path, const char *cookie, const char *body);
bool t_has(const reply_t *r, const char *text);
/* The text after `"key":"` in `text`, up to the next quote. */
const char *t_field(const char *text, const char *key);
void t_set_password(const char *action, const char *password);
reply_t t_post_password(login_from_t from, const char *typed);
/* Signs in and returns the Cookie header. */
const char *t_sign_in(login_from_t from, char out[128]);
bool t_hash(const char *password, size_t n, const uint8_t *salt, uint32_t rounds, uint8_t *out);
char *t_read_file(const char *path, size_t *n);
/* What is printed on stdout and stderr between these two. */
void t_listen(void);
/* Between them: waits until another thread has printed `text` with a whole line. False: not in 10 seconds. */
bool t_wait_to_hear(const char *text);
const char *t_heard(void);
