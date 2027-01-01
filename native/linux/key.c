#include <fido.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

typedef struct { const unsigned char *ptr; size_t len; } Blob;

// The Rust dispatcher allows one device request at a time. Do not retain a
// device after cleanup or hold this lock during a user-verification prompt.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static fido_dev_t *pending;
static int cancelled;

void key_begin(void) {
    pthread_mutex_lock(&lock);
    cancelled = 0;
    pthread_mutex_unlock(&lock);
}

void key_cancel(void) {
    pthread_mutex_lock(&lock);
    cancelled = 1;
    if (pending) fido_dev_cancel(pending);
    pthread_mutex_unlock(&lock);
}

static int activate(fido_dev_t *device) {
    pthread_mutex_lock(&lock);
    int stop = cancelled;
    if (!stop) pending = device;
    pthread_mutex_unlock(&lock);
    return stop ? FIDO_ERR_KEEPALIVE_CANCEL : FIDO_OK;
}

static int copy_field(unsigned char *out, uint32_t *sizes, size_t index,
                      const unsigned char *data, size_t len) {
    if (!data || !len || len > 65535) return -1;
    memcpy(out + index * 65536, data, len);
    sizes[index] = (uint32_t)len;
    return 0;
}

#define CHECK(call) do { \
    int err = (call); \
    if (err != FIDO_OK) { \
        if (err == FIDO_ERR_KEEPALIVE_CANCEL) result = -2; \
        if (err == FIDO_ERR_TIMEOUT || err == FIDO_ERR_USER_ACTION_TIMEOUT || err == FIDO_ERR_ACTION_TIMEOUT) result = -3; \
        goto cleanup; \
    } \
} while (0)
int key_call(int create, const char *rp, const char *const *names,
             const unsigned char *client, size_t len, const Blob *ids, size_t count,
             unsigned char *output, uint32_t *sizes) {
    int result = -1;
    size_t found = 0;
    fido_init(FIDO_DISABLE_U2F_FALLBACK);
    fido_dev_info_t *list = fido_dev_info_new(2);
    fido_dev_t *device = NULL;
    fido_cred_t *cred = NULL;
    fido_assert_t *assertion = NULL;
    if (!list) return -1;
    CHECK(fido_dev_info_manifest(list, 2, &found));
    if (found != 1 || !(device = fido_dev_new_with_info(fido_dev_info_ptr(list, 0)))) goto cleanup;
    CHECK(fido_dev_set_timeout(device, 60000));
    CHECK(fido_dev_open_with_info(device));
    if (!fido_dev_is_fido2(device) || !fido_dev_has_uv(device)) goto cleanup;
    if (create) {
        if (count != 1 || !(cred = fido_cred_new())) goto cleanup;
        CHECK(fido_cred_set_type(cred, COSE_ES256));
        CHECK(fido_cred_set_clientdata(cred, client, len));
        CHECK(fido_cred_set_rp(cred, rp, names[0]));
        CHECK(fido_cred_set_user(cred, ids[0].ptr, ids[0].len, names[1], names[2], NULL));
        CHECK(fido_cred_set_rk(cred, FIDO_OPT_TRUE));
        CHECK(fido_cred_set_uv(cred, FIDO_OPT_TRUE));
        CHECK(activate(device));
        CHECK(fido_dev_make_cred(device, cred, NULL));
        CHECK(copy_field(output, sizes, 0, fido_cred_id_ptr(cred), fido_cred_id_len(cred)));
        CHECK(copy_field(output, sizes, 1, fido_cred_authdata_raw_ptr(cred), fido_cred_authdata_raw_len(cred)));
    } else {
        if (!(assertion = fido_assert_new())) goto cleanup;
        CHECK(fido_assert_set_rp(assertion, rp));
        CHECK(fido_assert_set_clientdata(assertion, client, len));
        CHECK(fido_assert_set_up(assertion, FIDO_OPT_TRUE));
        CHECK(fido_assert_set_uv(assertion, FIDO_OPT_TRUE));
        for (size_t i = 0; i < count; ++i)
            CHECK(fido_assert_allow_cred(assertion, ids[i].ptr, ids[i].len));
        CHECK(activate(device));
        CHECK(fido_dev_get_assert(device, assertion, NULL));
        if (fido_assert_count(assertion) != 1) goto cleanup;
        if (!fido_assert_id_len(assertion, 0) && count == 1) {
            CHECK(copy_field(output, sizes, 0, ids[0].ptr, ids[0].len));
        } else {
            CHECK(copy_field(output, sizes, 0, fido_assert_id_ptr(assertion, 0), fido_assert_id_len(assertion, 0)));
        }
        CHECK(copy_field(output, sizes, 1, fido_assert_authdata_raw_ptr(assertion, 0), fido_assert_authdata_raw_len(assertion, 0)));
        CHECK(copy_field(output, sizes, 2, fido_assert_sig_ptr(assertion, 0), fido_assert_sig_len(assertion, 0)));
        if (fido_assert_user_id_len(assertion, 0))
            CHECK(copy_field(output, sizes, 3, fido_assert_user_id_ptr(assertion, 0), fido_assert_user_id_len(assertion, 0)));
    }
    result = 0;
cleanup:
    pthread_mutex_lock(&lock);
    pending = NULL;
    if (cancelled) result = -2;
    pthread_mutex_unlock(&lock);
    if (assertion) fido_assert_free(&assertion);
    if (cred) fido_cred_free(&cred);
    if (device) { fido_dev_close(device); fido_dev_free(&device); }
    fido_dev_info_free(&list, 2);
    return result;
}
