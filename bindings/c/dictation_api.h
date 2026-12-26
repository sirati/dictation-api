#ifndef DICTATION_API_H
#define DICTATION_API_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct DictationConnection DictationConnection;

/**
 * Borrowed Consumer metadata copied during `hello`. Null `icon_png` means no icon.
 * OS process IDs must not be included (RFC §2.3, §3.1).
 */
typedef struct DictationApplication {
  const char *id;
  const char *name;
  const char *icon_png;
} DictationApplication;

/**
 * Connect to the per-user broker using `endpoint.json`.
 * `role` must be `"consumer"` or `"provider"`. A null `endpoint` selects the default path.
 * On failure, writes an allocated message to `*error` when `error` is non-null.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
 * The optional `error` pointer must reference writable storage. Free returned strings with
 * `dictation_string_free`.
 */
struct DictationConnection *dictation_connect(const char *role, const char *endpoint, char **error);

/**
 * Connect directly to a local Unix domain socket or Windows Named Pipe path.
 * `role` must be `"consumer"` or `"provider"`.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
 * The optional `error` pointer must reference writable storage. Free returned strings with
 * `dictation_string_free`.
 */
struct DictationConnection *dictation_connect_path(const char *role,
                                                   const char *socket_path,
                                                   char **error);

/**
 * Connect to the Consumer endpoint and complete the DDP 0.1 `hello` handshake.
 * `features_json` may be null (defaults to `[]`) or a JSON array of feature strings.
 * A null `endpoint` selects the default discovery path.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
 * The optional `error` pointer must reference writable storage. Free returned strings with
 * `dictation_string_free`.
 */
struct DictationConnection *dictation_consumer_connect(const struct DictationApplication *application,
                                                       const char *features_json,
                                                       const char *endpoint,
                                                       char **error);

/**
 * Connect to the Provider endpoint (`role: "capture"`) and complete the DDP 0.1 `hello` handshake.
 * `features_json` may be null (defaults to `[]`) or a JSON array of feature strings.
 * A null `endpoint` selects the default discovery path.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
 * The optional `error` pointer must reference writable storage. Free returned strings with
 * `dictation_string_free`.
 */
struct DictationConnection *dictation_provider_connect(const char *name,
                                                       const char *features_json,
                                                       const char *endpoint,
                                                       char **error);

/**
 * Connect to the Provider endpoint with `role: "processor"` and complete the DDP 0.1 `hello`
 * handshake for a transcript post-processing stage.
 * `features_json` may be null (defaults to `[]`) or a JSON array of feature strings.
 * A null `endpoint` selects the default discovery path.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
 * The optional `error` pointer must reference writable storage. Free returned strings with
 * `dictation_string_free`.
 */
struct DictationConnection *dictation_processor_connect(const char *name,
                                                        const char *features_json,
                                                        const char *endpoint,
                                                        char **error);

/**
 * Send a DDP 0.1 command payload encoded as a JSON object (with `"op"`, without `"id"`).
 * On success, returns the `"ok"` JSON object string. On failure, returns null and writes
 * a human-readable error (`"{code}: {message}"` for broker `ApiError`) to `*error`.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
 * Connection pointers must come from this library and remain open until the call returns.
 * The optional `error` pointer must reference writable storage. Free returned strings with
 * `dictation_string_free`.
 */
char *dictation_request(const struct DictationConnection *connection,
                        const char *json,
                        char **error);

/**
 * Wait up to `timeout_ms` milliseconds for the next broker event encoded as JSON.
 * Returns null with `*error == NULL` on timeout. On broker disconnect, writes
 * `"disconnected"` to `*error` and returns null.
 *
 * # Safety
 * Non-null pointers must be valid for this call. Connection pointers must come from this
 * library and remain open until the call returns. The optional `error` pointer must
 * reference writable storage. Free returned strings with `dictation_string_free`.
 */
char *dictation_next_event(const struct DictationConnection *connection,
                           uint32_t timeout_ms,
                           char **error);

/**
 * Close and free a `DictationConnection`.
 *
 * # Safety
 * The pointer must be null or an open connection returned by this library. Close each
 * connection once; no call may use it concurrently with close.
 */
void dictation_close(struct DictationConnection *connection);

/**
 * Free a string returned by this library.
 *
 * # Safety
 * The pointer must be null or an allocated string returned by this library. Free each
 * string exactly once.
 */
void dictation_string_free(char *value);

#endif  /* DICTATION_API_H */
