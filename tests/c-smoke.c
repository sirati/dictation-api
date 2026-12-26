#include "dictation_api.h"
#include <stdio.h>
#include <string.h>

static int extract_session(const char *json, char *out, size_t out_cap) {
  const char *key = strstr(json, "\"session\"");
  if (!key) return 0;
  const char *colon = strchr(key + 9, ':');
  if (!colon) return 0;
  const char *q1 = strchr(colon + 1, '"');
  if (!q1) return 0;
  const char *q2 = strchr(q1 + 1, '"');
  if (!q2) return 0;
  size_t len = (size_t)(q2 - (q1 + 1));
  if (len == 0 || len + 1 > out_cap) return 0;
  memcpy(out, q1 + 1, len);
  out[len] = '\0';
  return 1;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;

  char *error = NULL;
  DictationApplication app = {"c.compiled", "Compiled C receiver", NULL};
  DictationConnection *consumer =
      dictation_consumer_connect(&app, "[\"visualization\",\"context\"]", argv[1], &error);
  if (!consumer) {
    fprintf(stderr, "consumer connect failed: %s\n", error ? error : "(null)");
    dictation_string_free(error);
    return 1;
  }

  DictationConnection *provider =
      dictation_provider_connect("Compiled C provider", "[\"visualization\",\"context\"]", argv[1], &error);
  if (!provider) {
    fprintf(stderr, "provider connect failed: %s\n", error ? error : "(null)");
    dictation_close(consumer);
    dictation_string_free(error);
    return 1;
  }

  DictationConnection *processor = dictation_processor_connect(
      "Compiled C processor", "[\"live_transcript\",\"live_transcript_edit\",\"context\"]",
      argv[1], &error);
  if (!processor) {
    fprintf(stderr, "processor connect failed: %s\n", error ? error : "(null)");
    dictation_close(provider);
    dictation_close(consumer);
    dictation_string_free(error);
    return 1;
  }

  int ok = 1;
  char *begin_reply = dictation_request(provider, "{\"op\":\"begin\"}", &error);
  char session[129];
  if (!begin_reply || error || !extract_session(begin_reply, session, sizeof(session))) {
    fprintf(stderr, "begin failed: reply=%s error=%s\n",
            begin_reply ? begin_reply : "(null)", error ? error : "(null)");
    ok = 0;
  }
  dictation_string_free(begin_reply);
  dictation_string_free(error);
  error = NULL;

  if (ok) {
    char cancel_req[256];
    snprintf(cancel_req, sizeof(cancel_req), "{\"op\":\"cancel\",\"session\":\"%s\"}", session);
    char *cancel_reply = dictation_request(provider, cancel_req, &error);
    if (!cancel_reply || error) {
      fprintf(stderr, "cancel failed: error=%s\n", error ? error : "(null)");
      ok = 0;
    }
    dictation_string_free(cancel_reply);
    dictation_string_free(error);
    error = NULL;
  }

  if (ok) {
    char *decline_reply =
        dictation_request(consumer, "{\"op\":\"decline\",\"session\":\"nonexistent\"}", &error);
    if (decline_reply != NULL || !error || !strstr(error, "unknown_session")) {
      fprintf(stderr, "expected unknown_session error: reply=%s error=%s\n",
              decline_reply ? decline_reply : "(null)", error ? error : "(null)");
      ok = 0;
    }
    dictation_string_free(decline_reply);
    dictation_string_free(error);
    error = NULL;
  }

  dictation_close(processor);
  dictation_close(provider);
  dictation_close(consumer);
  return ok ? 0 : 1;
}
