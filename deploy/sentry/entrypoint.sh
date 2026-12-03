#!/bin/sh
# First start: create the configuration, certificate and admin password in /data.
# Every start: run the sentry.  Extra arguments are passed to phi-guard-sentry instead.
set -eu
CONFIG="${PHI_GUARD_SENTRY_CONFIG:-/data/sentry.json}"
if [ "$#" -gt 0 ]; then
  exec phi-guard-sentry --config "$CONFIG" "$@"
fi
if [ ! -f "$CONFIG" ]; then
  set -- init --dir /data
  for host in $(echo "${SENTRY_HOSTS:-localhost}" | tr ',' ' '); do
    set -- "$@" --host "$host"
  done
  if [ -n "${SENTRY_ORGANISATION:-}" ]; then
    set -- "$@" --organisation "$SENTRY_ORGANISATION"
  fi
  if [ -n "${SENTRY_UPSTREAMS:-}" ]; then
    for up in $(echo "$SENTRY_UPSTREAMS" | tr ',' ' '); do
      set -- "$@" --upstream "$up"
    done
  fi
  phi-guard-sentry --config "$CONFIG" "$@"
fi
exec phi-guard-sentry --config "$CONFIG" run
