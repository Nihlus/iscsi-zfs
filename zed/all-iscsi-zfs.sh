#!/usr/bin/env bash

set -euf -o pipefail

# zed fires one sysevent per change, so a burst of changes (like changing
# multiple properties) would queue up a full deactivate/activate/reload for each
# event, churning the targets each time.
#
# We serialize those actions behind a lock and coalesce identical requests. An
# event that can't take the lock records its intent and exits, and the lock
# holder runs any marked commands after its own. Each command reconciles the
# configuration against the current ZFS state, so markers can be drained in any
# order without losing changes.

STATE_DIR=/run/iscsi-zfs.zed
PENDING_DIR="${STATE_DIR}/pending"

# work out the action this event calls for
ACTION=()

case "${ZEVENT_CLASS}" in
  sysevent.fs.zfs.pool_export)
    ACTION=(/usr/bin/iscsi-zfs deactivate "${ZEVENT_POOL}")
    ;;
  sysevent.fs.zfs.pool_import)
    ACTION=(/usr/bin/iscsi-zfs activate "${ZEVENT_POOL}")
    ;;
  sysevent.fs.zfs.history_event)
    case "${ZEVENT_HISTORY_INTERNAL_NAME}" in
      set|inherit)
      if [[ "${ZEVENT_HISTORY_INTERNAL_STR}" =~ "iscsi:" ]]; then
        ACTION=(/usr/bin/iscsi-zfs reload "${ZEVENT_HISTORY_DSNAME}")
      fi
      ;;
      *)
      ;;
    esac
    ;;
  *)
    ;;
esac

# no action? just exit
if [[ ${#ACTION[@]} -le 0 ]]; then
  exit 0
fi

mkdir -p "${PENDING_DIR}"

# a marker is a file named after a hash of the action, holding the action
# itself with one argument per line; identical actions therefore collapse into
# the same marker
MARKER_FILE="${PENDING_DIR}/$(printf '%s\n' "${ACTION[@]}" | sha256sum | cut -d' ' -f1)"

# get a handle to the lock file
exec {LOCK_FD}> "${STATE_DIR}/lock"

if ! flock -n "${LOCK_FD}"; then
  # another action is running - record this one as pending and let the running
  # instance pick it up
  printf '%s\n' "${ACTION[@]}" > "${MARKER_FILE}"
  exit 0
fi

# run this event's action...
"${ACTION[@]}"

# ...then any actions marked pending while it ran, repeating passes until a
# full pass finds nothing
while true; do
  DRAINED_SOMETHING=false

  while IFS= read -r NEXT_MARKER; do
    mapfile -t PENDING_ACTION < "${NEXT_MARKER}"
    rm -f "${NEXT_MARKER}"

    "${PENDING_ACTION[@]}"
  done < <(find "${PENDING_DIR}" -mindepth 1 -type f | sort)

  if [[ ${DRAINED_SOMETHING} != true ]]; then
    break
  fi
done