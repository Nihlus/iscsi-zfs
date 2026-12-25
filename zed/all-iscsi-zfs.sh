#!/usr/bin/env bash

set -eu -o pipefail
shopt -s nullglob

# zed fires one sysevent per change, so a burst of changes (like changing
# multiple properties) would queue up a full deactivate/activate/reload for each
# event, churning the targets each time.
#
# We serialize those actions behind a lock and coalesce requests for the same
# pool or dataset. Every event records its intent before trying to take the
# lock. If another instance is holding it, that instance will run the action
# instead. Only the latest action is kept for each pool or dataset so markers
# can be drained in any order.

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

# a marker is a file named after a hash of the pool or dataset, holding the
# action itself with one argument per line. It's moved into place so it's never
# seen half written and replaces any earlier action for the same pool or
# dataset.
MARKER_NAME="$(printf '%s' "${ACTION[-1]}" | sha256sum | cut -d ' ' -f 1)"
printf '%s\n' "${ACTION[@]}" > "${STATE_DIR}/new.$$"
mv "${STATE_DIR}/new.$$" "${PENDING_DIR}/${MARKER_NAME}"

# get a handle to the lock file
exec {LOCK_FD}> "${STATE_DIR}/lock"

while [[ -n "$(ls ${PENDING_DIR})" ]]; do
  # take the lock or exit
  flock -n "${LOCK_FD}" || exit 0

  for marker in "${PENDING_DIR}"/*; do
    # claim the marker before reading it so we can't discard a newer one
    mv "${marker}" "${STATE_DIR}/current"
    mapfile -t PENDING_ACTION < "${STATE_DIR}/current"

    # a failed action must not prevent the others from running
    "${PENDING_ACTION[@]}" || true
  done

  flock -u "${LOCK_FD}"
done