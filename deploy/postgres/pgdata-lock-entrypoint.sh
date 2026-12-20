#!/usr/bin/env bash
set -euo pipefail

dir="${BN_PGDATA_LOCK_DIR:-}"
if [ -z "$dir" ]; then
	echo "FATAL: BN_PGDATA_LOCK_DIR is unset. It must name this container's PGDATA (the" >&2
	echo "       same path the data bind mount targets), so the lock is taken on the" >&2
	echo "       inode both containers share." >&2
	exit 1
fi
if [ ! -d "$dir" ]; then
	echo "FATAL: BN_PGDATA_LOCK_DIR=$dir is not a directory." >&2
	exit 1
fi

exec 9<"$dir"
if ! flock -n 9; then
	echo "FATAL: another postmaster already holds $dir; refusing to start a second one." >&2
	echo "" >&2
	echo "  Locate it on the host — a healthy postmaster has a containerd-shim parent," >&2
	echo "  an orphan (e.g. left by a docker daemon restart) does not:" >&2
	echo "    ps -eo pid,ppid,lstart,args | grep '[p]ostgres -c max_connections'" >&2
	echo "" >&2
	echo "  Kill an orphan with SIGKILL (kill -9) ONLY, and kill its whole tree." >&2
	echo "  SIGTERM/docker stop runs a shutdown checkpoint, which would flush that" >&2
	echo "  cluster's stale shared buffers over the live data files." >&2
	exit 1
fi

exec /usr/local/bin/docker-entrypoint.sh "$@"
