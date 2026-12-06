#!/bin/sh
# Materialise every build-time patched replacement directory: copy the
# go.mod-pinned version out of the module cache and apply the patches in
# third_party/patches/<name>/ (numbered order).  Any patch that fails to
# apply aborts the build loudly — that means upstream drifted; see
# third_party/patches/README.md for the re-sync procedure.
#
# Run once per fresh clone and after every version bump of a patched module.
# Until it has run, every go command fails with:
#   "replacement directory ./.<name>-patched does not exist"
set -eu

cd "$(dirname "$0")/.."

# prepare <name> <module> — the patches in third_party/patches/<name>/ land
# in ./.<name>-patched.
prepare() {
	NAME=$1
	MODULE=$2
	DEST=".${NAME}-patched"

	# An exact field match — the replace directive names the module too.
	VER=$(awk -v m="${MODULE}" '$1 == m && $2 ~ /^v/ { print $2; exit }' go.mod)
	if [ -z "${VER}" ]; then
		echo "prepare-patches: cannot find ${MODULE} version in go.mod" >&2
		exit 1
	fi

	# Fetch the pinned version into the module cache WITHOUT loading this repo's
	# go.mod: the replace directive points at ${DEST}, which does not exist yet —
	# a plain `go mod download` here would fail on it.  A throwaway module in a
	# temp dir has no such replace.
	TMP=$(mktemp -d)
	trap 'rm -rf "${TMP}"' EXIT
	(
		cd "${TMP}/m" 2>/dev/null || { mkdir "${TMP}/m" && cd "${TMP}/m"; } # go refuses a go.mod in the system temp root
		go mod init tmp >/dev/null 2>&1
		go mod edit -require="${MODULE}@${VER}"
		GOFLAGS=-mod=mod go mod download -json "${MODULE}@${VER}" >"${TMP}/meta.json"
	)
	# The module cache escapes uppercase letters in the path ("!trisia"), so
	# the directory comes from go itself, not from the module path.
	SRC=$(sed -n 's/.*"Dir": "\(.*\)".*/\1/p' "${TMP}/meta.json")
	rm -rf "${TMP}"
	if [ -z "${SRC}" ] || [ ! -d "${SRC}" ]; then
		echo "prepare-patches: ${MODULE}@${VER} not found in the module cache after download" >&2
		exit 1
	fi

	# Wipe any previous generation but keep the tracked bootstrap README (it is
	# the only git-visible file in this gitignored directory).  The module
	# cache is read-only: a run that aborted between the copy and the chmod
	# below leaves locked files behind, so unlock before removing.
	if [ -d "${DEST}" ]; then
		chmod -R u+w "${DEST}"
		find "${DEST}" -mindepth 1 -maxdepth 1 ! -name README.md -exec rm -rf {} +
	else
		mkdir -p "${DEST}"
	fi
	cp -R "${SRC}/." "${DEST}/"
	chmod -R u+w "${DEST}"
	for p in "third_party/patches/${NAME}"/*.patch; do
		echo "prepare-patches: applying ${NAME}/$(basename "${p}")"
		git apply --directory="${DEST}" "${p}"
	done

	echo "prepare-patches: ${MODULE}@${VER} + patches -> ${DEST}/"
}

prepare etls gitlab.com/go-extension/tls
prepare gotlcp gitee.com/Trisia/gotlcp
