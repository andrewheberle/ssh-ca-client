#!/bin/sh
# Prints true if no published release has a newer version than a tag, and
# false if one has, so that release.yml moves "latest" and the Snap Store's
# channels only forwards. The published releases' tags come on stdin, one a
# line. The tag itself needn't be among them. A pre-release doesn't count
# against a version, as it's never the latest.
#
# Usage: is-newest-release.sh <tag>
set -eu

tag=${1:?usage: is-newest-release.sh <tag>}

# sort -V puts a "~" before the end of the version, as a pre-release is
# older than its version, but puts a "-" after it.
newest=$({
	case $tag in
	*-*) cat ;;
	*) grep -v -e - || true ;;
	esac
	printf '%s\n' "$tag"
} | tr - '~' | sort -V | tail -n 1 | tr '~' -)
if [ "$newest" = "$tag" ]; then
	echo true
else
	echo false
fi
