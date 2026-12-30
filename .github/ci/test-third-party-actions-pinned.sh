#!/usr/bin/env bash
# Fail when a third-party GitHub Action is referenced by a movable tag or
# branch. A tag can be moved to different code; a full commit SHA cannot.
# Org reusable workflows on Wilkes-Liberty/shared-ci stay on the recorded
# @v1 tag and are outside this check.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
workflows="${root}/.github/workflows"

if [ ! -d "${workflows}" ]; then
  echo "missing ${workflows}" >&2
  exit 1
fi

failures=0
checked=0

check_file() {
  local file="$1"
  local rel="$2"
  local lineno=0
  local line raw action ref comment owner_repo
  while IFS= read -r line || [ -n "${line}" ]; do
    lineno=$((lineno + 1))
    if [[ ! "${line}" =~ ^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*(.+)$ ]]; then
      continue
    fi
    raw="${BASH_REMATCH[2]}"
    raw="${raw#\"}"
    raw="${raw%\"}"
    raw="${raw#\'}"
    raw="${raw%\'}"
    case "${raw}" in
      ./*|docker://*) continue ;;
    esac
    if [[ ! "${raw}" =~ ^([^@[:space:]]+)@([^[:space:]#]+)([[:space:]]+\#[[:space:]]*(.+))?$ ]]; then
      echo "${rel}:${lineno}: cannot read uses value: ${raw}" >&2
      failures=$((failures + 1))
      continue
    fi
    action="${BASH_REMATCH[1]}"
    ref="${BASH_REMATCH[2]}"
    comment="${BASH_REMATCH[4]:-}"
    owner_repo="$(printf '%s\n' "${action}" | awk -F/ '{print $1 "/" $2}')"
    if [ "${owner_repo}" = "Wilkes-Liberty/shared-ci" ]; then
      continue
    fi
    checked=$((checked + 1))
    if [[ ! "${ref}" =~ ^[0-9a-f]{40}$ ]]; then
      echo "${rel}:${lineno}: ${action}@${ref} is a movable ref; pin to a full commit SHA" >&2
      failures=$((failures + 1))
      continue
    fi
    if [ -z "${comment}" ]; then
      echo "${rel}:${lineno}: ${action}@${ref} is missing the version comment Dependabot needs" >&2
      failures=$((failures + 1))
    fi
  done < "${file}"
}

shopt -s nullglob
for file in "${workflows}"/*.yml "${workflows}"/*.yaml; do
  check_file "${file}" ".github/workflows/$(basename "${file}")"
done

if [ "${checked}" -eq 0 ]; then
  echo "no third-party action references found" >&2
  exit 1
fi

if [ "${failures}" -ne 0 ]; then
  echo "Third-party GitHub Actions must be pinned to commit SHAs." >&2
  exit 1
fi

echo "Pinned ${checked} third-party action reference(s) to commit SHAs."
