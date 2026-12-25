#!/usr/bin/env bash
# Decides which CI jobs a change needs. Reads changed paths from stdin, one per
# line, and prints `job=true|false` lines for $GITHUB_OUTPUT.
#
#   scripts/ci-changes.sh --all          select every job
#   git diff --name-only A B | scripts/ci-changes.sh
set -euo pipefail

rust=false     # workspace tests, all-features build, Windows check
core=false     # per-feature tests of the engine crate
e2e=false      # Stalwart mail server
python=false   # Python package
android=false  # Kotlin libraries
deps=false     # dependency audit

select_all() {
  rust=true core=true e2e=true python=true android=true deps=true
}

if [[ "${1:-}" == "--all" ]]; then
  select_all
else
  while IFS= read -r path; do
    case "$path" in
      *.md | docs/* | LICENSE | .gitignore | qualirs.toml) ;;
      .github/workflows/build.yml | .github/workflows/kotlin-live-e2e.yml) ;;
      Cargo.toml | Cargo.lock) rust=true core=true e2e=true python=true deps=true ;;
      audit.toml) deps=true ;;
      crates/rusted-mail/*) rust=true core=true e2e=true python=true ;;
      crates/rusted-mail-jni/* | crates/rusted-mail-android/*) rust=true ;;
      crates/rusted-mail-python/python/* | crates/rusted-mail-python/tests/*) python=true ;;
      crates/rusted-mail-python/pyproject.toml) python=true ;;
      crates/rusted-mail-python/*) rust=true python=true ;;
      tests/e2e/* | scripts/test-stalwart-e2e.sh) e2e=true ;;
      android/* | gradle/* | gradlew | gradlew.bat | *.gradle.kts | gradle.properties) android=true ;;
      scripts/build-android.sh) android=true ;;
      # Includes the CI workflow and this script. Unknown files are tested fully.
      *) select_all ;;
    esac
  done
fi

for job in rust core e2e python android deps; do
  echo "$job=${!job}"
done
