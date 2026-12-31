#!/usr/bin/env bash
# B0LA-HUNT3R installer (Kali/Debian). Interactive by default;
# `./install.sh --yes` (or `install`) skips the prompt for
# scripted installs. Set B0LA_INSTALL_DIR to install somewhere
# other than /usr/local/bin (no sudo is used for the install
# step when that directory is writable; sudo may still be used
# to apt-install Go when Go >= 1.23 is missing).
set -euo pipefail

RED=$'\033[31m\033[1m'
CYAN=$'\033[36m\033[1m'
GREEN=$'\033[32m\033[1m'
YELLOW=$'\033[33m\033[1m'
RESET=$'\033[0m'

# Resolve the clone root from this script's own location, so the
# installer works from any working directory, not just the root.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${B0LA_INSTALL_DIR:-/usr/local/bin}"
# A relative install dir would make the PATH advice below a
# relative PATH entry (unsafe and cwd-dependent); pin it to
# the directory the installer was launched from.
case "$INSTALL_DIR" in
  /*) ;;
  *) INSTALL_DIR="$PWD/$INSTALL_DIR" ;;
esac
MIN_GO="1.23"

die() {
  printf '%s[-] %s%s\n' "$RED" "$1" "$RESET" >&2
  exit 1
}

# go_version_ok succeeds when a `go` on PATH is >= MIN_GO (the
# version go/go.mod requires); an older apt golang-go would
# otherwise fail the build with a cryptic module error.
go_version_ok() {
  local version major minor min_major min_minor
  version="$(go version 2>/dev/null | sed -n 's/.*go\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1.\2/p')"
  [ -n "$version" ] || return 1
  major="${version%%.*}"
  minor="${version##*.}"
  min_major="${MIN_GO%%.*}"
  min_minor="${MIN_GO##*.}"
  [ "$major" -gt "$min_major" ] ||
    { [ "$major" -eq "$min_major" ] && [ "$minor" -ge "$min_minor" ]; }
}

ensure_go() {
  if command -v go >/dev/null 2>&1 && go_version_ok; then
    return 0
  fi
  if command -v go >/dev/null 2>&1; then
    printf '%s[!] Found %s, but B0LA-HUNT3R needs Go >= %s.%s\n' \
      "$YELLOW" "$(go version)" "$MIN_GO" "$RESET" >&2
  else
    printf '%s[!] Go not found; B0LA-HUNT3R needs Go >= %s.%s\n' \
      "$YELLOW" "$MIN_GO" "$RESET" >&2
  fi
  if command -v apt-get >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
    printf '%s[*] Installing golang-go via apt...%s\n' "$CYAN" "$RESET"
    sudo apt-get update || die "apt-get update failed; install Go >= $MIN_GO manually, then re-run ./install.sh"
    sudo apt-get install -y golang-go || die "apt-get install golang-go failed; install Go >= $MIN_GO manually, then re-run ./install.sh"
  fi
  command -v go >/dev/null 2>&1 ||
    die "Go is still not on PATH. Install Go >= $MIN_GO (https://go.dev/dl/), then re-run ./install.sh"
  go_version_ok ||
    die "Go on PATH is still older than $MIN_GO ($(go version)). Install a newer Go (https://go.dev/dl/), then re-run ./install.sh"
}

do_install() {
  # A control character in the install dir would ride
  # into the printed PATH advice (terminal escapes, a
  # forged second line to copy-paste); refuse it before
  # building. Checked here, not at startup, so --help
  # works whatever the environment holds.
  if [[ "$INSTALL_DIR" =~ [[:cntrl:]] ]]; then
    die "B0LA_INSTALL_DIR contains control characters; refusing."
  fi
  [ -f "$SCRIPT_DIR/go/go.mod" ] && [ -d "$SCRIPT_DIR/go/cmd/b0la-hunt3r" ] ||
    die "Cannot find go/ next to install.sh ($SCRIPT_DIR). Run this from a full clone of the repository."
  ensure_go

  local tmpdir
  tmpdir="$(mktemp -d)" || die "Could not create a temporary build directory."
  # Clean up via a function reading a global, not a trap
  # string with $tmpdir interpolated: a TMPDIR containing a
  # quote would otherwise break (or inject into) the trap.
  BUILD_TMPDIR="$tmpdir"
  trap 'rm -rf -- "$BUILD_TMPDIR"' EXIT

  printf '%s[*] Building b0la-hunt3r (%s)...%s\n' "$CYAN" "$(go version)" "$RESET"
  (cd -- "$SCRIPT_DIR/go" && go build -o "$tmpdir/b0la-hunt3r" ./cmd/b0la-hunt3r) ||
    die "Build failed (see the Go output above). Nothing was installed."

  mkdir -p -- "$INSTALL_DIR" 2>/dev/null || true
  if [ -w "$INSTALL_DIR" ]; then
    install -m 0755 -- "$tmpdir/b0la-hunt3r" "$INSTALL_DIR/b0la-hunt3r" ||
      die "Could not install to $INSTALL_DIR/b0la-hunt3r. Nothing was installed."
  elif command -v sudo >/dev/null 2>&1; then
    # The unprivileged mkdir above may have failed (parent not
    # writable), leaving no directory for install to write
    # into; create it with sudo first.
    sudo mkdir -p -- "$INSTALL_DIR" ||
      die "Could not create $INSTALL_DIR (sudo mkdir failed). Nothing was installed."
    sudo install -m 0755 -- "$tmpdir/b0la-hunt3r" "$INSTALL_DIR/b0la-hunt3r" ||
      die "Could not install to $INSTALL_DIR/b0la-hunt3r (sudo install failed). Nothing was installed."
  else
    die "$INSTALL_DIR is not writable and sudo was not found. Re-run with B0LA_INSTALL_DIR set to a writable directory on your PATH, e.g. B0LA_INSTALL_DIR=\$HOME/.local/bin ./install.sh --yes"
  fi

  # Smoke-check the installed binary before claiming success:
  # the bare command prints help and exits 0.
  if ! "$INSTALL_DIR/b0la-hunt3r" >/dev/null 2>&1; then
    die "Installed $INSTALL_DIR/b0la-hunt3r but it does not run; please report this with your Go version ($(go version))."
  fi

  printf '%s[+] Installed to %s/b0la-hunt3r%s\n' "$GREEN" "$INSTALL_DIR" "$RESET"
  case ":$PATH:" in
    *":$INSTALL_DIR:"*)
      printf '%s[+] Run: b0la-hunt3r menu%s\n' "$GREEN" "$RESET"
      printf '%s[+] Permutation plan: b0la-hunt3r permplan examples/permplan-sample-request.json%s\n' "$CYAN" "$RESET"
      ;;
    *)
      printf '%s[!] %s is not on your PATH, so plain `b0la-hunt3r` will not be found.%s\n' \
        "$YELLOW" "$INSTALL_DIR" "$RESET" >&2
      printf '%s[!] Run it as %s/b0la-hunt3r menu, or add it to PATH: export PATH="%s:$PATH"%s\n' \
        "$YELLOW" "$INSTALL_DIR" "$INSTALL_DIR" "$RESET" >&2
      ;;
  esac
}

printf '%s======================================%s\n' "$RED" "$RESET"
printf '%s        B0LA-HUNT3R%s\n' "$CYAN" "$RESET"
printf '%s  Verification-first BOLA agent%s\n' "$GREEN" "$RESET"
printf '%s======================================%s\n' "$RED" "$RESET"

# Reject extra arguments instead of silently ignoring them:
# `./install.sh --yes typo` must not start an install.
if [ "$#" -gt 1 ]; then
  printf '%s[-] Too many arguments (try ./install.sh --help)%s\n' "$RED" "$RESET" >&2
  exit 2
fi

case "${1:-}" in
  --yes | -y | install)
    do_install
    exit 0
    ;;
  -h | --help)
    printf '%sUsage: ./install.sh [--yes]%s\n' "$CYAN" "$RESET"
    printf '%s  (no args)  interactive menu: 1 = install, 2 = exit%s\n' "$CYAN" "$RESET"
    printf '%s  --yes      install without prompting (alias: install)%s\n' "$CYAN" "$RESET"
    printf '%s  B0LA_INSTALL_DIR=<dir>  install there instead of /usr/local/bin%s\n' "$CYAN" "$RESET"
    exit 0
    ;;
  "")
    ;;
  *)
    # The argument itself is never echoed: it is caller
    # controlled and may carry terminal escapes.
    printf '%s[-] Unknown argument (try ./install.sh --help)%s\n' "$RED" "$RESET" >&2
    exit 2
    ;;
esac

printf '%sSelect an option:%s\n' "$YELLOW" "$RESET"
printf '%s  1) Install B0LA-HUNT3R%s\n' "$CYAN" "$RESET"
printf '%s  2) Exit%s\n' "$RED" "$RESET"
choice=""
# EOF (closed/piped-empty stdin) makes read fail; keep any
# partial input and let the case below report it instead of
# exiting silently under `set -e`.
read -rp "Enter choice [1-2]: " choice || true
# Trim surrounding whitespace, like the Go menu does.
choice="${choice#"${choice%%[![:space:]]*}"}"
choice="${choice%"${choice##*[![:space:]]}"}"
case "$choice" in
  1) do_install ;;
  2) printf '%sBye.%s\n' "$CYAN" "$RESET" ;;
  "") die "No choice given (EOF?). Enter 1 to install or 2 to exit, or run ./install.sh --yes." ;;
  # The choice itself is never echoed: typed/piped input
  # may carry terminal escapes or a forged line.
  *) die "Invalid choice. Enter 1 to install or 2 to exit." ;;
esac
