#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Prefer Homebrew-managed rustup over a standalone rust formula when HOMEBREW_PREFIX is set.
if [[ -n "${HOMEBREW_PREFIX:-}" && -d "$HOMEBREW_PREFIX/opt/rustup/bin" ]]; then
  export PATH="$HOMEBREW_PREFIX/opt/rustup/bin:$PATH"
fi

echo "[check] 1/5 Policy & prohibition checks (SPEC.md N1-N4, F1)"

search_sources() {
  local files="$1"
  shift
  if command -v rg >/dev/null 2>&1; then
    rg --no-config --no-ignore --hidden --no-unicode -anH -g "$files" "$@"
  else
    LC_ALL=C grep -arnEH --include="$files" "$@"
  fi
}

check_policy() {
  local message="$1" status
  shift
  if search_sources "$@"; then
    echo "FAIL $message" >&2
    exit 1
  else
    status=$?
    if [[ "$status" != 1 ]]; then
      echo "Could not complete policy check $message (search exit $status)" >&2
      exit "$status"
    fi
  fi
}

# N1 ← S1, D2: uefi-collect must never reference NVRAM write APIs.
if [[ -d crates/uefi-collect/src ]]; then
  check_policy "[N1]: NVRAM write API referenced in crates/uefi-collect/src" \
    '*' -i 'set_variable|route_config|ConfigRouting|EFI_HII_CONFIG_ROUTING_PROTOCOL' crates/uefi-collect/src
fi

# N2 ← S1, D6: formshift-cli must never mutate BootOrder.
if [[ -d crates/formshift-cli/src ]]; then
  check_policy "[N2]: BootOrder mutation flag/call found in crates/formshift-cli/src" \
    '*' '(--bootorder|-o\b|set_boot_order)' crates/formshift-cli/src
fi

# N3 ← Is not: host CLI must never invoke system reboot automatically.
if [[ -d crates ]]; then
  check_policy "[N3]: Host reboot invocation found in crates/" \
    '*' 'systemctl.*reboot|Command::new\("reboot"\)|Command::new\("shutdown"\)' crates/
fi

# F1 ← D1, D3: wire magic belongs to the shared crate; consumers use its codecs.
if [[ -d crates ]]; then
  shopt -s dotglob nullglob
  consumers=()
  for path in crates/*; do
    if [[ "$path" != crates/formshift-common ]]; then
      consumers+=("$path")
    fi
  done
  shopt -u dotglob nullglob
  if (( ${#consumers[@]} )); then
    check_policy "[F1]: Wire magic defined outside crates/formshift-common" \
      '*.rs' 'b"(FSVA|FSPB)"' "${consumers[@]}"
  fi
fi

if [[ ! -f Cargo.toml ]]; then
  echo "[check] Workspace Cargo.toml not initialized yet — skipping cargo checks."
  exit 0
fi

# N4 ← S2, D3: uefi-apply must not depend on serde_json.
if [[ -d crates/uefi-apply ]]; then
  if cargo tree -p uefi-apply 2>/dev/null | grep -q 'serde_json'; then
    echo "FAIL [N4]: uefi-apply depends on serde_json" >&2
    exit 1
  fi
fi

echo "[check] 2/5 Host unit tests (formshift-common + formshift-cli)"
cargo test -p formshift-common
if [[ -d crates/formshift-cli ]]; then
  cargo test -p formshift-cli
  # D1 ← S1, S2. Produce the native CLI used by the QEMU oracle.
  cargo build -p formshift-cli
fi

echo "[check] 3/5 Host clippy (-D warnings)"
cargo clippy -p formshift-common --all-targets -- -D warnings
if [[ -d crates/formshift-cli ]]; then
  cargo clippy -p formshift-cli --all-targets -- -D warnings
fi

# D2 ← S1. Cross-build and lint the two separate UEFI applications on both targets.
for target in x86_64-unknown-uefi aarch64-unknown-uefi; do
  echo "[check] 4/5 UEFI target build & clippy ($target)"
  cargo build --target "$target" -p uefi-collect -p uefi-apply
  cargo clippy --target "$target" -p uefi-collect -p uefi-apply -- -D warnings
done

echo "[check] 5/5 Formatting check"
cargo fmt --all -- --check

echo "[check] ALL CHECKS PASSED"
