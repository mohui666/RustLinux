# Sourced by launchers and builds, keeping versioned images independent.
case "${RUSTLINUX_VERSION:-0.11}" in
    0.11) out=target; version_flags=() ;;
    0.12) out=target/012; version_flags=(--features shared/v012) ;;
    *) echo "unsupported RustLinux version" >&2; exit 2 ;;
esac
export RUSTLINUX_VERSION="${RUSTLINUX_VERSION:-0.11}"
