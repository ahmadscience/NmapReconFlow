#!/usr/bin/env bash
# NmapReconFlow installer
# Installs nmapReconFlow to a system directory and optionally installs dependencies.
#
# Usage:
#   sudo ./install.sh [--with-deps] [--prefix /path/to/install]
#
# Examples:
#   sudo ./install.sh
#   sudo ./install.sh --with-deps
#   sudo ./install.sh --prefix /opt/nmapReconFlow --with-deps

set -euo pipefail

# ── Constants ────────────────────────────────────────────────────────────────

DEFAULT_INSTALL_DIR="/usr/local/share/nmapReconFlow"
SYMLINK_PATH="/usr/local/bin/nmapReconFlow"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Colors ───────────────────────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

# ── Helpers ──────────────────────────────────────────────────────────────────

info()  { printf "${GREEN}[+]${NC} %s\n" "$1"; }
warn()  { printf "${YELLOW}[!]${NC} %s\n" "$1"; }
error() { printf "${RED}[-]${NC} %s\n" "$1" >&2; }
die()   { error "$1"; exit 1; }

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Options:
  --prefix <DIR>    Install directory (default: /usr/local/share/nmapReconFlow)
  --no-link         Keep all files under the install directory
  --with-deps       Install core dependencies (nmap, bash 4.3+, curl, DNS tools,
                    ping, xsltproc)
  --with-recon      Also install optional recon tools (ffuf, gobuster, nikto,
                    whatweb, sslscan, ...). Best effort: tools your distro does
                    not package are reported and skipped.
  -h, --help        Show this help message

Examples:
  sudo ./install.sh
  sudo ./install.sh --with-deps
  sudo ./install.sh --prefix /opt/nmapReconFlow
  sudo ./install.sh --with-deps --with-recon
EOF
}

# ── Platform detection ───────────────────────────────────────────────────────

detect_platform() {
    local uname_s
    uname_s="$(uname -s)"

    PLATFORM=""
    DISTRO=""
    DISTRO_FAMILY=""

    case "${uname_s}" in
        Darwin)
            PLATFORM="macos"
            DISTRO="macOS"
            DISTRO_FAMILY="macos"
            ;;
        Linux)
            PLATFORM="linux"
            if [ -f /etc/os-release ]; then
                # shellcheck disable=SC1091
                . /etc/os-release
                DISTRO="${ID:-unknown}"
                # ID_LIKE covers derivatives (Parrot, Mint, Pop!_OS, ...).
                case " ${ID:-} ${ID_LIKE:-} " in
                    *" debian "*|*" ubuntu "*|*" kali "*|*" parrot "*|*" linuxmint "*|*" pop "*)
                        DISTRO_FAMILY="debian"
                        ;;
                    *" fedora "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" alma "*)
                        DISTRO_FAMILY="rhel"
                        ;;
                    *" arch "*|*" manjaro "*)
                        DISTRO_FAMILY="arch"
                        ;;
                    *)
                        DISTRO_FAMILY="unknown"
                        ;;
                esac
            else
                DISTRO="unknown"
                DISTRO_FAMILY="unknown"
            fi
            ;;
        *)
            die "Unsupported platform: ${uname_s}"
            ;;
    esac

    info "Detected platform: ${PLATFORM} (${DISTRO})"
}

# ── Bash version check ──────────────────────────────────────────────────────

# The installer itself runs on any bash (incl. macOS 3.2); the TOOL needs
# 4.3+. On macOS the tool re-execs itself with Homebrew bash when present.
check_bash_version() {
    local withDeps="$1"
    local b ok=false
    for b in bash /opt/homebrew/bin/bash /usr/local/bin/bash; do
        command -v "$b" >/dev/null 2>&1 || continue
        if "$b" -c '[ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -ge 3 ]; }' 2>/dev/null; then
            ok=true
            info "Found bash 4.3+: $("$b" -c 'echo "${BASH_VERSION}"') ($(command -v "$b"))"
            break
        fi
    done
    if ! ${ok}; then
        if [ "${withDeps}" = true ]; then
            warn "No bash 4.3+ found yet; --with-deps will install it"
        else
            error "NmapReconFlow requires bash 4.3+ (found ${BASH_VERSION:-unknown})"
            if [ "${PLATFORM}" = "macos" ]; then
                warn "macOS ships bash 3.2. Run: brew install bash   (or re-run with --with-deps)"
            fi
            exit 1
        fi
    fi
}

# ── Root/sudo check ─────────────────────────────────────────────────────────

check_privileges() {
    local installDir="$1"

    # Check if install path is under a system directory that typically needs root
    case "${installDir}" in
        /usr/*|/opt/*|/etc/*)
            if [ "$(id -u)" -ne 0 ]; then
                warn "Installing to ${installDir} typically requires root/sudo privileges"
                warn "Re-run with: sudo $0 $*"
                die "Insufficient privileges for install directory: ${installDir}"
            fi
            ;;
    esac

    [ -n "$SYMLINK_PATH" ] || return 0
    # Also check the symlink location
    local symlinkDir
    symlinkDir="$(dirname "${SYMLINK_PATH}")"
    if [ ! -w "${symlinkDir}" ] && [ "$(id -u)" -ne 0 ]; then
        warn "Cannot write to ${symlinkDir} for symlink creation"
        warn "Re-run with sudo or choose a different --prefix"
    fi
}

# ── Install dependencies ────────────────────────────────────────────────────

install_deps() {
    info "Installing dependencies for ${DISTRO} (${DISTRO_FAMILY})..."

    case "${DISTRO_FAMILY}" in
        debian)
            apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y \
                bash nmap curl dnsutils iputils-ping xsltproc perl
            ;;
        macos)
            if ! command -v brew >/dev/null 2>&1; then
                die "Homebrew is required to install dependencies on macOS. Visit https://brew.sh"
            fi
            # Homebrew refuses to run as root; use the invoking user under sudo.
            brew_install nmap bash
            ;;
        rhel)
            dnf install -y bash nmap curl bind-utils iputils libxslt perl
            ;;
        arch)
            pacman -Sy --noconfirm bash nmap curl bind iputils libxslt perl
            ;;
        *)
            warn "Unknown distro family '${DISTRO_FAMILY}' — cannot auto-install dependencies"
            warn "Please manually install: nmap, curl, and DNS utilities"
            return 1
            ;;
    esac

    info "Dependencies installed successfully"
}

# Run brew as the real user when invoked through sudo (brew refuses root).
brew_install() {
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        sudo -u "${SUDO_USER}" brew install "$@"
    else
        brew install "$@"
    fi
}

# Optional recon tools, installed one by one so a package your distro lacks
# does not abort the rest.
install_recon_tools() {
    local -a pkgs=()
    case "${DISTRO_FAMILY}" in
        debian)
            pkgs=(ffuf gobuster nikto whatweb sslscan smbclient smbmap ldap-utils snmp
                  dnsrecon nfs-common hydra ssh-audit enum4linux-ng exploitdb nuclei
                  gowitness wordlists seclists)
            ;;
        macos)
            pkgs=(ffuf gobuster nikto sslscan hydra nuclei ssh-audit exploitdb)
            ;;
        rhel)
            pkgs=(nikto sslscan samba-client openldap-clients net-snmp-utils nfs-utils hydra)
            ;;
        arch)
            pkgs=(nikto sslscan smbclient openldap net-snmp nfs-utils hydra)
            ;;
        *)
            warn "Unknown distro family; skipping optional recon tools"
            return 0
            ;;
    esac

    info "Installing optional recon tools (best effort)..."
    local p
    local -a failed=()
    for p in "${pkgs[@]}"; do
        case "${DISTRO_FAMILY}" in
            debian) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$p" >/dev/null 2>&1 || failed+=("$p") ;;
            macos)  brew_install "$p" >/dev/null 2>&1 || failed+=("$p") ;;
            rhel)   dnf install -y -q "$p" >/dev/null 2>&1 || failed+=("$p") ;;
            arch)   pacman -S --noconfirm --needed "$p" >/dev/null 2>&1 || failed+=("$p") ;;
        esac
    done
    if [ ${#failed[@]} -gt 0 ]; then
        warn "Not available from your package manager (install manually if needed): ${failed[*]}"
    fi
    info "Optional recon tools step finished"
}

# ── Install project files ───────────────────────────────────────────────────

install_files() {
    local installDir="$1"

    # Verify source files exist
    if [ ! -f "${SCRIPT_DIR}/nmapReconFlow.sh" ]; then
        die "Cannot find nmapReconFlow.sh in ${SCRIPT_DIR}. Run install.sh from the project root."
    fi
    if [ ! -d "${SCRIPT_DIR}/lib" ]; then
        die "Cannot find lib/ directory in ${SCRIPT_DIR}. Run install.sh from the project root."
    fi

    # Create install directory (idempotent)
    info "Installing to ${installDir}"
    mkdir -p "${installDir}"

    # Copy main script
    cp -f "${SCRIPT_DIR}/nmapReconFlow.sh" "${installDir}/nmapReconFlow.sh"
    chmod +x "${installDir}/nmapReconFlow.sh"

    # Copy lib directory
    mkdir -p "${installDir}/lib"
    cp -f "${SCRIPT_DIR}"/lib/*.sh "${installDir}/lib/"

    # Copy example config if it exists
    if [ -f "${SCRIPT_DIR}/nmapReconFlow.conf.example" ]; then
        cp -f "${SCRIPT_DIR}/nmapReconFlow.conf.example" "${installDir}/nmapReconFlow.conf.example"
    fi

    info "Project files copied to ${installDir}"

    [ -n "$SYMLINK_PATH" ] || return 0
    # Never remove an unrelated file to create a link.
    local symlinkDir
    symlinkDir="$(dirname "${SYMLINK_PATH}")"
    if [ -d "${symlinkDir}" ] && { [ -w "${symlinkDir}" ] || [ "$(id -u)" -eq 0 ]; }; then
        if [ -L "$SYMLINK_PATH" ] && [ "$(readlink "$SYMLINK_PATH")" = "$installDir/nmapReconFlow.sh" ]; then
            return 0
        elif [ -e "$SYMLINK_PATH" ] || [ -L "$SYMLINK_PATH" ]; then
            die "Keeping existing $SYMLINK_PATH. Use --no-link or review the existing file."
        fi
        ln -s "${installDir}/nmapReconFlow.sh" "${SYMLINK_PATH}"
        info "Symlink created: ${SYMLINK_PATH} -> ${installDir}/nmapReconFlow.sh"
    else
        warn "Could not create symlink at ${SYMLINK_PATH} (no write access)"
        warn "You can manually add ${installDir} to your PATH"
    fi
}

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    local installDir="${DEFAULT_INSTALL_DIR}"
    local withDeps=false
    local withRecon=false

    # Parse arguments
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix)
                if [ -z "${2:-}" ]; then
                    die "--prefix requires a directory argument"
                fi
                installDir="$2"
                shift 2
                ;;
            --no-link)
                SYMLINK_PATH=""
                shift ;;
            --with-deps)
                withDeps=true
                shift
                ;;
            --with-recon)
                withRecon=true
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown argument: $1 (see --help)"
                ;;
        esac
    done

    printf "${BOLD}${GREEN}NmapReconFlow Installer${NC}\n"
    echo "────────────────────────────────────"

    detect_platform
    check_bash_version "${withDeps}"
    [[ "$installDir" == /* ]] || die "Use an absolute install directory, starting with /."
    check_privileges "${installDir}"

    if [ "${withDeps}" = true ]; then
        install_deps
    fi
    if [ "${withRecon}" = true ]; then
        install_recon_tools
    fi

    install_files "${installDir}"

    echo ""
    printf "${BOLD}${GREEN}Installation complete!${NC}\n"
    echo "────────────────────────────────────"
    echo ""
    printf "Help: %q --help\n" "$installDir/nmapReconFlow.sh"
    echo ""
    if [ "${withDeps}" = false ]; then
        warn "Dependencies were not installed. Run with --with-deps to install them,"
        warn "or ensure nmap and other recon tools are available in your PATH."
    fi
}

main "$@"
