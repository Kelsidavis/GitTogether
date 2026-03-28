#!/bin/sh
set -e

REPO="Kelsidavis/GitTogether"
INSTALL_DIR="$HOME/.local/bin"
BINARY_NAME="gittogether"

main() {
    detect_platform
    detect_downloader
    download_binary
    install_binary
    post_install
}

detect_platform() {
    OS="$(uname -s)"
    ARCH="$(uname -m)"

    case "$OS" in
        Darwin)
            case "$ARCH" in
                x86_64)  TARGET="x86_64-apple-darwin" ;;
                arm64)   TARGET="aarch64-apple-darwin" ;;
                aarch64) TARGET="aarch64-apple-darwin" ;;
                *)
                    printf "Error: unsupported architecture %s on macOS\n" "$ARCH" >&2
                    exit 1
                    ;;
            esac
            ;;
        Linux)
            case "$ARCH" in
                x86_64) TARGET="x86_64-unknown-linux-gnu" ;;
                *)
                    printf "Error: unsupported architecture %s on Linux\n" "$ARCH" >&2
                    exit 1
                    ;;
            esac
            ;;
        *)
            printf "Error: unsupported operating system %s\n" "$OS" >&2
            printf "Try building from source: cargo install --git https://github.com/%s\n" "$REPO" >&2
            exit 1
            ;;
    esac

    printf "Detected platform: %s\n" "$TARGET"
}

detect_downloader() {
    if command -v curl >/dev/null 2>&1; then
        DOWNLOADER="curl"
    elif command -v wget >/dev/null 2>&1; then
        DOWNLOADER="wget"
    else
        printf "Error: neither curl nor wget found. Please install one and try again.\n" >&2
        exit 1
    fi
}

download_binary() {
    URL="https://github.com/${REPO}/releases/latest/download/${BINARY_NAME}-${TARGET}"
    TMPDIR="${TMPDIR:-/tmp}"
    TMPFILE="$TMPDIR/gittogether-download-$$"

    printf "Downloading %s...\n" "$URL"

    case "$DOWNLOADER" in
        curl)
            if ! curl -fsSL -o "$TMPFILE" "$URL"; then
                printf "Error: download failed.\n" >&2
                printf "Check that a release exists at https://github.com/%s/releases\n" "$REPO" >&2
                rm -f "$TMPFILE"
                exit 1
            fi
            ;;
        wget)
            if ! wget -q -O "$TMPFILE" "$URL"; then
                printf "Error: download failed.\n" >&2
                printf "Check that a release exists at https://github.com/%s/releases\n" "$REPO" >&2
                rm -f "$TMPFILE"
                exit 1
            fi
            ;;
    esac
}

install_binary() {
    mkdir -p "$INSTALL_DIR"
    mv "$TMPFILE" "$INSTALL_DIR/$BINARY_NAME"
    chmod +x "$INSTALL_DIR/$BINARY_NAME"
    printf "Installed %s to %s/%s\n" "$BINARY_NAME" "$INSTALL_DIR" "$BINARY_NAME"
}

post_install() {
    case ":$PATH:" in
        *":$INSTALL_DIR:"*)
            printf "\ngittogether is ready to use!\n"
            ;;
        *)
            printf "\nAdd %s to your PATH:\n" "$INSTALL_DIR"
            printf "  export PATH=\"%s:\$PATH\"\n\n" "$INSTALL_DIR"
            printf "Add this to your shell profile (~/.bashrc, ~/.zshrc, etc.) to make it permanent.\n"
            ;;
    esac

    printf "\nTip: add a short alias to your shell rc:\n"
    printf "  alias gt=gittogether\n"
}

main
