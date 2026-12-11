# Values that fill specs/builder.yaml.in for e2e-debian-builder. run.sh reads this file in a
# subshell, so nothing here reaches the runner's own environment.
NAME=e2e-debian-builder
DISTRO=debian
RELEASE=trixie
PACKAGES=$(cat <<'EOF'
    - python3-minimal
    - python3.13-minimal
    - libpython3.13-stdlib
    - python3.13-venv
    - python3-pip
    - apt
    - dpkg
    - ca-certificates
    - debian-archive-keyring
    - bash
    - dash
    - coreutils
    - diffutils
    - libc-bin
    - debconf
    - base-files
    # dpkg maintainer scripts call these, so installing a package fails without
    # them: libc6's preinst runs sed.
    - sed
    - grep
    - mawk
    - hostname
    - perl-base
EOF
)
REPOSITORIES=$(cat <<'EOF'
    - name: debian
      endpoints:
        - platforms: [linux/amd64]
          url: https://deb.debian.org/debian
      suites: [trixie, trixie-updates]
      components: [main]
    - name: debian-security
      endpoints:
        - platforms: [linux/amd64]
          url: https://security.debian.org/debian-security
      suites: [trixie-security]
      components: [main]
      freshness:
        valid-until: require
EOF
)
export NAME DISTRO RELEASE PACKAGES REPOSITORIES
