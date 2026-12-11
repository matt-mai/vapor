# Values that fill specs/builder.yaml.in for e2e-builder-packages. run.sh reads this file in a
# subshell, so nothing here reaches the runner's own environment.
NAME=e2e-builder-packages
DISTRO=ubuntu
RELEASE=26.04
PACKAGES=$(cat <<'EOF'
    - python3-minimal
    - python3.14-minimal
    - libpython3.14-stdlib
    - python3.14-venv
    - python3-pip
    - apt
    - dpkg
    - ca-certificates
    - ubuntu-keyring
    - bash
    - dash
    - coreutils
    - diffutils
    - libc-bin
    - debconf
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
    - name: ubuntu
      endpoints:
        - platforms: [linux/amd64]
          url: https://archive.ubuntu.com/ubuntu
      suites: [resolute, resolute-security, resolute-updates]
      components: [main, universe]
EOF
)
export NAME DISTRO RELEASE PACKAGES REPOSITORIES
