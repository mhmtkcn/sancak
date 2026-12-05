# Arch Linux (AUR) package

`sancak-bin/` holds the PKGBUILD and .SRCINFO for the `sancak-bin` AUR package,
which installs the release binary, man page, systemd unit and the sancak system user.

To publish it, from an AUR account with an SSH key:

    git clone ssh://aur@aur.archlinux.org/sancak-bin.git
    cp packaging/aur/sancak-bin/PKGBUILD packaging/aur/sancak-bin/.SRCINFO packaging/aur/sancak-bin/sancak.install sancak-bin/
    cd sancak-bin && git add PKGBUILD .SRCINFO sancak.install && git commit -m "sancak-bin 1.1.0" && git push

For a new release, update `pkgver` and both `sha256sums` lines from the
release's `SHA256SUMS`, regenerate `.SRCINFO` with
`makepkg --printsrcinfo > .SRCINFO`, and push again.
