package deb

import (
	"errors"
	"fmt"
)

// ParseKeyring parses one public-key snapshot and returns its single primary key,
// keeping the bound subkeys, because an archive signs with a subkey. A snapshot
// that carries a second key or private material is refused: the shipped bytes must
// be exactly the key that was reviewed.
//
// It is the reviewed-snapshot assertion behind the tests, not a release entry
// point: LoadTrustedKeys is what trusts keys at runtime.
func ParseKeyring(data []byte) (PublicKey, error) {
	if len(data) == 0 {
		return PublicKey{}, errors.New("public key snapshot is empty")
	}
	if len(data) > MaxKeySnapshotSize {
		return PublicKey{}, fmt.Errorf("public key snapshot exceeds %d bytes", MaxKeySnapshotSize)
	}
	keys, err := parsePublicKeys(data)
	if err != nil {
		return PublicKey{}, err
	}
	if len(keys) != 1 {
		return PublicKey{}, fmt.Errorf("public key snapshot must contain exactly one public key, found %d", len(keys))
	}
	return keys[0], nil
}
