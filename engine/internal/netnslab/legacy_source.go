package netnslab

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"homelab-policy-controller/internal/policy"
)

// Reviewed vendor copy of the dwsplit project's canonical integration bridge.
// make unified-source-check rejects drift between the two projects.
//
//go:embed testdata/isolated-bridge.sh
var legacyBridge []byte

type legacyBundle struct {
	files        map[string][]byte
	sourceDigest string
}

func loadLegacy(source string) (*legacyBundle, error) {
	profile, err := policy.InspectDWSplit(source)
	if err != nil {
		return nil, err
	}
	if !profile.MatchesReviewedSource {
		return nil, fmt.Errorf("unreviewed dwsplit source")
	}
	root, err := filepath.Abs(source)
	if err != nil {
		return nil, err
	}
	if _, err = os.Stat(filepath.Join(root, "root/etc/init.d/dwsplit")); err != nil {
		root = filepath.Join(root, "luci-app-dwsplit-源码/pkg")
	}
	bundle := &legacyBundle{files: map[string][]byte{}, sourceDigest: profile.ObservedDigest}
	for _, item := range profile.Files {
		path := filepath.Join(root, filepath.FromSlash(item.Path))
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("source must remain a regular file: %s", item.Path)
		}
		b, e := policy.ReadLocal(path)
		if e != nil {
			return nil, e
		}
		h := sha256.Sum256(b)
		if "sha256:"+hex.EncodeToString(h[:]) != item.ExpectedSHA256 {
			return nil, fmt.Errorf("source changed while staging: %s", item.Path)
		}
		bundle.files[item.Path] = b
	}
	return bundle, nil
}
