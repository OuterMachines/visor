package visor

import (
	"os"
	"path/filepath"
	"slices"
	"time"
)

const heldRuntimesMost = 8

func heldRuntimes(runtimeRoot string) []string {
	entries, err := os.ReadDir(runtimeRoot)
	if err != nil {
		return []string{}
	}
	type held struct {
		digest   string
		modified time.Time
	}
	found := []held{}
	for _, entry := range entries {
		if !runtimeArtifactName(entry.Name()) || !(entry.Type().IsRegular() || entry.Type()&os.ModeSymlink != 0) {
			continue
		}
		info, err := os.Stat(filepath.Join(runtimeRoot, entry.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		found = append(found, held{digest: "sha256:" + entry.Name(), modified: info.ModTime()})
	}
	slices.SortFunc(found, func(left, right held) int { return right.modified.Compare(left.modified) })
	digests := []string{}
	for _, entry := range found[:min(len(found), heldRuntimesMost)] {
		digests = append(digests, entry.digest)
	}
	return digests
}
