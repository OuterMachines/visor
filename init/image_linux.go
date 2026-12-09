package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const imageConfigMaximumBytes = 1 << 20

type imageConfig struct {
	Env        []string `json:"Env,omitempty"`
	WorkingDir string   `json:"WorkingDir,omitempty"`
	User       string   `json:"User,omitempty"`
}

func readImageConfig() bool {
	content, err := os.ReadFile(imageConfigPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		fatal("could not read %s: %v", imageConfigPath, err)
	}
	if len(content) > imageConfigMaximumBytes {
		fatal("%s is larger than %d bytes", imageConfigPath, imageConfigMaximumBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var config imageConfig
	if err := decoder.Decode(&config); err != nil {
		fatal("%s is not an image config: %v", imageConfigPath, err)
	}
	if decoder.More() {
		fatal("%s holds more than one value", imageConfigPath)
	}
	for _, entry := range config.Env {
		name, _, found := strings.Cut(entry, "=")
		if !found || name == "" || strings.ContainsRune(entry, 0) {
			fatal("%s names an environment entry that is not NAME=value: %q", imageConfigPath, entry)
		}
	}
	if config.WorkingDir != "" && (!filepath.IsAbs(config.WorkingDir) || strings.ContainsRune(config.WorkingDir, 0)) {
		fatal("%s names a WorkingDir that is not an absolute path: %q", imageConfigPath, config.WorkingDir)
	}
	if strings.ContainsAny(config.User, "\x00\n") {
		fatal("%s names a User that is not a user: %q", imageConfigPath, config.User)
	}
	return true
}
