package visor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	imageConfigVariable     = "VISOR_IMAGE_CONFIG"
	imageConfigMaximumBytes = 1 << 20
	imagePasswdPath         = "/etc/passwd"
	imageGroupPath          = "/etc/group"
	imageAccountFileBytes   = 16 << 20
)

var imageDefaultEnvironment = []string{
	"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"LANG=C.UTF-8",
}

type guestImageConfig struct {
	Env        []string `json:"Env,omitempty"`
	WorkingDir string   `json:"WorkingDir,omitempty"`
	User       string   `json:"User,omitempty"`
}

type imageAccount struct {
	name string
	uid  uint32
	gid  uint32
	home string
}

type imageGroup struct {
	name    string
	gid     uint32
	members []string
}

type imageLaunch struct {
	executable  string
	environment []string
	cwd         string
	credential  *syscall.Credential
}

func loadGuestImageConfig() *guestImageConfig {
	path := os.Getenv(imageConfigVariable)
	if path == "" {
		return nil
	}
	config, err := readGuestImageConfig(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s:image-config:%v\n", agentNames.Log, err)
		return nil
	}
	return config
}

func readGuestImageConfig(path string) (*guestImageConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", path, err)
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, imageConfigMaximumBytes+1))
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", path, err)
	}
	if len(content) > imageConfigMaximumBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, imageConfigMaximumBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var config guestImageConfig
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("%s is not an image config: %w", path, err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%s holds more than one value", path)
	}
	for _, entry := range config.Env {
		name, _, found := strings.Cut(entry, "=")
		if !found || name == "" || strings.ContainsRune(entry, 0) {
			return nil, fmt.Errorf("%s names an environment entry that is not NAME=value: %q", path, entry)
		}
	}
	if config.WorkingDir != "" && (!filepath.IsAbs(config.WorkingDir) || strings.ContainsRune(config.WorkingDir, 0)) {
		return nil, fmt.Errorf("%s names a WorkingDir that is not an absolute path: %q", path, config.WorkingDir)
	}
	if strings.ContainsAny(config.User, "\x00\n") {
		return nil, fmt.Errorf("%s names a User that is not a user: %q", path, config.User)
	}
	return &config, nil
}

func overlayEnvironment(base []string, overlays ...[]string) []string {
	merged := []string{}
	positions := map[string]int{}
	for _, entries := range append([][]string{base}, overlays...) {
		for _, entry := range entries {
			name, _, _ := strings.Cut(entry, "=")
			if position, seen := positions[name]; seen {
				merged[position] = entry
				continue
			}
			positions[name] = len(merged)
			merged = append(merged, entry)
		}
	}
	return merged
}

func environmentValue(environment []string, name string) (string, bool) {
	value, found := "", false
	for _, entry := range environment {
		if entryName, entryValue, cut := strings.Cut(entry, "="); cut && entryName == name {
			value, found = entryValue, true
		}
	}
	return value, found
}

func (config *guestImageConfig) scriptEnvironment() []string {
	if config == nil {
		return execRunEnvironment
	}
	return overlayEnvironment(execRunEnvironment, config.Env)
}

func (config *guestImageConfig) launch(request ProcessRequest) (imageLaunch, error) {
	launched := imageLaunch{}
	if config == nil {
		launched.environment = overlayEnvironment(execRunEnvironment, request.Environment)
		launched.cwd = guestRootHome
	} else {
		account, credential, err := resolveImageUser(config.User)
		if err != nil {
			return imageLaunch{}, err
		}
		launched.credential = credential
		environment := overlayEnvironment(imageDefaultEnvironment, config.Env)
		if _, set := environmentValue(environment, "HOME"); !set {
			home := account.home
			if home == "" {
				home = "/"
			}
			environment = append(environment, "HOME="+home)
		}
		launched.environment = overlayEnvironment(environment, request.Environment)
		launched.cwd = config.WorkingDir
		if launched.cwd == "" {
			launched.cwd = "/"
		}
	}
	if request.Cwd != "" {
		launched.cwd = request.Cwd
	}
	executable, err := resolveImageExecutable(request.Executable, launched.cwd, launched.environment)
	if err != nil {
		return imageLaunch{}, err
	}
	launched.executable = executable
	return launched, nil
}

func resolveImageExecutable(executable string, cwd string, environment []string) (string, error) {
	if filepath.IsAbs(executable) {
		return executable, nil
	}
	if strings.ContainsRune(executable, '/') {
		return filepath.Join(cwd, executable), nil
	}
	path, _ := environmentValue(environment, "PATH")
	for _, directory := range filepath.SplitList(path) {
		if directory == "" {
			directory = cwd
		} else if !filepath.IsAbs(directory) {
			directory = filepath.Join(cwd, directory)
		}
		candidate := filepath.Join(directory, executable)
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", refusedBecause(errProcessRefused, "no executable named %q was found on PATH %q", executable, path)
}

func resolveImageUser(user string) (imageAccount, *syscall.Credential, error) {
	if user == "" {
		accounts, _ := readImageAccounts()
		for _, candidate := range accounts {
			if candidate.uid == 0 {
				return candidate, nil, nil
			}
		}
		return imageAccount{}, nil, nil
	}
	userPart, groupPart, groupGiven := strings.Cut(user, ":")
	if userPart == "" {
		return imageAccount{}, nil, refusedBecause(errProcessRefused, "the image's User %q names no user", user)
	}
	accounts, err := readImageAccounts()
	if err != nil {
		return imageAccount{}, nil, refusedBecause(errProcessRefused, "the image's %s could not be read: %v", imagePasswdPath, err)
	}
	account, matched := imageAccount{}, false
	if uid, numeric := parseImageID(userPart); numeric {
		account = imageAccount{uid: uid}
		for _, candidate := range accounts {
			if candidate.uid == uid {
				account, matched = candidate, true
				break
			}
		}
	} else {
		for _, candidate := range accounts {
			if candidate.name == userPart {
				account, matched = candidate, true
				break
			}
		}
		if !matched {
			return imageAccount{}, nil, refusedBecause(errProcessRefused, "the image's User %q names no user in %s", user, imagePasswdPath)
		}
	}
	gid := account.gid
	groups := []uint32{}
	if groupGiven || matched {
		known, err := readImageGroups()
		if err != nil && groupGiven {
			if _, numeric := parseImageID(groupPart); !numeric {
				return imageAccount{}, nil, refusedBecause(errProcessRefused, "the image's %s could not be read: %v", imageGroupPath, err)
			}
		}
		if groupGiven {
			resolved, found := resolveImageGroup(groupPart, known)
			if !found {
				return imageAccount{}, nil, refusedBecause(errProcessRefused, "the image's User %q names no group in %s", user, imageGroupPath)
			}
			gid = resolved
		} else {
			for _, group := range known {
				for _, member := range group.members {
					if member == account.name && group.gid != gid {
						groups = append(groups, group.gid)
						break
					}
				}
			}
		}
	}
	if account.uid == 0 && gid == 0 {
		return account, nil, nil
	}
	return account, &syscall.Credential{Uid: account.uid, Gid: gid, Groups: groups}, nil
}

func resolveImageGroup(group string, known []imageGroup) (uint32, bool) {
	if gid, numeric := parseImageID(group); numeric {
		return gid, true
	}
	for _, candidate := range known {
		if candidate.name == group {
			return candidate.gid, true
		}
	}
	return 0, false
}

func parseImageID(value string) (uint32, bool) {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(parsed), true
}

func readImageAccounts() ([]imageAccount, error) {
	accounts := []imageAccount{}
	err := readImageAccountFile(imagePasswdPath, func(fields []string) {
		if len(fields) < 7 {
			return
		}
		uid, uidOK := parseImageID(fields[2])
		gid, gidOK := parseImageID(fields[3])
		if fields[0] == "" || !uidOK || !gidOK {
			return
		}
		accounts = append(accounts, imageAccount{name: fields[0], uid: uid, gid: gid, home: fields[5]})
	})
	if errors.Is(err, os.ErrNotExist) {
		return accounts, nil
	}
	return accounts, err
}

func readImageGroups() ([]imageGroup, error) {
	groups := []imageGroup{}
	err := readImageAccountFile(imageGroupPath, func(fields []string) {
		if len(fields) < 4 {
			return
		}
		gid, gidOK := parseImageID(fields[2])
		if fields[0] == "" || !gidOK {
			return
		}
		members := []string{}
		for _, member := range strings.Split(fields[3], ",") {
			if member = strings.TrimSpace(member); member != "" {
				members = append(members, member)
			}
		}
		groups = append(groups, imageGroup{name: fields[0], gid: gid, members: members})
	})
	return groups, err
}

func readImageAccountFile(path string, take func(fields []string)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(io.LimitReader(file, imageAccountFileBytes))
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		take(strings.Split(line, ":"))
	}
	return scanner.Err()
}
