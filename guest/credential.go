package visor

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	dialCredentialBytes = 4_096
	dialRetryEvery      = 200 * time.Millisecond
)

type DialCredential struct {
	InstanceID string `json:"instanceId"`
	Credential string `json:"credential"`
}

func readDialCredential(input io.Reader) (DialCredential, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(input, dialCredentialBytes), dialCredentialBytes).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return DialCredential{}, errMissingFence
	}
	var credential DialCredential
	if json.Unmarshal(line, &credential) != nil || credential.InstanceID == "" || credential.Credential == "" {
		return DialCredential{}, errMissingFence
	}
	return credential, nil
}
