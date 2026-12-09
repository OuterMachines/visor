package visor

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	execEgressMaximumServices     = 64
	execEgressServiceDialTimeout  = 10 * time.Second
	execEgressServiceAnswerBytes  = 16_384
	execEgressServiceHostsPath    = "/etc/hosts"
	execEgressServiceHostsBegin   = "# visor services begin"
	execEgressServiceHostsEnd     = "# visor services end"
	execEgressServiceAddressRange = "127.77."
)

var execEgressServiceLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func execEgressServiceHostValid(host string) bool {
	label, found := strings.CutSuffix(host, "."+agentNames.ServiceDomain)
	return found && execEgressServiceLabel.MatchString(label)
}

type execEgressService struct {
	host    string
	address string
	port    int
}

func decodeEgressServices(raw json.RawMessage) ([]execEgressService, error) {
	items, ok := decodeStrictArray(raw)
	if !ok || len(items) > execEgressMaximumServices {
		return nil, errInvalidFrame
	}
	services := make([]execEgressService, 0, len(items))
	for _, item := range items {
		object, err := decodeStrictObject(item)
		if err != nil || !exactKeys(object, "host", "address", "port") {
			return nil, errInvalidFrame
		}
		host, err := decodeString(object["host"])
		if err != nil || !execEgressServiceHostValid(host) {
			return nil, errInvalidFrame
		}
		address, err := decodeString(object["address"])
		parsed := net.ParseIP(address)
		if err != nil || parsed == nil || parsed.To4() == nil || !strings.HasPrefix(address, execEgressServiceAddressRange) {
			return nil, errInvalidFrame
		}
		port, ok := decodeNonNegativeInteger(object["port"], 65_535)
		if !ok || port < 1 {
			return nil, errInvalidFrame
		}
		services = append(services, execEgressService{host: host, address: address, port: int(port)})
	}
	return services, nil
}

func execEgressServiceVariable(host string, part string) string {
	name := strings.ToUpper(strings.ReplaceAll(strings.TrimSuffix(host, "."+agentNames.ServiceDomain), "-", "_"))
	return agentNames.ServiceVariable + name + "_" + part
}

func execEgressProxyAuthorization(environment []execEgressEnvironmentEntry) string {
	for _, entry := range environment {
		if entry.name != "HTTPS_PROXY" {
			continue
		}
		parsed, err := url.Parse(entry.value)
		if err != nil || parsed.User == nil {
			return ""
		}
		password, _ := parsed.User.Password()
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(parsed.User.Username()+":"+password))
	}
	return ""
}

func (state *execEgressState) openServices(services []execEgressService, authorization string) []string {
	state.closeServices()
	variables := make([]string, 0, 2*len(services))
	hosts := make([]string, 0, len(services))
	for _, service := range services {
		if err := prepareEgressServiceAddress(service.address); err != nil {
			continue
		}
		listener, err := net.Listen("tcp4", net.JoinHostPort(service.address, strconv.Itoa(service.port)))
		if err != nil {
			continue
		}
		state.serviceListeners = append(state.serviceListeners, listener)
		go acceptEgressService(listener, service, state.port, authorization)
		hosts = append(hosts, service.address+" "+service.host)
		variables = append(variables,
			execEgressServiceVariable(service.host, "HOST")+"="+service.address,
			execEgressServiceVariable(service.host, "PORT")+"="+strconv.Itoa(service.port),
		)
	}
	writeEgressServiceHosts(hosts)
	return variables
}

func (state *execEgressState) closeServices() {
	if len(state.serviceListeners) == 0 {
		return
	}
	for _, listener := range state.serviceListeners {
		_ = listener.Close()
	}
	state.serviceListeners = nil
	writeEgressServiceHosts(nil)
}

func writeEgressServiceHosts(hosts []string) {
	current, err := os.ReadFile(execEgressServiceHostsPath)
	if err != nil && !os.IsNotExist(err) {
		return
	}
	kept := make([]string, 0)
	inside := false
	for _, line := range strings.Split(strings.TrimRight(string(current), "\n"), "\n") {
		switch {
		case line == execEgressServiceHostsBegin:
			inside = true
		case line == execEgressServiceHostsEnd:
			inside = false
		case !inside && line != "":
			kept = append(kept, line)
		}
	}
	if len(hosts) > 0 {
		kept = append(kept, execEgressServiceHostsBegin)
		kept = append(kept, hosts...)
		kept = append(kept, execEgressServiceHostsEnd)
	}
	_ = os.WriteFile(execEgressServiceHostsPath, []byte(strings.Join(kept, "\n")+"\n"), 0o644)
}

func acceptEgressService(listener net.Listener, service execEgressService, proxyPort int, authorization string) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go forwardEgressService(connection, service, proxyPort, authorization)
	}
}

func forwardEgressService(connection net.Conn, service execEgressService, proxyPort int, authorization string) {
	defer connection.Close()
	upstream, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)), execEgressServiceDialTimeout)
	if err != nil {
		return
	}
	defer upstream.Close()
	authority := net.JoinHostPort(service.host, strconv.Itoa(service.port))
	request := "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n"
	if authorization != "" {
		request += "Proxy-Authorization: " + authorization + "\r\n"
	}
	if _, err := io.WriteString(upstream, request+"\r\n"); err != nil {
		return
	}
	reader := bufio.NewReaderSize(io.LimitReader(upstream, execEgressServiceAnswerBytes), execEgressServiceAnswerBytes)
	status, err := reader.ReadString('\n')
	if err != nil || !(strings.HasPrefix(status, "HTTP/1.1 200 ") || strings.HasPrefix(status, "HTTP/1.0 200 ")) {
		return
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if buffered := reader.Buffered(); buffered > 0 {
		pending, _ := reader.Peek(buffered)
		if _, err := connection.Write(pending); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, connection)
		if closer, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(connection, upstream)
		if closer, ok := connection.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
