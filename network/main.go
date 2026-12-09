package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/transport"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	log "github.com/sirupsen/logrus"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "visor-network:", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "", "the network's configuration (JSON)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("visor-network", version)
		return nil
	}
	if *configPath == "" {
		return errors.New("-config is required")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	switch cfg.LogLevel {
	case "debug":
		log.SetLevel(log.DebugLevel)
	case "info":
		log.SetLevel(log.InfoLevel)
	case "error":
		log.SetLevel(log.ErrorLevel)
	default:
		log.SetLevel(log.WarnLevel)
	}
	names, err := openNameBook(cfg.Names, netip.MustParsePrefix(cfg.NameRange))
	if err != nil {
		return err
	}
	network, err := newGateway(cfg, names, &egress{file: cfg.EgressFile, refusalHeader: cfg.RefusalHeader, subject: cfg.RefusalSubject})
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	go endWithParent(cancel)
	accept, err := listen(ctx, cfg)
	if err != nil {
		return err
	}
	if cfg.ReadyFile != "" {
		pending := cfg.ReadyFile + ".pending"
		if err := os.WriteFile(pending, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return fmt.Errorf("ready file: %w", err)
		}
		if err := os.Rename(pending, cfg.ReadyFile); err != nil {
			return fmt.Errorf("ready file: %w", err)
		}
		defer os.Remove(cfg.ReadyFile)
	}
	conn, err := accept()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if err := network.sw.Accept(ctx, conn, types.VfkitProtocol); err != nil && ctx.Err() == nil {
		log.Infof("the VM's network device disconnected: %v", err)
	}
	return nil
}

func endWithParent(cancel context.CancelFunc) {
	parent := os.Getppid()
	for range time.Tick(time.Second) {
		if os.Getppid() != parent {
			cancel()
			return
		}
	}
}

func listen(ctx context.Context, cfg *config) (func() (net.Conn, error), error) {
	if cfg.Listen.TapSocket != "" {
		listener, err := listenTapSocket(cfg.Listen.TapSocket)
		if err != nil {
			return nil, fmt.Errorf("listen %s: %w", cfg.Listen.TapSocket, err)
		}
		listener.SetUnlinkOnClose(true)
		go func() {
			<-ctx.Done()
			listener.Close()
		}()
		return func() (net.Conn, error) { return acceptTap(listener) }, nil
	}
	if cfg.Listen.Tap != "" {
		device, err := openTap(cfg.Listen.Tap)
		if err != nil {
			return nil, fmt.Errorf("tap %s: %w", cfg.Listen.Tap, err)
		}
		go func() {
			<-ctx.Done()
			device.Close()
		}()
		return func() (net.Conn, error) { return device, nil }, nil
	}
	if parsed, err := url.Parse(cfg.Listen.Vfkit); err == nil && parsed.Path != "" {
		if err := os.Remove(parsed.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("listen %s: %w", cfg.Listen.Vfkit, err)
		}
	}
	conn, err := transport.ListenUnixgram(cfg.Listen.Vfkit)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", cfg.Listen.Vfkit, err)
	}
	go func() {
		<-ctx.Done()
		conn.Close()
		if parsed, err := url.Parse(cfg.Listen.Vfkit); err == nil {
			os.Remove(parsed.Path)
		}
	}()
	return func() (net.Conn, error) { return transport.AcceptVfkit(conn) }, nil
}
