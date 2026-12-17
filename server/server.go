package server

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
)

// TLSMode selects how [Server] handles transport encryption.
type TLSMode string

const (
	// TLSRequired advertises STARTTLS and rejects MAIL FROM until TLS is active.
	TLSRequired TLSMode = "required"
	// TLSImplicit starts TLS immediately on every accepted TCP connection.
	TLSImplicit TLSMode = "implicit"
	// TLSOptional advertises STARTTLS when ServerCertificate is configured,
	// while still permitting plaintext connections authorized by an IP rule
	// without RequireTLS (or GSSAPI if AllowGSSAPIWithoutTLS is true).
	TLSOptional TLSMode = "optional"
)

const (
	defaultMaxMessageBytes = 25 << 20
	defaultMaxRecipients   = 100
	defaultMaxConnections  = 128
	defaultReadTimeout     = 30 * time.Second
	defaultWriteTimeout    = 30 * time.Second
	defaultSessionTimeout  = 5 * time.Minute
	rejectWriteTimeout     = 100 * time.Millisecond
	maxRejectWorkers       = 16
	maxCommandLineBytes    = 32 << 10
	maxDataLineBytes       = 64 << 10
	defaultWriteBufBytes   = 512
	defaultInitialDataBuf  = 4 << 10
	maxInitialDataBuf      = 64 << 10
)

// Config configures a fail-closed SMTP [Server].
type Config struct {
	// Hostname is announced in the 220 greeting and EHLO response (defaults to "localhost").
	Hostname string
	// TLSMode selects TLSRequired (default), TLSImplicit, or TLSOptional.
	TLSMode TLSMode
	// ServerCertificate is the server's TLS certificate chain and private key.
	// Required unless TLSMode == TLSOptional with no mTLS configured.
	ServerCertificate *tls.Certificate
	// Auth configures mTLS, GSSAPI, and/or IP allowlist authentication.
	Auth AuthPolicy
	// Handler receives authenticated, bounded messages. Required.
	Handler Handler
	// MaxMessageBytes caps the unstuffed DATA payload (default 25 MiB).
	MaxMessageBytes int64
	// MaxRecipients caps RCPT TO entries per transaction (default 100).
	MaxRecipients int
	// MaxConnections caps concurrent SMTP sessions (default 128).
	MaxConnections int
	// ReadTimeout bounds each line/command read (default 30s).
	ReadTimeout time.Duration
	// WriteTimeout bounds each response write (default 30s).
	WriteTimeout time.Duration
	// SessionTimeout bounds the total lifetime of one TCP session (default 5m).
	SessionTimeout time.Duration
	// Logger receives structured operational logs (never message bodies or secrets).
	Logger *slog.Logger
}

// Server is a concurrent, fail-closed SMTP receiving server.
type Server struct {
	hostname              string
	tlsMode               TLSMode
	tlsConfig             *tls.Config
	mtls                  *mtlsAuthenticator
	gssapi                *gssapiAuthenticator
	ipMatcher             *ipMatcher
	allowGSSAPIWithoutTLS bool
	authorizeSender       func(context.Context, Identity, string) error
	authorizeRecipient    func(context.Context, Identity, string) error
	handler               Handler
	maxMessageBytes       int64
	maxRecipients         int
	readTimeout           time.Duration
	writeTimeout          time.Duration
	sessionTimeout        time.Duration
	logger                *slog.Logger

	sem        chan struct{}
	rejectSem  chan struct{}
	readerPool sync.Pool
	writerPool sync.Pool
	mu         sync.Mutex
	listeners  map[net.Listener]struct{}
	conns      map[net.Conn]struct{}
	closing    atomic.Bool
	wg         sync.WaitGroup
}

// New validates cfg without performing network I/O and returns a ready [Server].
func New(cfg Config) (*Server, error) {
	if cfg.Handler == nil {
		return nil, errors.New("SMTP server requires a non-nil Handler")
	}
	mode, err := normalizeServerTLSMode(cfg.TLSMode)
	if err != nil {
		return nil, err
	}
	mtlsAuth, gssAuth, ipAuth, err := compileAuthPolicy(cfg.Auth)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := buildServerTLSConfig(mode, cfg.ServerCertificate, mtlsAuth, gssAuth, ipAuth)
	if err != nil {
		return nil, err
	}
	hostname := strings.TrimSpace(cfg.Hostname)
	if hostname == "" {
		hostname = "localhost"
	}
	if strings.ContainsAny(hostname, "\r\n\x00 ") {
		return nil, errors.New("invalid SMTP server hostname")
	}
	limits, err := normalizeServerLimits(cfg)
	if err != nil {
		return nil, err
	}
	return &Server{
		hostname:              hostname,
		tlsMode:               mode,
		tlsConfig:             tlsCfg,
		mtls:                  mtlsAuth,
		gssapi:                gssAuth,
		ipMatcher:             ipAuth,
		allowGSSAPIWithoutTLS: cfg.Auth.AllowGSSAPIWithoutTLS,
		authorizeSender:       cfg.Auth.AuthorizeSender,
		authorizeRecipient:    cfg.Auth.AuthorizeRecipient,
		handler:               cfg.Handler,
		maxMessageBytes:       limits.maxMessageBytes,
		maxRecipients:         limits.maxRecipients,
		readTimeout:           limits.readTimeout,
		writeTimeout:          limits.writeTimeout,
		sessionTimeout:        limits.sessionTimeout,
		logger:                cfg.Logger,
		sem:                   make(chan struct{}, limits.maxConnections),
		rejectSem:             make(chan struct{}, maxRejectWorkers),
		readerPool: sync.Pool{
			New: func() any { return bufio.NewReaderSize(nil, maxCommandLineBytes) },
		},
		writerPool: sync.Pool{
			New: func() any { return bufio.NewWriterSize(nil, defaultWriteBufBytes) },
		},
		listeners: make(map[net.Listener]struct{}),
		conns:     make(map[net.Conn]struct{}),
	}, nil
}

func normalizeServerTLSMode(mode TLSMode) (TLSMode, error) {
	if mode == "" {
		return TLSRequired, nil
	}
	switch mode {
	case TLSRequired, TLSImplicit, TLSOptional:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported server TLS mode %q", mode)
	}
}

func compileAuthPolicy(policy AuthPolicy) (*mtlsAuthenticator, *gssapiAuthenticator, *ipMatcher, error) {
	if policy.MTLS == nil && policy.GSSAPI == nil && len(policy.IPAllowlist) == 0 {
		return nil, nil, nil, errors.New("SMTP server requires at least one authentication mechanism (MTLS, GSSAPI, or IPAllowlist)")
	}
	mtlsAuth, err := compileMTLS(policy.MTLS)
	if err != nil {
		return nil, nil, nil, err
	}
	gssAuth, err := compileGSSAPI(policy.GSSAPI)
	if err != nil {
		return nil, nil, nil, err
	}
	ipAuth, err := compileIPRules(policy.IPAllowlist)
	if err != nil {
		return nil, nil, nil, err
	}
	return mtlsAuth, gssAuth, ipAuth, nil
}

func buildServerTLSConfig(
	mode TLSMode,
	cert *tls.Certificate,
	mtlsAuth *mtlsAuthenticator,
	gssAuth *gssapiAuthenticator,
	ipAuth *ipMatcher,
) (*tls.Config, error) {
	if cert == nil {
		if mode != TLSOptional || mtlsAuth != nil {
			return nil, errors.New("ServerCertificate is required for TLSRequired, TLSImplicit, or mTLS")
		}
		return nil, nil
	}
	var clientTrust *adtls.PreparedTrust
	if mtlsAuth != nil {
		clientTrust = mtlsAuth.trust
	}
	tlsCfg, err := adtls.ServerTLSConfig(cert, clientTrust, adtls.ServerConfigOptions{
		RequireClientCert: mtlsAuth != nil && gssAuth == nil && ipAuth == nil,
	})
	if err != nil {
		return nil, fmt.Errorf("configure server TLS: %w", err)
	}
	return tlsCfg, nil
}

type serverLimits struct {
	maxMessageBytes int64
	maxRecipients   int
	maxConnections  int
	readTimeout     time.Duration
	writeTimeout    time.Duration
	sessionTimeout  time.Duration
}

func normalizeServerLimits(cfg Config) (serverLimits, error) {
	limits := serverLimits{
		maxMessageBytes: cmp.Or(cfg.MaxMessageBytes, int64(defaultMaxMessageBytes)),
		maxRecipients:   cmp.Or(cfg.MaxRecipients, defaultMaxRecipients),
		maxConnections:  cmp.Or(cfg.MaxConnections, defaultMaxConnections),
		readTimeout:     cmp.Or(cfg.ReadTimeout, defaultReadTimeout),
		writeTimeout:    cmp.Or(cfg.WriteTimeout, defaultWriteTimeout),
		sessionTimeout:  cmp.Or(cfg.SessionTimeout, defaultSessionTimeout),
	}
	if limits.maxMessageBytes < 0 {
		return serverLimits{}, errors.New("MaxMessageBytes must be positive")
	}
	if limits.maxRecipients < 0 {
		return serverLimits{}, errors.New("MaxRecipients must be positive")
	}
	if limits.maxConnections < 0 {
		return serverLimits{}, errors.New("MaxConnections must be positive")
	}
	if limits.readTimeout < 0 || limits.writeTimeout < 0 || limits.sessionTimeout < 0 {
		return serverLimits{}, errors.New("server timeouts must be positive")
	}
	return limits, nil
}

// ListenAndServe listens on TCP address addr and serves SMTP sessions until
// ctx is canceled or [Server.Shutdown] is called.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections on ln and runs SMTP sessions until ctx is canceled
// or [Server.Shutdown] is called.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if ln == nil {
		return errors.New("listener is required")
	}
	if !s.trackListener(ln) {
		_ = ln.Close()
		return errors.New("SMTP server is shutting down")
	}
	defer s.untrackListener(ln)

	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || s.closing.Load() {
				return nil
			}
			return fmt.Errorf("accept SMTP connection: %w", err)
		}
		s.dispatchConn(ctx, conn)
	}
}

func (s *Server) dispatchConn(ctx context.Context, conn net.Conn) {
	select {
	case s.sem <- struct{}{}:
	default:
		if s.logger != nil {
			s.logger.LogAttrs(ctx, slog.LevelWarn, "SMTP connection rejected: max connections reached",
				slog.String("peer", conn.RemoteAddr().String()),
			)
		}
		select {
		case s.rejectSem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.rejectSem }()
				_ = conn.SetWriteDeadline(time.Now().Add(rejectWriteTimeout))
				_, _ = conn.Write([]byte("421 4.7.0 Too many concurrent connections\r\n"))
				_ = conn.Close()
			}()
		default:
			_ = conn.Close()
		}
		return
	}
	if !s.trackConn(conn) {
		<-s.sem
		_ = conn.Close()
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.sem }()
		defer s.untrackConn(conn)
		s.serveConn(ctx, conn)
	}()
}

// Shutdown stops accepting new connections and waits for active SMTP sessions
// to finish until ctx expires.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	s.mu.Lock()
	s.closing.Store(true)
	for ln := range s.listeners {
		_ = ln.Close()
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		<-done
		return ctx.Err() //nolint:wrapcheck // Preserve caller's shutdown cancellation/deadline cause.
	}
}

func (s *Server) trackListener(ln net.Listener) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing.Load() {
		return false
	}
	s.listeners[ln] = struct{}{}
	return true
}

func (s *Server) untrackListener(ln net.Listener) {
	s.mu.Lock()
	delete(s.listeners, ln)
	s.mu.Unlock()
	_ = ln.Close()
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing.Load() {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	_ = c.Close()
}
