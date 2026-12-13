package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

type smtpSession struct {
	ctx           context.Context
	server        *Server
	conn          net.Conn
	reader        *bufio.Reader
	peer          netip.AddrPort
	tlsActive     bool
	tlsState      tls.ConnectionState
	helo          string
	identity      Identity
	mtlsPending   *Identity
	matchedIPRule *compiledIPRule
	mailFrom      string
	hasMailFrom   bool
	recipients    []string
}

func (s *Server) serveConn(parentCtx context.Context, rawConn net.Conn) {
	ctx, cancel := context.WithTimeout(parentCtx, s.sessionTimeout)
	defer cancel()

	sess := &smtpSession{
		ctx:    ctx,
		server: s,
		conn:   rawConn,
		reader: bufio.NewReader(rawConn),
		peer:   parsePeerAddr(rawConn.RemoteAddr().String()),
	}
	if s.tlsMode == TLSImplicit {
		if err := sess.upgradeTLS(); err != nil {
			return
		}
	} else {
		sess.evaluateAmbientAuth()
	}
	if err := sess.writeLine(fmt.Sprintf("220 %s ESMTP ztmail", s.hostname)); err != nil {
		return
	}
	sess.commandLoop()
}

func (s *smtpSession) upgradeTLS() error {
	tlsConn := tls.Server(s.conn, s.server.tlsConfig)
	if err := tlsConn.SetDeadline(time.Now().Add(s.server.readTimeout)); err != nil {
		return fmt.Errorf("set TLS handshake deadline: %w", err)
	}
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	s.tlsActive = true
	s.tlsState = tlsConn.ConnectionState()
	s.helo = ""
	s.resetTransaction()
	s.identity = Identity{}
	s.mtlsPending = nil
	s.matchedIPRule = nil
	s.evaluateAmbientAuth()
	return nil
}

func (s *smtpSession) evaluateAmbientAuth() {
	if s.tryMTLSAmbientAuth() {
		return
	}
	if id, rule, ok := s.server.ipMatcher.match(s.peer, s.tlsActive); ok {
		if s.tlsActive {
			cp := s.tlsState
			id.TLS = &cp
		}
		s.identity = id
		s.matchedIPRule = rule
	}
}

func (s *smtpSession) tryMTLSAmbientAuth() bool {
	if !s.tlsActive || s.server.mtls == nil || len(s.tlsState.PeerCertificates) == 0 {
		return false
	}
	id, err := s.server.mtls.verify(s.tlsState, s.peer, time.Now())
	if err != nil {
		return false
	}
	if s.server.mtls.requireExternalAuth {
		s.mtlsPending = &id
	} else {
		s.identity = id
	}
	return true
}

func (s *smtpSession) commandLoop() {
	for {
		if s.ctx.Err() != nil {
			_ = s.writeLine("421 4.4.2 Session timed out")
			return
		}
		line, err := s.readLine()
		if err != nil {
			return
		}
		verb, arg := splitCommand(line)
		done, cmdErr := s.dispatchCommand(verb, arg)
		if cmdErr != nil && !errors.Is(cmdErr, errInvalidAuthResponse) {
			return
		}
		if done {
			return
		}
	}
}

func (s *smtpSession) dispatchCommand(verb, arg string) (bool, error) {
	switch verb {
	case "EHLO":
		return false, s.handleEHLO(arg)
	case "HELO":
		return false, s.handleHELO(arg)
	case "STARTTLS":
		return false, s.handleSTARTTLS(arg)
	case "AUTH":
		return false, s.handleAUTH(arg)
	case "MAIL":
		return false, s.handleMAIL(arg)
	case "RCPT":
		return false, s.handleRCPT(arg)
	case "DATA":
		return false, s.handleDATA(arg)
	case "RSET":
		s.resetTransaction()
		return false, s.writeLine("250 2.0.0 OK")
	case "NOOP":
		return false, s.writeLine("250 2.0.0 OK")
	case "QUIT":
		return true, s.writeLine("221 2.0.0 Bye")
	default:
		return false, s.writeLine("502 5.5.1 Command not implemented")
	}
}

func (s *smtpSession) handleEHLO(arg string) error {
	if strings.TrimSpace(arg) == "" {
		return s.writeLine("501 5.5.4 EHLO requires domain address")
	}
	s.helo = strings.TrimSpace(arg)
	s.resetTransaction()
	caps := []string{
		fmt.Sprintf("SIZE %d", s.server.maxMessageBytes),
		"8BITMIME",
	}
	if !s.tlsActive && s.server.tlsConfig != nil {
		caps = append(caps, "STARTTLS")
	}
	if mechs := s.advertisedAuthMechs(); len(mechs) > 0 {
		caps = append(caps, "AUTH "+strings.Join(mechs, " "))
	}
	lines := make([]string, 0, len(caps)+1)
	lines = append(lines, s.server.hostname)
	lines = append(lines, caps...)
	return s.writeMultiline(250, lines)
}

func (s *smtpSession) advertisedAuthMechs() []string {
	var mechs []string
	if s.server.gssapi != nil && (s.tlsActive || s.server.allowGSSAPIWithoutTLS) {
		mechs = append(mechs, "GSSAPI")
	}
	if s.tlsActive && s.server.mtls != nil {
		mechs = append(mechs, "EXTERNAL")
	}
	return mechs
}

func (s *smtpSession) handleHELO(arg string) error {
	if strings.TrimSpace(arg) == "" {
		return s.writeLine("501 5.5.4 HELO requires domain address")
	}
	s.helo = strings.TrimSpace(arg)
	s.resetTransaction()
	return s.writeLine(fmt.Sprintf("250 %s", s.server.hostname))
}

func (s *smtpSession) handleSTARTTLS(arg string) error {
	if arg != "" {
		return s.writeLine("501 5.5.4 Syntax error (no parameters allowed)")
	}
	if s.tlsActive {
		return s.writeLine("503 5.5.1 TLS already active")
	}
	if s.server.tlsConfig == nil {
		return s.writeLine("454 4.7.0 TLS not available")
	}
	if err := s.writeLine("220 2.0.0 Ready to start TLS"); err != nil {
		return err
	}
	return s.upgradeTLS()
}

func (s *smtpSession) handleAUTH(arg string) error {
	if s.helo == "" {
		return s.writeLine("503 5.5.1 Send EHLO first")
	}
	mech, rest, _ := strings.Cut(strings.TrimSpace(arg), " ")
	mech = strings.ToUpper(strings.TrimSpace(mech))
	rest = strings.TrimSpace(rest)
	switch mech {
	case "EXTERNAL":
		return s.handleAuthExternal(rest)
	case "GSSAPI":
		return s.handleAuthGSSAPI(rest)
	default:
		return s.writeLine("504 5.5.4 Unrecognized authentication type")
	}
}

func (s *smtpSession) handleAuthExternal(initialArg string) error {
	if s.server.mtls == nil || !s.tlsActive {
		return s.writeLine("504 5.5.4 AUTH EXTERNAL requires TLS and mTLS configuration")
	}
	candidate := s.mtlsPending
	if candidate == nil && s.identity.Method == AuthMTLS {
		cp := s.identity
		candidate = &cp
	}
	if candidate == nil {
		return s.writeLine("535 5.7.8 Valid TLS client certificate required for AUTH EXTERNAL")
	}
	authzid, err := s.readExternalAuthzid(initialArg)
	if err != nil {
		return err
	}
	if authzid != "" && !strings.EqualFold(authzid, candidate.Principal) {
		return s.writeLine("535 5.7.8 Authorization identity does not match client certificate")
	}
	confirmed := *candidate
	confirmed.Method = AuthMTLSExternal
	s.identity = confirmed
	s.mtlsPending = nil
	s.matchedIPRule = nil
	return s.writeLine("235 2.7.0 Authentication successful")
}

func (s *smtpSession) readExternalAuthzid(initialArg string) (string, error) {
	if initialArg == "=" {
		return "", nil
	}
	raw, err := s.readInitialAuthToken(initialArg)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (s *smtpSession) handleMAIL(arg string) error {
	if s.helo == "" {
		return s.writeLine("503 5.5.1 Send EHLO/HELO first")
	}
	if s.server.tlsMode == TLSRequired && !s.tlsActive {
		return s.writeLine("530 5.7.0 Must issue a STARTTLS command first")
	}
	if !s.identity.Authenticated() {
		return s.writeLine("530 5.7.0 Authentication required")
	}
	addr, ok := parsePathArg(arg, "FROM:")
	if !ok {
		return s.writeLine("501 5.5.4 Syntax: MAIL FROM:<address>")
	}
	normalized, err := rfc5322.EnvelopeAddress(addr, "", true)
	if err != nil {
		return s.writeLine("501 5.1.7 Invalid sender address")
	}
	if s.matchedIPRule != nil {
		if err := s.matchedIPRule.allowsSender(normalized); err != nil {
			return s.writeLine("550 5.7.1 Sender domain not permitted")
		}
	}
	if s.server.authorizeSender != nil {
		if err := s.server.authorizeSender(s.ctx, s.identity, normalized); err != nil {
			return s.writeLine("550 5.7.1 Sender not authorized")
		}
	}
	s.mailFrom = normalized
	s.hasMailFrom = true
	s.recipients = nil
	return s.writeLine("250 2.1.0 OK")
}

func (s *smtpSession) handleRCPT(arg string) error {
	if !s.hasMailFrom {
		return s.writeLine("503 5.5.1 Need MAIL command first")
	}
	if len(s.recipients) >= s.server.maxRecipients {
		return s.writeLine("452 4.5.3 Too many recipients")
	}
	addr, ok := parsePathArg(arg, "TO:")
	if !ok {
		return s.writeLine("501 5.5.4 Syntax: RCPT TO:<address>")
	}
	normalized, err := rfc5322.EnvelopeAddress(addr, "", false)
	if err != nil {
		return s.writeLine("501 5.1.3 Invalid recipient address")
	}
	if s.server.authorizeRecipient != nil {
		if err := s.server.authorizeRecipient(s.ctx, s.identity, normalized); err != nil {
			return s.writeLine("550 5.7.1 Recipient not authorized")
		}
	}
	s.recipients = append(s.recipients, normalized)
	return s.writeLine("250 2.1.5 OK")
}

func (s *smtpSession) handleDATA(arg string) error {
	if arg != "" {
		return s.writeLine("501 5.5.4 Syntax error (no parameters allowed)")
	}
	if !s.hasMailFrom || len(s.recipients) == 0 {
		return s.writeLine("503 5.5.1 Need MAIL and RCPT commands first")
	}
	if err := s.writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
		return err
	}
	data, tooLarge, err := s.readDataPayload()
	if err != nil {
		return err
	}
	defer s.resetTransaction()
	if tooLarge {
		return s.writeLine("552 5.3.4 Message size exceeds fixed maximum message size")
	}
	msg := ReceivedMessage{
		Identity:   s.identity,
		HELO:       s.helo,
		From:       s.mailFrom,
		Recipients: append([]string(nil), s.recipients...),
		Data:       data,
		ReceivedAt: time.Now().UTC(),
	}
	if err := s.server.handler.Deliver(s.ctx, msg); err != nil {
		return s.writeLine("451 4.3.0 Temporary local processing failure")
	}
	return s.writeLine("250 2.0.0 OK")
}

func (s *smtpSession) readDataPayload() ([]byte, bool, error) {
	var buf bytes.Buffer
	var total int64
	tooLarge := false
	for {
		if err := s.conn.SetReadDeadline(time.Now().Add(s.server.readTimeout)); err != nil {
			return nil, false, fmt.Errorf("set DATA read deadline: %w", err)
		}
		line, err := s.reader.ReadBytes('\n')
		if err != nil {
			return nil, false, fmt.Errorf("read DATA line: %w", err)
		}
		trimmed := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if bytes.Equal(trimmed, []byte(".")) {
			return buf.Bytes(), tooLarge, nil
		}
		if bytes.HasPrefix(line, []byte("..")) {
			line = line[1:]
		}
		total += int64(len(line))
		if total > s.server.maxMessageBytes {
			tooLarge = true
			continue
		}
		buf.Write(line)
	}
}

func (s *smtpSession) resetTransaction() {
	s.mailFrom = ""
	s.hasMailFrom = false
	s.recipients = nil
}

func (s *smtpSession) readLine() (string, error) {
	if err := s.conn.SetReadDeadline(time.Now().Add(s.server.readTimeout)); err != nil {
		return "", fmt.Errorf("set read deadline: %w", err)
	}
	limited := io.LimitReader(s.reader, maxCommandLineBytes+1)
	var buf bytes.Buffer
	var one [1]byte
	for {
		n, err := limited.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				return strings.TrimSuffix(buf.String(), "\r"), nil
			}
			buf.WriteByte(one[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() >= maxCommandLineBytes {
				_ = s.writeLine("500 5.5.2 Line too long")
				return "", errors.New("SMTP command line exceeded limit")
			}
			return "", fmt.Errorf("read SMTP command: %w", err)
		}
	}
}

func (s *smtpSession) writeLine(line string) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.server.writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	_, err := io.WriteString(s.conn, line+"\r\n")
	if err != nil {
		return fmt.Errorf("write SMTP response: %w", err)
	}
	return nil
}

func (s *smtpSession) writeMultiline(code int, lines []string) error {
	var out strings.Builder
	for i, line := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		fmt.Fprintf(&out, "%d%s%s\r\n", code, sep, line)
	}
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.server.writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	if _, err := io.WriteString(s.conn, out.String()); err != nil {
		return fmt.Errorf("write SMTP multiline response: %w", err)
	}
	return nil
}

func splitCommand(line string) (string, string) {
	verb, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	return strings.ToUpper(verb), strings.TrimSpace(rest)
}

func parsePathArg(arg, prefix string) (string, bool) {
	trimmed := strings.TrimSpace(arg)
	if len(trimmed) < len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", false
	}
	rest := strings.TrimSpace(trimmed[len(prefix):])
	if !strings.HasPrefix(rest, "<") {
		return "", false
	}
	closeIdx := strings.IndexByte(rest, '>')
	if closeIdx < 1 {
		return "", false
	}
	inner := rest[1:closeIdx]
	if inner == "" {
		return "<>", true
	}
	return inner, true
}

// EncodeExternalAuth builds a base64 initial response for SMTP AUTH EXTERNAL.
func EncodeExternalAuth(authzid string) string {
	if authzid == "" {
		return "="
	}
	return base64.StdEncoding.EncodeToString([]byte(authzid))
}
