package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

type deliveryOutcome string

const (
	smtpCodeOK                                 = 250
	maxHeloDomainBytes                         = 255
	outcomeAccepted            deliveryOutcome = "accepted"
	outcomeHandlerFailed       deliveryOutcome = "handler_failed"
	outcomeRejectedTooLarge    deliveryOutcome = "rejected_too_large"
	outcomeRejectedLineTooLong deliveryOutcome = "rejected_line_too_long"
)

type smtpSession struct {
	ctx           context.Context
	server        *Server
	conn          net.Conn
	reader        *bufio.Reader
	writer        *bufio.Writer
	peer          netip.AddrPort
	tlsActive     bool
	tlsState      *tls.ConnectionState
	helo          string
	identity      Identity
	mtlsPending   *Identity
	matchedIPRule *compiledIPRule
	mailFrom      string
	hasMailFrom   bool
	declaredSize  int64
	recipients    []string
}

func (s *Server) serveConn(parentCtx context.Context, rawConn net.Conn) {
	ctx, cancel := context.WithTimeout(parentCtx, s.sessionTimeout)
	defer cancel()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.SetDeadline(time.Now())
	})
	defer stopCancel()

	reader, _ := s.readerPool.Get().(*bufio.Reader)
	if reader == nil {
		reader = bufio.NewReaderSize(rawConn, maxCommandLineBytes)
	} else {
		reader.Reset(rawConn)
	}
	defer func() {
		reader.Reset(nil)
		s.readerPool.Put(reader)
	}()

	writer, _ := s.writerPool.Get().(*bufio.Writer)
	if writer == nil {
		writer = bufio.NewWriterSize(rawConn, defaultWriteBufBytes)
	} else {
		writer.Reset(rawConn)
	}
	defer func() {
		writer.Reset(nil)
		s.writerPool.Put(writer)
	}()

	peer, _ := netip.ParseAddrPort(rawConn.RemoteAddr().String())
	sess := &smtpSession{
		ctx:    ctx,
		server: s,
		conn:   rawConn,
		reader: reader,
		writer: writer,
		peer:   peer,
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

func (s *smtpSession) effectiveDeadline(timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := s.ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func (s *smtpSession) upgradeTLS() error {
	tlsConn := tls.Server(s.conn, s.server.tlsConfig)
	if err := tlsConn.SetDeadline(s.effectiveDeadline(s.server.readTimeout)); err != nil {
		return fmt.Errorf("set TLS handshake deadline: %w", err)
	}
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	s.conn = tlsConn
	s.reader.Reset(tlsConn)
	s.writer.Reset(tlsConn)
	s.tlsActive = true
	state := tlsConn.ConnectionState()
	s.tlsState = &state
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
			id.TLS = s.tlsState
		}
		s.identity = id
		s.matchedIPRule = rule
	}
}

func (s *smtpSession) tryMTLSAmbientAuth() bool {
	if !s.tlsActive || s.tlsState == nil || s.server.mtls == nil || len(s.tlsState.PeerCertificates) == 0 {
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

func validHeloDomain(arg string) (string, bool) {
	domain := strings.TrimSpace(arg)
	if domain == "" || len(domain) > maxHeloDomainBytes {
		return "", false
	}
	for i := range len(domain) {
		if domain[i] <= ' ' || domain[i] >= 0x7f {
			return "", false
		}
	}
	return domain, true
}

func (s *smtpSession) handleEHLO(arg string) error {
	domain, ok := validHeloDomain(arg)
	if !ok {
		return s.writeLine("501 5.5.4 Invalid EHLO domain address")
	}
	s.helo = domain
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
	return s.writeMultiline(smtpCodeOK, lines)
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
	domain, ok := validHeloDomain(arg)
	if !ok {
		return s.writeLine("501 5.5.4 Invalid HELO domain address")
	}
	s.helo = domain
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
	if s.reader.Buffered() > 0 {
		_ = s.writeLine("501 5.5.4 Pipelining after STARTTLS is not allowed")
		return errors.New("plaintext pipelining detected before STARTTLS")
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
	if s.hasMailFrom {
		return s.writeLine("503 5.5.1 AUTH not permitted during mail transaction")
	}
	if s.identity.Method == AuthGSSAPI || s.identity.Method == AuthMTLSExternal {
		return s.writeLine("503 5.5.1 Already authenticated")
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
		s.logAuthFailure(AuthMTLSExternal, "missing_client_certificate")
		return s.writeLine("535 5.7.8 Valid TLS client certificate required for AUTH EXTERNAL")
	}
	raw, err := s.readInitialAuthToken(initialArg)
	if err != nil {
		return err
	}
	authzid := strings.TrimSpace(string(raw))
	if authzid != "" && !strings.EqualFold(authzid, candidate.Principal) {
		s.logAuthFailure(AuthMTLSExternal, "authzid_mismatch")
		return s.writeLine("535 5.7.8 Authorization identity does not match client certificate")
	}
	confirmed := *candidate
	confirmed.Method = AuthMTLSExternal
	s.identity = confirmed
	s.mtlsPending = nil
	s.matchedIPRule = nil
	return s.writeLine("235 2.7.0 Authentication successful")
}

func (s *smtpSession) handleMAIL(arg string) error {
	if s.helo == "" {
		return s.writeLine("503 5.5.1 Send EHLO/HELO first")
	}
	if s.hasMailFrom {
		return s.writeLine("503 5.5.1 MAIL already specified; send RSET first")
	}
	if s.server.tlsMode == TLSRequired && !s.tlsActive {
		return s.writeLine("530 5.7.0 Must issue a STARTTLS command first")
	}
	if !s.identity.Authenticated() {
		return s.writeLine("530 5.7.0 Authentication required")
	}
	addr, params, ok := parsePathArg(arg, "FROM:")
	if !ok {
		return s.writeLine("501 5.5.4 Syntax: MAIL FROM:<address>")
	}
	declaredSize, paramErr := parseMailParams(params, s.server.maxMessageBytes)
	if paramErr != "" {
		return s.writeLine(paramErr)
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
	s.declaredSize = declaredSize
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
	addr, params, ok := parsePathArg(arg, "TO:")
	if !ok || params != "" {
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
	started := time.Now()
	rcptCount := len(s.recipients)
	data, rejection, err := s.readDataPayload()
	if err != nil {
		return err
	}
	defer s.resetTransaction()
	if rejection != "" {
		s.logDelivery(started, rejection, rcptCount, 0)
		if rejection == outcomeRejectedLineTooLong {
			_ = s.writeLine("500 5.2.3 Line length exceeds limit")
			return errors.New("SMTP DATA line exceeded limit")
		}
		_ = s.writeLine("552 5.3.4 Message size exceeds fixed maximum message size")
		return errors.New("SMTP DATA exceeded MaxMessageBytes")
	}
	recipients := s.recipients
	s.recipients = nil
	msg := ReceivedMessage{
		Identity:   s.identity,
		HELO:       s.helo,
		From:       s.mailFrom,
		Recipients: recipients,
		Data:       data,
		ReceivedAt: time.Now().UTC(),
	}
	if err := s.server.handler.Deliver(s.ctx, msg); err != nil {
		s.logDelivery(started, outcomeHandlerFailed, rcptCount, len(data))
		return s.writeLine("451 4.3.0 Temporary local processing failure")
	}
	s.logDelivery(started, outcomeAccepted, rcptCount, len(data))
	return s.writeLine("250 2.0.0 OK")
}

func (s *smtpSession) logAuthFailure(method AuthMethod, reason string) {
	if s.server.logger == nil {
		return
	}
	s.server.logger.LogAttrs(s.ctx, slog.LevelWarn, "SMTP authentication failed",
		slog.String("auth_method", string(method)),
		slog.String("reason", reason),
		slog.String("peer", s.peer.String()),
		slog.Bool("tls", s.tlsActive),
	)
}

func (s *smtpSession) logDelivery(started time.Time, outcome deliveryOutcome, rcptCount, payloadBytes int) {
	if s.server.logger == nil {
		return
	}
	level := slog.LevelInfo
	if outcome != outcomeAccepted {
		level = slog.LevelWarn
	}
	s.server.logger.LogAttrs(s.ctx, level, "SMTP message processed",
		slog.String("outcome", string(outcome)),
		slog.String("auth_method", string(s.identity.Method)),
		slog.String("principal", s.identity.Principal),
		slog.String("peer", s.peer.String()),
		slog.Bool("tls", s.tlsActive),
		slog.Int("recipient_count", rcptCount),
		slog.Int("bytes", payloadBytes),
		slog.Duration("duration", time.Since(started)),
	)
}

func (s *smtpSession) readDataChunk() ([]byte, bool, error) {
	if err := s.conn.SetReadDeadline(s.effectiveDeadline(s.server.readTimeout)); err != nil {
		return nil, false, fmt.Errorf("set DATA read deadline: %w", err)
	}
	chunk, err := s.reader.ReadSlice('\n')
	isPartial := errors.Is(err, bufio.ErrBufferFull)
	if err != nil && !isPartial {
		return nil, false, fmt.Errorf("read DATA line: %w", err)
	}
	return chunk, isPartial, nil
}

func initialDataBufSize(declared, maxBytes int64) int {
	size := max(declared, int64(defaultInitialDataBuf))
	size = min(size, int64(maxInitialDataBuf), maxBytes)
	if size <= 0 {
		return 0
	}
	return int(size)
}

func (s *smtpSession) readDataPayload() ([]byte, deliveryOutcome, error) {
	var buf bytes.Buffer
	buf.Grow(initialDataBufSize(s.declaredSize, s.server.maxMessageBytes))
	var total int64
	var lineLen int
	inPartialLine := false
	for {
		chunk, isPartial, err := s.readDataChunk()
		if err != nil {
			return nil, "", err
		}
		if !inPartialLine && !isPartial && bytes.Equal(chunk, []byte(".\r\n")) {
			return buf.Bytes(), "", nil
		}
		if !inPartialLine && len(chunk) >= 2 && chunk[0] == '.' && chunk[1] == '.' {
			chunk = chunk[1:]
		}
		lineLen += len(chunk)
		if lineLen > maxDataLineBytes {
			return nil, outcomeRejectedLineTooLong, nil
		}
		total += int64(len(chunk))
		if total > s.server.maxMessageBytes {
			return nil, outcomeRejectedTooLarge, nil
		}
		buf.Write(chunk)
		inPartialLine = isPartial
		if !isPartial {
			lineLen = 0
		}
	}
}

func (s *smtpSession) resetTransaction() {
	s.mailFrom = ""
	s.hasMailFrom = false
	s.declaredSize = 0
	s.recipients = nil
}

func (s *smtpSession) readLine() (string, error) {
	if err := s.conn.SetReadDeadline(s.effectiveDeadline(s.server.readTimeout)); err != nil {
		return "", fmt.Errorf("set read deadline: %w", err)
	}
	line, err := s.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		_ = s.writeLine("500 5.5.2 Line too long")
		return "", errors.New("SMTP command line exceeded limit")
	}
	if err != nil {
		return "", fmt.Errorf("read SMTP command: %w", err)
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	return string(line), nil
}

func (s *smtpSession) writeLine(line string) error {
	if err := s.conn.SetWriteDeadline(s.effectiveDeadline(s.server.writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	_, _ = s.writer.WriteString(line)
	_, _ = s.writer.WriteString("\r\n")
	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("write SMTP response: %w", err)
	}
	return nil
}

func (s *smtpSession) writeMultiline(code int, lines []string) error {
	if err := s.conn.SetWriteDeadline(s.effectiveDeadline(s.server.writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	codeStr := strconv.Itoa(code)
	for i, line := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		_, _ = s.writer.WriteString(codeStr)
		_, _ = s.writer.WriteString(sep)
		_, _ = s.writer.WriteString(line)
		_, _ = s.writer.WriteString("\r\n")
	}
	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("write SMTP multiline response: %w", err)
	}
	return nil
}

func splitCommand(line string) (string, string) {
	verb, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	return strings.ToUpper(verb), strings.TrimSpace(rest)
}

func parsePathArg(arg, prefix string) (string, string, bool) {
	trimmed := strings.TrimSpace(arg)
	if len(trimmed) < len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", "", false
	}
	rest := strings.TrimSpace(trimmed[len(prefix):])
	if !strings.HasPrefix(rest, "<") {
		return "", "", false
	}
	closeIdx := strings.IndexByte(rest, '>')
	if closeIdx < 1 {
		return "", "", false
	}
	inner := rest[1:closeIdx]
	trailing := rest[closeIdx+1:]
	if trailing != "" && trailing[0] != ' ' && trailing[0] != '\t' {
		return "", "", false
	}
	if inner == "" {
		return "<>", strings.TrimSpace(trailing), true
	}
	return inner, strings.TrimSpace(trailing), true
}

func parseMailParams(params string, maxMessageBytes int64) (int64, string) {
	if params == "" {
		return 0, ""
	}
	var declaredSize int64
	for param := range strings.FieldsSeq(params) {
		size, hasSize, smtpErr := parseSingleMailParam(param, maxMessageBytes)
		if smtpErr != "" {
			return 0, smtpErr
		}
		if hasSize {
			declaredSize = size
		}
	}
	return declaredSize, ""
}

func parseSingleMailParam(param string, maxMessageBytes int64) (int64, bool, string) {
	key, val, ok := strings.Cut(param, "=")
	if !ok || val == "" {
		return 0, false, "501 5.5.4 Unsupported MAIL parameter"
	}
	switch strings.ToUpper(key) {
	case "SIZE":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n < 0 {
			return 0, false, "501 5.5.4 Invalid SIZE parameter"
		}
		if n > maxMessageBytes {
			return 0, false, "552 5.3.4 Message size exceeds fixed maximum message size"
		}
		return n, true, ""
	case "BODY":
		if !strings.EqualFold(val, "7BIT") && !strings.EqualFold(val, "8BITMIME") {
			return 0, false, "501 5.5.4 Unsupported BODY parameter"
		}
		return 0, false, ""
	default:
		return 0, false, "501 5.5.4 Unsupported MAIL parameter"
	}
}

// EncodeExternalAuth builds a base64 initial response for SMTP AUTH EXTERNAL.
func EncodeExternalAuth(authzid string) string {
	if authzid == "" {
		return "="
	}
	return base64.StdEncoding.EncodeToString([]byte(authzid))
}
