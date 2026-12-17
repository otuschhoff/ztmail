// Package rfc5322 implements RFC 5322 message header validation, blind-recipient
// stripping, sender rewriting, and SMTP envelope address normalization shared
// across ztmail's client, server, and CLI packages.
package rfc5322

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"strings"
)

// EnvelopeAddress parses one mailbox, qualifying simple local names with domain
// and restoring SMTP quoting. With allowNull, "<>" becomes an empty reverse path.
func EnvelopeAddress(s, domain string, allowNull bool) (string, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("address contains a forbidden control character")
	}
	if s == "<>" && allowNull {
		return "", nil
	}
	if !strings.ContainsAny(s, "@<> ,:;\"") && s != "" {
		s += "@" + domain
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %w", s, err)
	}
	return mailboxSpec(a.Address)
}

func mailboxSpec(address string) (string, error) {
	if strings.ContainsAny(address, "\r\n\x00<>") {
		return "", errors.New("unsupported envelope address")
	}
	// ParseAddress decodes local-part quotes; String restores required quoting and escaping.
	formatted := (&mail.Address{Address: address}).String()
	return formatted[1 : len(formatted)-1], nil
}

// BareMailbox validates that s is a single bare mailbox without display name
// or surrounding whitespace and returns its canonical SMTP mailbox form.
func BareMailbox(s string) (string, error) {
	address, err := mail.ParseAddress(s)
	if err != nil || address.Name != "" || strings.TrimSpace(s) != s || strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("requires a single bare mailbox")
	}
	at := strings.LastIndexByte(s, '@')
	if at < 1 {
		return "", errors.New("requires a single bare mailbox")
	}
	local := s[:at]
	if strings.HasPrefix(local, "\"") {
		if !validQuotedMailbox(local, s[at+1:], address.Address) {
			return "", errors.New("requires a single bare mailbox")
		}
	} else if s != address.Address {
		return "", errors.New("requires a single bare mailbox")
	}
	return mailboxSpec(address.Address)
}

func validQuotedMailbox(local, domain, address string) bool {
	if len(local) < 2 || local[len(local)-1] != '"' {
		return false
	}
	for i := 1; i < len(local)-1; i++ {
		switch local[i] {
		case '\\':
			i++
		case '"':
			return false
		}
	}
	domainAt := strings.LastIndexByte(address, '@')
	return domain == address[domainAt+1:]
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '!' || name[i] > '~' || name[i] == ':' {
			return false
		}
	}
	return true
}

type headerField struct {
	name  string
	value string
}

func invalidMessage(err error) error {
	return fmt.Errorf("invalid RFC 5322 message: %w\n"+ //nolint:staticcheck // Preserve the established multiline user guidance, including punctuation.
		"Each header must use \"Name: value\". Insert a blank line between the last header and the body "+
		"(press Enter twice after the last header).\n"+
		"The message was rejected locally; nothing was sent to the mail gateway.", err)
}

// PrepareMessage validates RFC 5322 input, removes blind-recipient headers, and
// returns message bytes and envelope recipients. A solitary dot terminates input
// unless ignoreDots is set; fromHeaders enables recipient extraction from headers.
// Callers reading untrusted streams must bound in (e.g. with io.LimitReader).
func PrepareMessage(
	in io.Reader,
	args []string,
	domain string,
	fromHeaders, ignoreDots bool,
) ([]byte, []string, error) {
	return prepareMessage(in, args, domain, fromHeaders, ignoreDots, false)
}

// PrepareMessageBytes preserves dot lines and returns independently owned message bytes and recipients.
func PrepareMessageBytes(data []byte, args []string, domain string, fromHeaders bool) ([]byte, []string, error) {
	return prepareMessageBytes(data, args, domain, fromHeaders, false)
}

// PrepareLocalMessage prepares message input for host sendmail, allowing simple
// local aliases while rejecting file, pipe and include recipients.
func PrepareLocalMessage(in io.Reader, args []string, fromHeaders, ignoreDots bool) ([]byte, []string, error) {
	return prepareMessage(in, args, "", fromHeaders, ignoreDots, true)
}

// LocalEnvelopeAddress accepts a simple local alias or mailbox for host sendmail,
// rejecting control characters and file, pipe or include targets.
func LocalEnvelopeAddress(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n\x00/|:") {
		return "", errors.New(
			"native recipients must be mailboxes or simple local aliases, not file, pipe or include targets",
		)
	}
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.+-") == "" {
		return s, nil
	}
	return EnvelopeAddress(s, "", false)
}

func prepareMessage(
	in io.Reader,
	args []string,
	domain string,
	fromHeaders, ignoreDots, local bool,
) ([]byte, []string, error) {
	r := bufio.NewReader(in)
	var raw bytes.Buffer
	partial := false
	for {
		line, err := r.ReadSlice('\n')
		if !ignoreDots && !partial &&
			bytes.Equal(bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), []byte(".")) {
			break
		}
		raw.Write(line)
		if err == bufio.ErrBufferFull { //nolint:errorlint // Only ReadSlice's exact control sentinel continues input; wrapped reader failures must not be replayed (TestPrepareMessageWrappedBufferSignalIsReaderFailure).
			partial = true
			continue
		}
		if err != nil {
			if err != io.EOF {
				return nil, nil, fmt.Errorf("read message: %w", err)
			}
			break
		}
		partial = false
	}
	return prepareMessageBytes(raw.Bytes(), args, domain, fromHeaders, local)
}

func prepareMessageBytes(data []byte, args []string, domain string, fromHeaders, local bool) ([]byte, []string, error) {
	if len(data) == 0 {
		return nil, nil, invalidMessage(errors.New("message input is empty"))
	}
	clean, fields, err := cleanMessageHeaders(data)
	if err != nil {
		return nil, nil, err
	}
	if _, parseErr := mail.ReadMessage(bytes.NewReader(data)); parseErr != nil {
		return nil, nil, invalidMessage(parseErr)
	}
	recipients := append([]string(nil), args...)
	if fromHeaders || len(args) == 0 {
		selected, prefix := recipientHeaderFields(fields)
		recipients, err = appendHeaderRecipients(recipients, selected, prefix)
		if err != nil {
			return nil, nil, err
		}
	}
	envelope, err := normalizeRecipients(recipients, domain, local)
	if err != nil {
		return nil, nil, err
	}
	return clean, envelope, nil
}

// Preserve header bytes and MIME body exactly, removing blind-recipient fields and their folds.
func cleanMessageHeaders(data []byte) ([]byte, []headerField, error) {
	var clean bytes.Buffer
	clean.Grow(len(data))
	var headers messageHeaders
	offset := 0
	lineNumber := 0
	for offset < len(data) {
		end := bytes.IndexByte(data[offset:], '\n')
		if end < 0 {
			return nil, nil, invalidMessage(errors.New("missing blank line separating headers from the body"))
		}
		end += offset + 1
		line := data[offset:end]
		offset = end
		lineNumber++
		text := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
		if text == "" {
			clean.Write(line)
			clean.Write(data[offset:])
			return clean.Bytes(), headers.fields, nil
		}
		if err := headers.line(text, lineNumber); err != nil {
			return nil, nil, err
		}
		if !headers.skip {
			clean.Write(line)
		}
	}
	return nil, nil, invalidMessage(errors.New("missing blank line separating headers from the body"))
}

type messageHeaders struct {
	fields []headerField
	folded strings.Builder
	skip   bool
}

func (h *messageHeaders) line(text string, lineNumber int) error {
	if text[0] == ' ' || text[0] == '\t' {
		return foldMessageHeader(h.fields, &h.folded, text, lineNumber)
	}
	h.folded.Reset()
	field, err := parseMessageHeader(text, lineNumber)
	if err != nil {
		return err
	}
	h.fields = append(h.fields, field)
	h.skip = field.name == "bcc" || field.name == "resent-bcc"
	return nil
}

func foldMessageHeader(fields []headerField, folded *strings.Builder, text string, lineNumber int) error {
	if len(fields) == 0 {
		return invalidMessage(fmt.Errorf("line %d: header continuation has no preceding field", lineNumber))
	}
	field := &fields[len(fields)-1]
	if folded.Len() == 0 {
		folded.WriteString(field.value)
	}
	folded.WriteByte(' ')
	folded.WriteString(strings.TrimSpace(text))
	field.value = folded.String()
	return nil
}

func parseMessageHeader(text string, lineNumber int) (headerField, error) {
	name, value, ok := strings.Cut(text, ":")
	if !ok || name == "" {
		return headerField{}, invalidMessage(fmt.Errorf(
			"line %d: expected a header before the blank line, but this line is not \"Name: value\"", lineNumber))
	}
	if !validHeaderName(name) {
		return headerField{}, invalidMessage(fmt.Errorf("line %d: invalid header field name %q", lineNumber, name))
	}
	return headerField{name: strings.ToLower(name), value: strings.TrimSpace(value)}, nil
}

func recipientHeaderFields(fields []headerField) ([]headerField, string) {
	for i, field := range fields {
		if strings.HasPrefix(field.name, "resent-") {
			return resentHeaderBlock(fields[i:]), "resent-"
		}
	}
	return fields, ""
}

func resentHeaderBlock(fields []headerField) []headerField {
	seen := make(map[string]bool)
	for i, field := range fields {
		if !strings.HasPrefix(field.name, "resent-") || seen[field.name] {
			return fields[:i]
		}
		seen[field.name] = true
	}
	return fields
}

func appendHeaderRecipients(recipients []string, fields []headerField, prefix string) ([]string, error) {
	for _, field := range fields {
		if field.name != prefix+"to" && field.name != prefix+"cc" && field.name != prefix+"bcc" {
			continue
		}
		if strings.TrimSpace(field.value) == "" {
			continue
		}
		list, err := mail.ParseAddressList(field.value)
		if err != nil {
			return nil, fmt.Errorf("invalid %s header: %w", field.name, err)
		}
		for _, address := range list {
			spec, err := mailboxSpec(address.Address)
			if err != nil {
				return nil, fmt.Errorf("invalid %s header: %w", field.name, err)
			}
			recipients = append(recipients, spec)
		}
	}
	return recipients, nil
}

func normalizeRecipients(recipients []string, domain string, local bool) ([]string, error) {
	if len(recipients) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(recipients))
	envelope := make([]string, 0, len(recipients))
	for _, s := range recipients {
		var a string
		var err error
		if local {
			a, err = LocalEnvelopeAddress(s)
		} else {
			a, err = EnvelopeAddress(s, domain, false)
		}
		if err != nil {
			return nil, fmt.Errorf("recipient: %w", err)
		}
		if _, exists := seen[a]; !exists {
			envelope = append(envelope, a)
			seen[a] = struct{}{}
		}
	}
	return envelope, nil
}

// RecipientFallback preserves nonempty recipients or selects the canonical AD
// mailbox as the sole recipient. It fails when no canonical fallback is available.
func RecipientFallback(recipients []string, canonical, domain string) ([]string, error) {
	if len(recipients) > 0 {
		return recipients, nil
	}
	if canonical == "" {
		return nil, errors.New(
			"no recipients in arguments or headers and authenticated user's canonical mail is unavailable",
		)
	}
	address, err := EnvelopeAddress(canonical, domain, false)
	if err != nil {
		return nil, fmt.Errorf("self-recipient fallback: %w", err)
	}
	return []string{address}, nil
}

// ApplySender chooses an explicit or canonical sender and rewrites sender headers.
// Explicit "<>" returns the original message with an empty reverse path.
func ApplySender(message []byte, explicit, canonical, domain string) ([]byte, string, error) {
	if explicit == "<>" {
		return message, "", nil
	}
	sender := explicit
	if sender == "" {
		sender = canonical
	}
	if sender == "" {
		return nil, "", errors.New("authenticated AD identity has no canonical sender; specify -f")
	}
	envelope, err := EnvelopeAddress(sender, domain, false)
	if err != nil {
		return nil, "", fmt.Errorf("selected sender: %w", err)
	}
	rewritten, err := RewriteSender(message, envelope)
	return rewritten, envelope, err
}

// RewriteSender replaces From and existing Sender fields with a single bare
// mailbox, preserving body bytes and leaving input untouched. Malformed headers
// or a missing header/body separator produce an error.
func RewriteSender(message []byte, sender string) ([]byte, error) {
	spec, err := BareMailbox(sender)
	if err != nil {
		return nil, errors.New("sender rewrite requires a single bare mailbox")
	}
	newline := "\n"
	if message != nil {
		if first := bytes.IndexByte(message, '\n'); first > 0 && message[first-1] == '\r' {
			newline = "\r\n"
		}
	}
	var out bytes.Buffer
	out.Grow(len(message) + len(spec) + len("From: <>\r\n"))
	out.WriteString("From: <")
	out.WriteString(spec)
	out.WriteByte('>')
	out.WriteString(newline)
	state := senderRewrite{spec: spec, newline: newline}
	for offset := 0; offset < len(message); {
		end := bytes.IndexByte(message[offset:], '\n')
		if end < 0 {
			break
		}
		end += offset + 1
		line := message[offset:end]
		offset = end
		text := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
		if text == "" {
			out.Write(line)
			out.Write(message[offset:])
			return out.Bytes(), nil
		}
		if err := state.header(text, &out); err != nil {
			return nil, err
		}
		if !state.skip {
			out.Write(line)
		}
	}
	return nil, errors.New("message has no header/body separator for sender rewrite")
}

type senderRewrite struct {
	spec, newline                  string
	skip, senderWritten, fieldSeen bool
}

func (s *senderRewrite) header(text string, out *bytes.Buffer) error {
	if text[0] == ' ' || text[0] == '\t' {
		if !s.fieldSeen {
			return errors.New("malformed header during sender rewrite")
		}
		return nil
	}
	name, _, found := strings.Cut(text, ":")
	if !found || !validHeaderName(name) {
		return errors.New("malformed header during sender rewrite")
	}
	s.fieldSeen = true
	s.skip = strings.EqualFold(name, "from") || strings.EqualFold(name, "sender")
	if strings.EqualFold(name, "sender") && !s.senderWritten {
		out.WriteString("Sender: <")
		out.WriteString(s.spec)
		out.WriteByte('>')
		out.WriteString(s.newline)
		s.senderWritten = true
	}
	return nil
}
