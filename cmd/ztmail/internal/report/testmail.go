package report

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

const contentTypeHeader = "Content-Type"

// EnableTestMail selects testmail reporting; call it before reporting starts.
// It does not submit a message or enable SMTP submission by itself.
func (r *TestReport) EnableTestMail() {
	if r != nil {
		r.testMail = true
	}
}

// TestMessage builds a diagnostic MIME message from a pre-DATA report snapshot,
// including text, HTML and JSON evidence. It does not submit the message.
// Do not call from an active report-writer callback.
func (r *TestReport) TestMessage(from string, recipients []string) ([]byte, error) {
	if r == nil {
		return nil, errors.New("testmail report is required")
	}
	done := r.Measure("Report preparation")
	defer done()
	if err := r.OutputError(); err != nil {
		return nil, err
	}
	r.renderMu.Lock()
	defer r.renderMu.Unlock()
	copyReport, sender, to, err := r.testMessageSnapshot(from, recipients)
	if err != nil {
		return nil, err
	}
	snapshotAt := copyReport.snapshotAt
	tables := copyReport.reportTables()
	jsonData, err := copyReport.jsonSnapshotTables(tables)
	if err != nil {
		return nil, err
	}
	var message bytes.Buffer
	multipartWriter := multipart.NewWriter(&message)
	alternativeBoundary := rand.Text()
	subject := "ztmail diagnostic test"
	if copyReport.debug {
		subject += " (debug)"
	}
	fmt.Fprintf(
		&message,
		"Date: %s\r\nMessage-ID: <%s@ztmail.invalid>\r\nFrom: %s\r\nTo: %s\r\n"+
			"Subject: %s\r\nMIME-Version: 1.0\r\n"+
			"Content-Type: multipart/mixed; boundary=%q\r\n\r\n",
		snapshotAt.Format(
			time.RFC1123Z,
		),
		rand.Text(),
		sender,
		strings.Join(to, ", "),
		subject,
		multipartWriter.Boundary(),
	)
	bodyPart, err := multipartWriter.CreatePart(textproto.MIMEHeader{
		contentTypeHeader: {fmt.Sprintf("multipart/alternative; boundary=%q", alternativeBoundary)},
	})
	if err != nil {
		return nil, fmt.Errorf("create testmail body: %w", err)
	}
	alternativeWriter := multipart.NewWriter(bodyPart)
	if boundaryErr := alternativeWriter.SetBoundary(alternativeBoundary); boundaryErr != nil {
		return nil, fmt.Errorf("set testmail alternative boundary: %w", boundaryErr)
	}
	for _, format := range []reportFormat{reportPlain, reportHTML} {
		if partErr := copyReport.writeTestMessagePart(alternativeWriter, format, tables); partErr != nil {
			return nil, partErr
		}
	}
	if closeErr := alternativeWriter.Close(); closeErr != nil {
		return nil, fmt.Errorf("finish testmail alternatives: %w", closeErr)
	}
	if attachmentErr := writeTestMessageAttachment(multipartWriter, jsonData); attachmentErr != nil {
		return nil, attachmentErr
	}
	if closeErr := multipartWriter.Close(); closeErr != nil {
		return nil, fmt.Errorf("finish testmail: %w", closeErr)
	}
	if outputErr := r.OutputError(); outputErr != nil {
		return nil, outputErr
	}
	return message.Bytes(), nil
}

func (r *TestReport) writeTestMessagePart(alternativeWriter *multipart.Writer, format reportFormat, tables reportTables) error {
	contentType := "text/plain; charset=UTF-8"
	if format == reportHTML {
		contentType = "text/html; charset=UTF-8"
	}
	part, err := alternativeWriter.CreatePart(textproto.MIMEHeader{
		contentTypeHeader: {contentType}, "Content-Transfer-Encoding": {"quoted-printable"},
	})
	if err != nil {
		return fmt.Errorf("create testmail part: %w", err)
	}
	prelude := reportNote(format, "ztmail diagnostic test message") + "\n\n" +
		reportNote(
			format,
			"Snapshot taken after transport authentication, before sending this message (before "+
				"DATA); TLS-only mode has no SMTP AUTH confirmation.",
		) + "\n" +
		reportNote(
			format,
			"DATA acceptance, QUIT and final cleanup are not included; consult the local report.",
		) + "\n" +
		reportNote(
			format,
			"This message contains account names and internal topology. Review before sharing.",
		) + "\n\n"
	prefix, suffix := "", ""
	if format == reportHTML {
		prefix = `<!doctype html><html><head><meta charset="utf-8"><title>ztmail diagnostic test</title></head>` +
			`<body style="font-family:Arial,sans-serif;color:#111827;background:#ffffff;line-height:1.5">`
		suffix = "</body></html>"
	}
	writer := quotedprintable.NewWriter(part)
	for _, chunk := range []string{prefix, prelude, r.renderTables(format, tables), "\n", suffix} {
		if _, writeErr := io.WriteString(writer, chunk); writeErr != nil {
			return fmt.Errorf("encode testmail part: %w", writeErr)
		}
	}
	if closeErr := writer.Close(); closeErr != nil {
		return fmt.Errorf("finish testmail part: %w", closeErr)
	}
	return nil
}

func writeTestMessageAttachment(multipartWriter *multipart.Writer, jsonData []byte) error {
	attachment, err := multipartWriter.CreatePart(textproto.MIMEHeader{
		contentTypeHeader:           {"application/json; charset=UTF-8; name=ztmail-report.json"},
		"Content-Disposition":       {"attachment; filename=ztmail-report.json"},
		"Content-Transfer-Encoding": {"quoted-printable"},
	})
	if err != nil {
		return fmt.Errorf("create testmail JSON attachment: %w", err)
	}
	writer := quotedprintable.NewWriter(attachment)
	if _, writeErr := writer.Write(jsonData); writeErr != nil {
		return fmt.Errorf("encode testmail JSON attachment: %w", writeErr)
	}
	if closeErr := writer.Close(); closeErr != nil {
		return fmt.Errorf("finish testmail JSON attachment: %w", closeErr)
	}
	return nil
}

func (r *TestReport) testMessageSnapshot(from string, recipients []string) (*TestReport, string, []string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.outputErr != nil {
		return nil, "", nil, r.outputErr
	}
	if from == "" {
		from = r.values["Canonical mail"]
	}
	sender, err := mail.ParseAddress(from)
	if err != nil {
		return nil, "", nil, fmt.Errorf("testmail From: %w", err)
	}
	if len(recipients) == 0 {
		return nil, "", nil, errors.New("testmail requires a recipient")
	}
	to := make([]string, 0, len(recipients))
	for _, recipient := range recipients {
		address, err := mail.ParseAddress(recipient)
		if err != nil {
			return nil, "", nil, fmt.Errorf("testmail To: %w", err)
		}
		to = append(to, address.String())
	}
	return r.snapshotLocked(time.Now()), sender.String(), to, nil
}
