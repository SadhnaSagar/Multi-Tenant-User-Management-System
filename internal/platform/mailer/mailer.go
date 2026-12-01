// Package mailer sends transactional e-mails (invitations, password resets,
// security notifications) over SMTP. In local development the SMTP server is
// Mailpit, which captures every message in a web inbox.
package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html/template"
	"log/slog"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/config"
)

// Message is a rendered e-mail.
type Message struct {
	To      string
	Subject string
	HTML    string
	Text    string
}

// Sender delivers e-mails.
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// ---------------------------------------------------------------------------
// SMTP implementation
// ---------------------------------------------------------------------------

type SMTPSender struct {
	cfg config.MailConfig
	log *slog.Logger
}

func NewSMTP(cfg config.MailConfig, log *slog.Logger) *SMTPSender {
	return &SMTPSender{cfg: cfg, log: log}
}

func (s *SMTPSender) Send(ctx context.Context, msg Message) error {
	addr := net.JoinHostPort(s.cfg.SMTPHost, strconv.Itoa(s.cfg.SMTPPort))
	var auth smtp.Auth
	if s.cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", s.cfg.SMTPUser, s.cfg.SMTPPass, s.cfg.SMTPHost)
	}
	from := s.cfg.From
	envelopeFrom := from
	if i := strings.Index(from, "<"); i >= 0 {
		envelopeFrom = strings.Trim(from[i:], "<>")
	}
	body := buildMIME(from, msg)

	done := make(chan error, 1)
	go func() { done <- smtp.SendMail(addr, auth, envelopeFrom, []string{msg.To}, body) }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("send mail to %s: %w", msg.To, err)
		}
		s.log.Info("email sent", "to", msg.To, "subject", msg.Subject)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Second):
		return fmt.Errorf("send mail to %s: timeout", msg.To)
	}
}

func buildMIME(from string, msg Message) []byte {
	boundary := randomBoundary()
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", msg.To)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", msg.Subject))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", boundary, msg.Text)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\r\n", boundary, msg.HTML)
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

func randomBoundary() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// In-memory implementation (tests)
// ---------------------------------------------------------------------------

type MemorySender struct {
	mu   sync.Mutex
	sent []Message
}

func NewMemory() *MemorySender { return &MemorySender{} }

func (m *MemorySender) Send(_ context.Context, msg Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

// Last returns the most recent message sent to the address.
func (m *MemorySender) Last(to string) (Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if strings.EqualFold(m.sent[i].To, to) {
			return m.sent[i], true
		}
	}
	return Message{}, false
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

var layout = template.Must(template.New("layout").Parse(`<!doctype html>
<html><body style="font-family:Arial,Helvetica,sans-serif;background:#f5f6f8;padding:24px">
<table role="presentation" width="100%" style="max-width:560px;margin:auto;background:#fff;border-radius:8px;padding:28px">
<tr><td>
<h2 style="margin-top:0;color:#111">{{.Title}}</h2>
<p style="color:#333;line-height:1.5">{{.Body}}</p>
{{if .ActionURL}}<p style="margin:28px 0"><a href="{{.ActionURL}}" style="background:#2563eb;color:#fff;padding:12px 20px;border-radius:6px;text-decoration:none;display:inline-block">{{.ActionText}}</a></p>
<p style="color:#666;font-size:13px">Or paste this link into your browser:<br><span style="word-break:break-all">{{.ActionURL}}</span></p>{{end}}
<p style="color:#888;font-size:12px;margin-top:32px">{{.Footer}}</p>
</td></tr></table></body></html>`))

type templateData struct {
	Title, Body, ActionURL, ActionText, Footer string
}

func render(to, subject string, d templateData) Message {
	var html bytes.Buffer
	_ = layout.Execute(&html, d)
	text := d.Title + "\n\n" + d.Body + "\n\n"
	if d.ActionURL != "" {
		text += d.ActionText + ": " + d.ActionURL + "\n\n"
	}
	text += d.Footer + "\n"
	return Message{To: to, Subject: subject, HTML: html.String(), Text: text}
}

func InvitationEmail(to, tenantName, inviter, link string, expires time.Time) Message {
	return render(to, "You're invited to join "+tenantName, templateData{
		Title:      "Join " + tenantName,
		Body:       fmt.Sprintf("%s has invited you to join %s.", inviter, tenantName),
		ActionURL:  link,
		ActionText: "Accept invitation",
		Footer:     "This invitation expires on " + expires.UTC().Format("02 Jan 2006 15:04 MST") + ". If you were not expecting it, you can ignore this e-mail.",
	})
}

func PasswordResetEmail(to, link string, ttl time.Duration) Message {
	return render(to, "Reset your password", templateData{
		Title:      "Password reset requested",
		Body:       "We received a request to reset the password for your account.",
		ActionURL:  link,
		ActionText: "Choose a new password",
		Footer:     fmt.Sprintf("This link is valid for %d minutes and can be used once. If you did not request it, no action is needed.", int(ttl.Minutes())),
	})
}

func PasswordChangedEmail(to string) Message {
	return render(to, "Your password was changed", templateData{
		Title:  "Password changed",
		Body:   "The password for your account was just changed and all other sessions were signed out.",
		Footer: "If this wasn't you, reset your password immediately and contact your administrator.",
	})
}

func AccountLockedEmail(to string, until time.Time) Message {
	return render(to, "Your account was temporarily locked", templateData{
		Title:  "Too many failed sign-in attempts",
		Body:   "Your account was locked after several failed sign-in attempts. It unlocks automatically at " + until.UTC().Format("15:04 MST") + ".",
		Footer: "If this wasn't you, consider resetting your password.",
	})
}
