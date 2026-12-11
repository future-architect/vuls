package reporter

import (
	"io"
	"net"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	smtp "github.com/emersion/go-smtp"

	"github.com/future-architect/vuls/config"
)

type testSMTPBackend struct {
	deliveries chan<- testSMTPDelivery
}

func (b testSMTPBackend) NewSession(*smtp.Conn) (smtp.Session, error) {
	return &testSMTPSession{deliveries: b.deliveries}, nil
}

type testSMTPDelivery struct {
	recipients []string
	header     mail.Header
}

type testSMTPSession struct {
	deliveries chan<- testSMTPDelivery
	recipients []string
}

func (s *testSMTPSession) Reset() { s.recipients = nil }

func (s *testSMTPSession) Logout() error { return nil }

func (s *testSMTPSession) Mail(string, *smtp.MailOptions) error { return nil }

func (s *testSMTPSession) Rcpt(address string, _ *smtp.RcptOptions) error {
	if address == "rejected@example.com" {
		return &smtp.SMTPError{Code: 550, Message: "recipient rejected"}
	}
	s.recipients = append(s.recipients, address)
	return nil
}

func (s *testSMTPSession) Data(r io.Reader) error {
	message, err := mail.ReadMessage(r)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, message.Body); err != nil {
		return err
	}
	s.deliveries <- testSMTPDelivery{recipients: s.recipients, header: message.Header}
	return nil
}

func TestEmailSenderSMTPRecipients(t *testing.T) {
	const to = "to@example.com"
	tests := []struct {
		name string
		cc   []string
		want []string
	}{
		{name: "with Cc", cc: []string{"cc1@example.com", "cc2@example.com"}, want: []string{to, "cc1@example.com", "cc2@example.com"}},
		{name: "without Cc", want: []string{to}},
		{name: "Cc rejected", cc: []string{"rejected@example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			deliveries := make(chan testSMTPDelivery, 1)
			server := smtp.NewServer(testSMTPBackend{deliveries: deliveries})
			server.ReadTimeout = 5 * time.Second
			server.WriteTimeout = 5 * time.Second
			t.Cleanup(func() { _ = server.Close() })
			go func() { _ = server.Serve(listener) }()

			host, port, err := net.SplitHostPort(listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			sender := NewEMailSender(config.SMTPConf{
				SMTPAddr: host, SMTPPort: port, TLSMode: "None",
				From: "from@example.com", To: []string{to}, Cc: tt.cc,
			})
			err = sender.Send("subject", "body")
			if tt.want == nil {
				if err == nil || !strings.Contains(err.Error(), "recipient rejected") {
					t.Fatalf("Send() error = %v, want recipient rejection", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-deliveries:
				if !slices.Equal(got.recipients, tt.want) {
					t.Errorf("SMTP envelope recipients = %v, want %v", got.recipients, tt.want)
				}
				if got.header.Get("To") != to || got.header.Get("Cc") != strings.Join(tt.cc, ", ") {
					t.Errorf("unexpected recipient headers: To = %q, Cc = %q", got.header.Get("To"), got.header.Get("Cc"))
				}
			default:
				t.Fatal("SMTP server did not receive the message")
			}
		})
	}
}
