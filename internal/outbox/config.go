package outbox

import (
	"errors"

	"backend/internal/platform/config"
)

// SenderFromConfig builds the configured sender. Provider "none" returns
// (nil, nil): no worker runs and rows wait in the outbox.
func SenderFromConfig(c config.MailConfig) (Sender, error) {
	switch c.Provider {
	case "smtp":
		return NewSMTPSender(SMTPConfig{
			Host: c.SMTPHost, Port: c.SMTPPort, Username: c.SMTPUsername, Password: c.SMTPPassword.Reveal(),
			From: c.From, TLS: c.SMTPTLS, Timeout: c.SendTimeout,
		})
	case "file":
		return FileSender{Dir: c.FileDir}, nil
	case "none":
		return nil, nil
	}
	return nil, errors.New("outbox: unknown MAIL_PROVIDER")
}

// WorkerConfigFrom maps process configuration to WorkerConfig.
func WorkerConfigFrom(c *config.Config) WorkerConfig {
	return WorkerConfig{
		BatchSize: c.Outbox.BatchSize, Lease: c.Outbox.Lease, SendTimeout: c.Mail.SendTimeout,
		MaxAttempts: c.Outbox.MaxAttempts, BackoffBase: c.Outbox.BackoffBase, BackoffMax: c.Outbox.BackoffMax,
		PollInterval: c.Outbox.PollInterval, PublicURL: c.Mail.LinkBaseURL,
	}
}
