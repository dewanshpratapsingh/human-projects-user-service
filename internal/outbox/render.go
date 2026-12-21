package outbox

import (
	"fmt"
	"net/url"
	"strings"

	"backend/internal/mail"
)

// Email is a rendered message ready for a Sender.
type Email struct {
	To      string
	Subject string
	Text    string
}

// Render builds the e-mail for m. Links point at the web application
// (publicURL), which calls the API with the token.
func Render(m mail.Message, publicURL string) (Email, error) {
	base := strings.TrimRight(publicURL, "/")
	link := func(path string) string { return base + path + "?token=" + url.QueryEscape(m.Token) }
	e := Email{To: m.To}
	switch m.Kind {
	case mail.KindVerifyEmail:
		e.Subject = "Confirm your e-mail address"
		e.Text = "Confirm your e-mail address by opening this link:\n\n" + link("/verify-email") +
			"\n\nThe link is valid for 24 hours. If you did not create an account, ignore this e-mail.\n"
	case mail.KindPasswordReset:
		e.Subject = "Reset your password"
		e.Text = "Someone asked to reset the password for this account. To choose a new password, open:\n\n" +
			link("/reset-password") +
			"\n\nThe link is valid for 30 minutes and works once. If it was not you, ignore this e-mail; " +
			"your password has not changed.\n"
	case mail.KindAccountExists:
		e.Subject = "You already have an account"
		e.Text = "Someone tried to create an account with this e-mail address, but you already have one.\n\n" +
			"If it was you, sign in, or reset your password at " + base + "/forgot-password.\n" +
			"If it was not you, you can ignore this e-mail.\n"
	default:
		return Email{}, fmt.Errorf("outbox: unknown message kind %q", m.Kind)
	}
	return e, nil
}
