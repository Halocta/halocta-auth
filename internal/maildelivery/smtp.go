// Package maildelivery submits UTF-8 application notifications over TLS.
package maildelivery

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	From     string `json:"from"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
	TLSMode  string `json:"tls_mode"`
}

func Address(s string) bool {
	a, e := mail.ParseAddress(s)
	return e == nil && a.Address == s && !strings.ContainsAny(s, "\r\n")
}
func (c Config) Validate() error {
	if c.Host == "" || strings.ContainsAny(c.Host, "/ \t\r\n") || c.Port < 1 || c.Port > 65535 || !Address(c.From) || (c.TLSMode != "starttls" && c.TLSMode != "tls") {
		return errors.New("请检查 SMTP 主机、端口、TLS 方式和发件地址")
	}
	return nil
}
func (c Config) Send(to, subject, text string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if !Address(to) || strings.ContainsAny(subject, "\r\n") {
		return errors.New("邮件地址或主题无效")
	}
	dial := net.Dialer{Timeout: 5 * time.Second}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	security := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if c.TLSMode == "tls" {
		conn, err = tls.DialWithDialer(&dial, "tcp", addr, security)
	} else {
		conn, err = dial.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if c.TLSMode == "starttls" {
		if err = client.StartTLS(security); err != nil {
			return err
		}
	}
	if c.User != "" {
		if err = client.Auth(smtp.PlainAuth("", c.User, c.Password, c.Host)); err != nil {
			return err
		}
	}
	if err = client.Mail(c.From); err != nil {
		return err
	}
	if err = client.Rcpt(to); err != nil {
		return err
	}
	body, err := client.Data()
	if err != nil {
		return err
	}
	payload := base64.StdEncoding.EncodeToString([]byte(text))
	if _, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", c.From, to, time.Now().Format(time.RFC1123Z), mime.QEncoding.Encode("UTF-8", subject)); err != nil {
		return err
	}
	for len(payload) > 76 {
		if _, err = fmt.Fprintln(body, payload[:76]); err != nil {
			return err
		}
		payload = payload[76:]
	}
	if _, err = fmt.Fprintln(body, payload); err != nil {
		return err
	}
	return body.Close()
}
