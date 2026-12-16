// Package devmgmt logs the platform in to network devices, so that it can
// change the keys they use for it itself (docs/design.md, section 3.3): a
// key is due, the platform accepts a new one beside the old, goes in to
// the device and puts it there, sees the device use it, and only then
// drops the old one. Nobody has to do it by hand.
//
// A session is an interactive one — a terminal, and the device's prompt
// read back — because that is how the devices are configured: each has its
// own syntax for where the key goes, and its own way of answering.
package devmgmt

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Target is a device to log in to.
type Target struct {
	Address        string
	Port           int // SSH; 22 when zero
	User, Password string
	// EnablePassword is the Cisco enable password, when the account does
	// not land in privileged mode.
	EnablePassword string
	// HostKey is the device's SSH host key as accepted on first contact,
	// in the form HostKey() gives it. A device whose key differs from it
	// is refused: the platform is about to write a configuration, and must
	// know whose it is. Empty accepts the key and reports it.
	HostKey string
	// Timeout bounds each wait for the device to answer; 20 s when zero.
	Timeout time.Duration
}

// Errors a caller tells apart.
var (
	// ErrHostKey: the device's SSH host key is not the one accepted before.
	ErrHostKey = errors.New("devmgmt: the device's SSH host key changed")
	// ErrLogin: the account was refused.
	ErrLogin = errors.New("devmgmt: the account was refused")
	// ErrRejected: the device rejected a command it was given.
	ErrRejected = errors.New("devmgmt: the device rejected a command")
	// ErrNoEntry: the device's configuration has no entry for the
	// platform's addresses, so there is nowhere to put the key.
	ErrNoEntry = errors.New("devmgmt: the device has no entry for these addresses")
	// ErrUncommitted: the device has changes waiting to be committed that
	// are not the platform's — someone may be configuring it.
	ErrUncommitted = errors.New("devmgmt: the device has changes that were not committed")
)

// HostKeyMismatch is ErrHostKey with the key the device presented, for
// whoever decides whether to accept it: a device may have been replaced
// or reinstalled — or something may be in between.
type HostKeyMismatch struct{ Key string }

func (HostKeyMismatch) Error() string        { return ErrHostKey.Error() }
func (HostKeyMismatch) Is(target error) bool { return target == ErrHostKey }

// A prompt ends the output: a hostname, with a mode in parentheses on
// Cisco, and ">" or "#"; Huawei's "<name>" and "[name]", with "~" or "*"
// ahead of the name in between a change and its commit. A mode may hold
// letters, digits, hyphens, dots, "@" and spaces ("(config-priv-lvl)").
const promptName = `[\w\-./]{1,64}`

var (
	promptRe   = regexp.MustCompile(`(?:^|[\r\n])(?:<` + promptName + `>|\[[*~]?` + promptName + `(?:-[\w\-./]+)*\]|` + promptName + `(?:\([\w\-./@ =]{0,48}\))?[>#])[ \t\r]*\z`)
	hostnameRe = regexp.MustCompile(`(?:^|[\r\n])(?:<(?P<angle>[^>\r\n]{1,64})>|\[[*~]?(?P<bracket>[^\]\r\n]{1,64})\]|` +
		promptName + `\((?P<mode>[\w\-./@ =]{0,48})\)[>#]|(?P<plain>` + promptName + `)[>#])[ \t\r]*\z`)
	moreRe = regexp.MustCompile(`(?:-{2,}\s*More\s*-{2,}|<---\s*More\s*--->)\s*\z`)
	// yesNoRe: "[Y/N]", "(y/n)", "[yes/no]" — and Huawei's "[Y(yes)/N(no)/C(cancel)]".
	yesNoRe      = regexp.MustCompile(`(?:\[[yY](?:es)?(?:\(yes\))?\s*/\s*[nN](?:o)?(?:\(no\))?(?:\s*/\s*[cC](?:ancel)?(?:\(cancel\))?)?\]|\(y(?:es)?/n(?:o)?\))[:：]?\s*\z`)
	confirmRe    = regexp.MustCompile(`\[confirm\]\s*\z`)
	keyConfirmRe = regexp.MustCompile(`Confirm the key:?[ \t]*\z`)
	passwordRe   = regexp.MustCompile(`(?:[Pp]assword(?: for [^\r\n:]*)?|Password)[:]?[ \t]*\z`)
	deniedRe     = regexp.MustCompile(`Permission denied|Access denied|Authentication failed`)
	changeNowRe  = regexp.MustCompile(`Change now\? \[Y/N\][:]?[ \t]*\z`)
	ansiRe       = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x08")
)

// clean takes what a terminal adds: escape sequences, carriage returns,
// backspaces.
func clean(text string) string {
	return strings.ReplaceAll(ansiRe.ReplaceAllString(text, ""), "\r", "")
}

// lastLine is the last line of text.
func lastLine(text string) string {
	lines := strings.Split(clean(text), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// strictPrompt is the prompt of one device, once its name is known: only
// its prompts count, so output that merely looks like one cannot end a
// command early.
func strictPrompt(text string) *regexp.Regexp {
	m := hostnameRe.FindStringSubmatch(clean(text))
	name := ""
	for _, g := range []string{"angle", "bracket", "plain"} {
		if i := hostnameRe.SubexpIndex(g); i >= 0 && m != nil && m[i] != "" {
			name = m[i]
		}
	}
	if name == "" {
		return promptRe
	}
	q := regexp.QuoteMeta(name)
	return regexp.MustCompile(`(?:^|[\r\n])(?:<` + q + `>|\[[*~]?` + q + `(?:-[\w\-./]+)*\]|` +
		q + `(?:\([\w\-./@ =]{0,48}\))?[>#])[ \t\r]*\z`)
}

// Session is a logged-in device: a terminal, and its prompt.
type Session struct {
	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	timeout time.Duration

	mu    sync.Mutex
	buf   []byte
	wake  chan struct{} // signalled when output arrived
	ended chan struct{} // closed when the device stopped the session
	dead  bool

	prompt  *regexp.Regexp
	last    string // the last prompt seen
	hostKey string // as Target.HostKey wants it
}

// promptGrace is how long a device is given after its prompt to say
// something more. The ASA prints its prompt a second time after every
// command, and loses what is typed in between; so nothing is sent, and no
// command called over, until the device has been quiet this long.
const promptGrace = 250 * time.Millisecond

func (s *Session) waitLimit() time.Duration {
	if s.timeout <= 0 {
		return 20 * time.Second
	}
	return s.timeout
}

func (s *Session) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// wait reads until one of the patterns ends the pending output, and
// returns which, with everything up to and including it. On a timeout what
// arrived is left where it is, for a caller that keeps waiting.
func (s *Session) wait(patterns []*regexp.Regexp, timeout time.Duration) (int, string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		s.mu.Lock()
		for i, re := range patterns {
			if loc := re.FindIndex(s.buf); loc != nil {
				text := clean(string(s.buf[:loc[1]]))
				s.buf = append([]byte(nil), s.buf[loc[1]:]...)
				s.mu.Unlock()
				return i, text, nil
			}
		}
		dead, pending := s.dead, clean(string(s.buf))
		s.mu.Unlock()
		if dead {
			return -1, "", fmt.Errorf("devmgmt: the device ended the session")
		}
		select {
		case <-s.wake:
		case <-s.ended:
			s.mu.Lock()
			s.dead = true
			s.mu.Unlock()
		case <-timer.C:
			return -1, pending, fmt.Errorf("devmgmt: the device did not answer in %s", timeout)
		}
	}
}

func (s *Session) send(line string) error {
	_, err := io.WriteString(s.stdin, line+"\n")
	return err
}

// follow reads what the device sends until it stops: everything arrives
// in the buffer, and every arrival wakes whoever is waiting for it.
func (s *Session) follow(r io.Reader) {
	go func() {
		defer close(s.ended)
		tmp := make([]byte, 4096)
		for {
			n, err := r.Read(tmp)
			if trace != nil {
				trace(tmp[:n])
			}
			s.mu.Lock()
			s.buf = append(s.buf, tmp[:n]...)
			s.mu.Unlock()
			s.signal()
			if err != nil {
				return
			}
		}
	}()
}

// HostKey is the device's SSH host key: its type and the key itself, as
// Target.HostKey takes it. Fingerprint is the same key as a person reads it.
func (s *Session) HostKey() string { return s.hostKey }

// Prompt is the device's last prompt.
func (s *Session) Prompt() string { return s.last }

// answer is what a device's questions get. The zero value declines them
// all: a command is never confirmed that the caller did not ask for — a
// "reload" that loses work is refused, not agreed to.
type answer struct {
	hasConfirm, hasYes, hasKey bool
	confirm, yes, key          string // for "[confirm]", "[Y/N]", and the ASA's "Confirm the key:"
}

// goAhead lets the device go ahead with what it was just told: a save, a
// commit. Enter confirms; Y for yes.
var goAhead = answer{hasConfirm: true, hasYes: true, yes: "Y"}

// forQuestion is what one question gets: the caller's answer, or a refusal
// when the caller has none. A refusal is kept to be reported once the
// device is back at its prompt — it has to be answered before the session
// is in step again.
func forQuestion(asked error, has bool, given, decline, text string) (string, error) {
	if has {
		return given, asked
	}
	if asked == nil {
		asked = fmt.Errorf("%w: %q", ErrAsked, strings.TrimSpace(lastLine(text)))
	}
	return decline, asked
}

// maxQuestions is how often one command may be asked something: a paged
// output asks many a time, but a question answered and asked again means
// the answer did not take.
const maxQuestions = 6

// ErrAsked: the device asked a question the caller had no answer for, and
// it was declined.
var ErrAsked = errors.New("devmgmt: the device asked something unexpected")

// Run sends one command and returns its output — without the echo of the
// command — once the device is back at its prompt and has gone quiet. More
// output is asked for; the device's questions get a.
func (s *Session) Run(cmd string, a answer) (string, error) {
	// Nothing is sent while the device still has something to say.
	if s.pending() {
		s.trail(&strings.Builder{})
	}
	if err := s.send(cmd); err != nil {
		return "", err
	}
	var out strings.Builder
	var asked error
	questions := 0
	for {
		n, text, err := s.wait([]*regexp.Regexp{s.prompt, moreRe, confirmRe, yesNoRe, keyConfirmRe}, s.waitLimit())
		if n >= 2 && questions >= maxQuestions {
			// Asked, answered, and asked again — the answer was not one it
			// took. Said and left, rather than answered forever.
			return unquote(out.String(), cmd), fmt.Errorf("%w: it keeps asking %q", ErrAsked, strings.TrimSpace(lastLine(text)))
		}
		if n == 0 {
			s.last = lastLine(text)
			out.WriteString(body(text))
			s.trail(&out)
			return unquote(out.String(), cmd), errors.Join(err, asked)
		}
		if n == 1 {
			text = moreRe.ReplaceAllString(text, "") // the paging marker is not output
		}
		out.WriteString(text)
		if err != nil {
			return unquote(out.String(), cmd), err
		}
		if n >= 2 {
			questions++
		}
		reply := " " // more output to come
		switch n {
		case 2: // "[confirm]": Enter agrees on Cisco, anything else does not
			reply, asked = forQuestion(asked, a.hasConfirm, a.confirm, "n", text)
		case 3: // "[Y/N]": Huawei asking to commit, to save
			reply, asked = forQuestion(asked, a.hasYes, a.yes, "N", text)
		case 4: // the ASA makes the key be given twice
			reply, asked = forQuestion(asked, a.hasKey, a.key, "", text)
		}
		if err := s.send(reply); err != nil {
			return unquote(out.String(), cmd), err
		}
	}
}

// body is what wait returned up to a prompt, without the prompt.
func body(text string) string {
	if i := strings.LastIndexByte(text, '\n'); i >= 0 {
		return text[:i]
	}
	return ""
}

// pending says whether the device said something that was not read yet.
func (s *Session) pending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buf) > 0
}

// drain drops what was left unread.
func (s *Session) drain() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = nil
}

// trail takes what a device prints after its prompt, and returns once it
// has been quiet for promptGrace. As a rule that is nothing, or the prompt
// again (the ASA's way), and it is dropped; anything else came late and
// belongs to the command — or, when out is not kept, to one that is
// already over. Nothing of it is left unread.
func (s *Session) trail(out *strings.Builder) {
	for range 8 {
		s.mu.Lock()
		before := len(s.buf)
		s.mu.Unlock()
		n, text, err := s.wait([]*regexp.Regexp{s.prompt}, promptGrace)
		if n == 0 {
			if late := body(text); strings.TrimSpace(late) != "" {
				out.WriteString(late) // and after it, the prompt again
			}
			continue
		}
		// Not a prompt yet. Something is still being said: its end is
		// waited for — unless nothing new came, and the device is at rest.
		s.mu.Lock()
		grew := len(s.buf) != before
		s.mu.Unlock()
		if err == nil || !grew {
			break
		}
	}
	s.drain()
}

// unquote takes the output of a command without the echo of the command.
func unquote(text, cmd string) string {
	lines := strings.Split(text, "\n")
	for len(lines) > 0 {
		if strings.TrimSpace(lines[0]) == strings.TrimSpace(cmd) {
			lines = lines[1:]
			continue
		}
		break
	}
	return strings.TrimRight(strings.Join(lines, "\n"), " \t")
}

// Close ends the session.
func (s *Session) Close() {
	if s.client != nil {
		s.client.Close()
	}
	if s.session != nil {
		s.session.Close()
	}
}

// enable asks for privileged mode when the account is not in it: the
// Cisco "enable", with its password.
func (s *Session) enable(password string) error {
	if strings.HasSuffix(s.last, "#") {
		return nil
	}
	if err := s.send("enable"); err != nil {
		return err
	}
	n, text, err := s.wait([]*regexp.Regexp{passwordRe, s.prompt, deniedRe}, s.waitLimit())
	if err != nil {
		return err
	}
	switch n {
	case 0:
		if err := s.send(password); err != nil {
			return err
		}
		n, text, err = s.wait([]*regexp.Regexp{s.prompt, deniedRe}, s.waitLimit())
		if err != nil {
			return err
		}
		if n == 1 {
			return ErrLogin
		}
		s.last = lastLine(text)
	case 1:
		s.last = lastLine(text)
	default:
		return ErrLogin
	}
	s.trail(&strings.Builder{})
	return nil
}
