package devmgmt

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// fakeDevice stands at the other end of a session: it keeps every line the
// platform types, and says what each test scripts.
type fakeDevice struct {
	typed chan string    // each line the platform sent, without its newline
	from  *io.PipeWriter // what the device writes to the platform
}

// newFake makes a session with a device of that prompt, at its prompt.
func newFake(t *testing.T, prompt string) (*fakeDevice, *Session) {
	t.Helper()
	platformReads, deviceWrites := io.Pipe() // the device writes, the platform reads
	deviceReads, platformWrites := io.Pipe() // the platform writes, the device reads
	s := &Session{
		stdin: platformWrites, timeout: 2 * time.Second, hostKey: "ssh-rsa AAAA",
		wake: make(chan struct{}, 1), ended: make(chan struct{}), prompt: strictPrompt(prompt), last: prompt,
	}
	s.follow(platformReads)
	d := &fakeDevice{typed: make(chan string, 64), from: deviceWrites}
	go func() {
		buf := make([]byte, 0, 256)
		tmp := make([]byte, 256)
		for {
			n, err := deviceReads.Read(tmp)
			buf = append(buf, tmp[:n]...)
			for i := bytes.IndexByte(buf, '\n'); i >= 0; i = bytes.IndexByte(buf, '\n') {
				d.typed <- string(buf[:i])
				buf = buf[i+1:]
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		platformWrites.Close()
		deviceWrites.Close()
		deviceReads.Close()
		platformReads.Close()
	})
	return d, s
}

// say is the device writing something to the platform.
func (d *fakeDevice) say(text string) { _, _ = io.WriteString(d.from, text) }

// typedNext is the next line the platform sent.
func (d *fakeDevice) typedNext(t *testing.T) string {
	t.Helper()
	var line string
	select {
	case line = <-d.typed:
	case <-time.After(2 * time.Second):
		t.Error("the platform typed nothing")
	}
	return line
}

// ask answers each line the platform types with the same question, and
// returns how often it did.
func (d *fakeDevice) ask(question string) func() int {
	n := 0
	go func() {
		for range d.typed {
			n++
			d.say(question)
		}
	}()
	return func() int { return n }
}

func TestRunReadsTheOutputWithoutTheEcho(t *testing.T) {
	d, s := newFake(t, "Switch#")
	go func() {
		d.typedNext(t)
		d.say("show clock\r\n00:00:01.000 UTC Mon Nov 25 2026\r\nSwitch#")
	}()
	out, err := s.Run("show clock", answer{})
	if err != nil || out != "00:00:01.000 UTC Mon Nov 25 2026" {
		t.Errorf("Run = %q, %v", out, err)
	}
	// Said in pieces, the output is still whole: the device's hand is
	// not read as the end of it.
	go func() {
		d.typedNext(t)
		d.say("show clock\r")
		d.say("\n00:00:0")
		time.Sleep(10 * time.Millisecond)
		d.say("2.000 UTC\r\nSwitch#")
	}()
	if out, err := s.Run("show clock", answer{}); err != nil || out != "00:00:02.000 UTC" {
		t.Errorf("in pieces = %q, %v", out, err)
	}
	if s.Prompt() != "Switch#" {
		t.Errorf("last prompt = %q", s.Prompt())
	}
}

// TestSecondPromptIsNotTheNextAnswer: the ASA prints its prompt once more
// after every command. That one is not taken for the end of the command
// that follows, whose output would be lost to the one after.
func TestSecondPromptIsNotTheNextAnswer(t *testing.T) {
	d, s := newFake(t, "ciscoasa# ")
	go func() {
		d.typedNext(t) // terminal pager 0
		d.say("terminal pager 0\r\n\rciscoasa# ")
		time.Sleep(50 * time.Millisecond)
		d.say("\r\n\rciscoasa# ")
		d.typedNext(t) // show running-config
		d.say("aaa-server HALOCTA (inside) host 198.51.100.7\r\nciscoasa# ")
	}()
	if out, err := s.Run("terminal pager 0", answer{}); err != nil || out != "" {
		t.Fatalf("first = %q, %v", out, err)
	}
	if out, err := s.Run("show running-config", answer{}); err != nil ||
		out != "aaa-server HALOCTA (inside) host 198.51.100.7" || s.Prompt() != "ciscoasa#" {
		t.Errorf("the next command = %q, %v; prompt %q", out, err, s.Prompt())
	}
}

// TestAnswers: a question gets only the answer the caller has for it, and
// each kind gets its own — Enter for Cisco's "[confirm]", "Y" for Huawei's
// "[Y/N]" (not Enter: the device asks again, forever, and says so), the
// key again for the ASA's "Confirm the key:". A caller with no answer
// declines, and that is an error.
func TestAnswers(t *testing.T) {
	cases := []struct {
		name     string
		question string
		a        answer
		want     string // what the device must be typed
		declined bool
	}{
		{"Cisco's confirm, agreed", "Copy complete? [confirm]", goAhead, "", false},
		{"Cisco's confirm, no answer", "Copy complete? [confirm]", answer{}, "n", true},
		{"Huawei's yes/no, agreed", "Are you sure to continue?[Y/N]:", goAhead, "Y", false},
		{"Huawei's yes/no, declined", "Are you sure to continue?[Y/N]:", answer{}, "N", true},
		{"Huawei's three-way question, agreed", "Are you sure to commit them before exiting? [Y(yes)/N(no)/C(cancel)]:", goAhead, "Y", false},
		{"Huawei's three-way question, declined", "… [Y(yes)/N(no)/C(cancel)]:", answer{}, "N", true},
		{"the ASA's key, again", "Confirm the key:", keyAgain("k3y"), "k3y", false},
		{"the ASA's key, no answer", "Confirm the key:", answer{}, "", true},
		{"Nexus's confirm, agreed", "Overwrite the startup configuration? [confirm]", goAhead, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, s := newFake(t, "dev#")
			prompt := "\r\ndev#"
			go func() {
				d.typedNext(t) // the command
				d.say(tc.question)
				if got := d.typedNext(t); got != tc.want {
					t.Errorf("the device was typed %q, want %q", got, tc.want)
				}
				d.say("\r\n" + strings.TrimSpace(prompt))
			}()
			_, err := s.Run("write memory", tc.a)
			if tc.declined != (err != nil && errors.Is(err, ErrAsked)) {
				t.Errorf("err = %v, declined = %v", err, tc.declined)
			}
		})
	}
}

// TestADeviceThatKeepsAskingIsLeft: an answer the device does not take has
// it ask again. The command is given up on after a few, not answered
// forever — which is what happened on a real device once.
func TestADeviceThatKeepsAskingIsLeft(t *testing.T) {
	d, s := newFake(t, "dev#")
	asked := d.ask("Continue? [Y/N]:")
	_, err := s.Run("save", answer{hasYes: true})
	if err == nil || !errors.Is(err, ErrAsked) || !strings.Contains(err.Error(), "keeps asking") {
		t.Fatalf("err = %v, want a device that keeps asking", err)
	}
	time.Sleep(20 * time.Millisecond)
	if n := asked(); n != maxQuestions+1 { // the command, and six answers
		t.Errorf("typed at %d times, want the command and %d answers", n, maxQuestions)
	}
}

// TestPagingIsNotAQuestion: a long output paged over many screens is asked
// for many a time, and none of it is a question.
func TestPagingIsNotAQuestion(t *testing.T) {
	d, s := newFake(t, "Switch#")
	go func() {
		d.typedNext(t) // show version
		for range 12 {
			d.say("line\r\n --More-- ")
			d.typedNext(t)
		}
		d.say("last line\r\nSwitch#")
	}()
	out, err := s.Run("show version", answer{})
	if err != nil || strings.Count(out, "line") != 13 || strings.Contains(out, "More") {
		t.Errorf("Run = %q, %v", out, err)
	}
}

// TestSilentDevice: a device that says nothing is given up on in time.
func TestSilentDevice(t *testing.T) {
	d, s := newFake(t, "dev#")
	s.timeout = 100 * time.Millisecond
	go func() { d.typedNext(t) }()
	if _, err := s.Run("show clock", answer{}); err == nil || !strings.Contains(err.Error(), "did not answer in 100ms") {
		t.Errorf("err = %v, want a timeout", err)
	}
}
