package sip

import (
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStartLineVersionTokens(t *testing.T) {
	for _, reason := range []string{"SIP", "SIP/2.0", "sipx", "SIP is ready", ""} {
		line := "SiP/2.0 200 " + reason
		m, err := parseLine(line)
		require.NoError(t, err)
		require.IsType(t, &Response{}, m)
		require.Equal(t, line, m.(*Response).StartLine())
	}
	m, err := parseLine("SIPX sip:a@example.org sip/2.0")
	require.NoError(t, err)
	require.IsType(t, &Request{}, m)
	for _, line := range []string{"SIP 200 OK", "SIP/2.00 200 OK", "OPTIONS sip:a@example.org SIP", "OPTIONS sip:a@example.org SIP/2.0x"} {
		_, err := parseLine(line)
		require.Error(t, err)
	}
}

func TestCallIDAndTagGrammar(t *testing.T) {
	p := HeadersParser(DefaultHeadersParser())
	const token = "aB09-.!%*_+`'~"
	const word = token + "()<>:\\\"/[]?{}"
	for _, name := range []string{"Call-ID", "i"} {
		for _, v := range []string{word, word + "@" + word} {
			h, err := p.ParseHeader(nil, []byte(name+": "+v))
			require.NoError(t, err)
			require.Equal(t, v, h[0].Value())
		}
		for _, v := range []string{"", "@a", "b@", "a@b@c", "a b", "a\tb", "a,b", "a;b", "a=b", "a&b", "a|b", "é"} {
			if _, err := p.ParseHeader(nil, []byte(name+": "+v)); err == nil {
				t.Errorf("%s accepted %q", name, v)
			}
		}
	}
	for _, name := range []string{"To", "From", "t", "f"} {
		prefix := name + ": <sip:a@example.org>;x=\";tag=ignored\";TaG"
		_, err := p.ParseHeader(nil, []byte(prefix+" = "+token))
		require.NoError(t, err)
		for _, v := range []string{"", "=", "=\"\"", "=\"token\"", "=a:b", "=[::1]", "=a/b", "=a@b", "=a b"} {
			if _, err := p.ParseHeader(nil, []byte(prefix+v)); err == nil {
				t.Errorf("%s accepted tag%s", name, v)
			}
		}
	}
}

func TestDialogIdentityRequiresValidFields(t *testing.T) {
	r := testCreateNonInvite(t, "OPTIONS", "UDP", "identity")
	r.To().Params.Add("tag", "Ab")
	r.From().Params.Add("tag", "Cd")
	*r.CallID() = "Call@Host"
	key, err := DialogIDFromRequestUAS(r)
	require.NoError(t, err)
	require.Equal(t, DialogIDMake("Call@Host", "Ab", "Cd"), key)
	_, valid := dialogAckKey(r)
	require.True(t, valid)
	for _, fields := range [][3]string{{"call@host", "Ab", "Cd"}, {"Call@Host", "ab", "Cd"}, {"Call@Host", "Ab", "cd"}} {
		require.NotEqual(t, key, DialogIDMake(fields[0], fields[1], fields[2]))
	}
	for _, fields := range [][3]string{{"bad id", "x", "y"}, {"a", "", "y"}, {"a", "x", ""}, {"a", "x/y", "z"}, {"a", "x", "a@b"}} {
		*r.CallID() = CallIDHeader(fields[0])
		r.To().Params.Add("tag", fields[1])
		r.From().Params.Add("tag", fields[2])
		if _, err := DialogIDFromRequestUAC(r); err == nil {
			t.Errorf("accepted dialog %q", fields)
		}
	}
	r.From().Params.AddQuoted("tag", "quoted")
	_, err = DialogIDFromRequestUAS(r)
	require.Error(t, err)
	_, valid = dialogAckKey(r)
	require.False(t, valid)
	r.From().Params = HeaderParams{{K: "tag", V: "one"}, {K: "Tag", V: "two"}}
	_, err = DialogIDFromRequestUAS(r)
	require.Error(t, err)
}

func TestIncompleteBodyNeverPublished(t *testing.T) {
	wire := []byte("SIP/2.0 200 OK\r\nContent-Length: 64000\r\n\r\nx")
	for _, stream := range []bool{false, true} {
		msg, n, err := NewParser().Parse(wire, stream)
		require.ErrorIs(t, err, ErrParseReadBodyIncomplete)
		require.Equal(t, len(wire), n)
		require.Zero(t, len(msg.Body()))
		require.EqualValues(t, 64000, *msg.ContentLength())
	}
}

func TestIncompleteBodyAllocation(t *testing.T) {
	wire := []byte("SIP/2.0 200 OK\r\nContent-Length: 10000000\r\n\r\nshort")
	p := NewParser(WithMaxMessageSize(20_000_000))
	check := func(t *testing.T, want error, parse func() error) {
		t.Helper()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := parse()
		runtime.ReadMemStats(&after)
		require.ErrorIs(t, err, want)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(512<<10))
	}
	t.Run("ParseSIP", func(t *testing.T) {
		check(t, ErrParseReadBodyIncomplete, func() error {
			_, err := p.ParseSIP(wire)
			return err
		})
	})
	t.Run("ParseSIPStream", func(t *testing.T) {
		stream := p.NewSIPStream()
		defer stream.Close()
		check(t, ErrParseSipPartial, func() error {
			return stream.ParseSIPStream(wire, func(Message) { t.Fatal("published incomplete body") })
		})
	})
}

func FuzzStartLineVersion(f *testing.F) {
	for _, s := range []string{"SIP", "SIP/2.0", "", "SIP ready", "OK"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, reason string) {
		if len(reason) > 4096 || strings.ContainsAny(reason, "\x00\r\n") {
			return
		}
		line := "SIP/2.0 200 " + reason
		msg, err := parseLine(line)
		if err != nil || msg.(*Response).StartLine() != line {
			t.Fatalf("status line: %v", err)
		}
		if validToken(reason) {
			line = reason + " sip:a@example.org SIP/2.0"
			msg, err = parseLine(line)
			if err != nil || msg.(*Request).StartLine() != line {
				t.Fatalf("request line: %v", err)
			}
		}
	})
}

func FuzzCallIDTag(f *testing.F) {
	f.Add("x@host", "Ab12")
	f.Add("a@@b", "")
	f.Add("x/y", "a/b")
	const token = "[a-zA-Z0-9.!%*_+`'~-]+"
	const word = "[a-zA-Z0-9.!%*_+`'~()<>:\\\\\"/\\[\\]?{}-]+"
	idRE := regexp.MustCompile("^" + word + "(@" + word + ")?$")
	tagRE := regexp.MustCompile("^" + token + "$")
	f.Fuzz(func(t *testing.T, id, tag string) {
		if len(id)+len(tag) > 2048 {
			return
		}
		var cid CallIDHeader
		err := parseCallIdHeader(id, &cid)
		if (err == nil) != idRE.MatchString(strings.Trim(id, " \t")) {
			t.Fatalf("Call-ID %q: %v", id, err)
		}
		if err != nil {
			return
		}
		r := NewRequest(OPTIONS, Uri{Host: "example.org"})
		r.AppendHeader(&cid)
		r.AppendHeader(&FromHeader{Params: HeaderParams{{K: "tag", V: "from"}}})
		r.AppendHeader(&ToHeader{Params: HeaderParams{{K: "tag", V: tag}}})
		key, err := DialogIDFromRequestUAS(r)
		if (err == nil) != tagRE.MatchString(tag) {
			t.Fatalf("tag %q: %v", tag, err)
		}
		if err == nil && key != DialogIDMake(strings.Trim(id, " \t"), tag, "from") {
			t.Fatal("dialog tuple changed")
		}
	})
}

func FuzzBodyLength(f *testing.F) {
	f.Add(uint16(64000), []byte("x"), true)
	f.Add(uint16(2), []byte("abc"), false)
	f.Add(uint16(0), []byte{}, true)
	p := NewParser()
	f.Fuzz(func(t *testing.T, length uint16, body []byte, stream bool) {
		if len(body) > 8192 {
			return
		}
		head := fmt.Sprintf("SIP/2.0 200 OK\r\nContent-Length: %d\r\n\r\n", length)
		msg, n, err := p.Parse(append([]byte(head), body...), stream)
		size := int(length)
		switch {
		case len(head)+size > p.MaxMessageLength:
			if !errors.Is(err, ErrMessageTooLarge) {
				t.Fatal(err)
			}
		case size > len(body):
			if !errors.Is(err, ErrParseReadBodyIncomplete) || len(msg.Body()) != 0 || n != len(head)+len(body) {
				t.Fatalf("incomplete body: n=%d err=%v", n, err)
			}
		default:
			if err != nil || n != len(head)+size || string(msg.Body()) != string(body[:size]) {
				t.Fatalf("complete body: n=%d err=%v", n, err)
			}
		}
	})
}
