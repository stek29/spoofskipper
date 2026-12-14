// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/syslog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventLoggerConsole(t *testing.T) {
	var stdout, stderr bytes.Buffer
	l := &eventLogger{stdout: &stdout, stderr: &stderr}
	for _, event := range []string{"probe_sample", "probe_discarded", "passive_confirm_triggered"} {
		l.log(event, nil)
	}
	if stdout.Len()+stderr.Len() != 0 {
		t.Fatal("routine probe details escaped diagnostics")
	}
	fields := map[string]any{"selector": "test", "level": "wrong"}
	l.log("selector_switched", fields)
	var entry map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if entry["level"] != "info" || entry["event"] != "selector_switched" || fields["level"] != "wrong" || stderr.Len() != 0 {
		t.Fatalf("bad info routing or mutated fields: %v", entry)
	}
	l.log("probe_failed", nil)
	if err := json.Unmarshal(stderr.Bytes(), &entry); err != nil || entry["level"] != "warn" {
		t.Fatalf("probe failure should be a warning: %v, %v", entry, err)
	}
}

func TestEventLoggerSyslogSeverity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	listener, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	w, err := syslog.Dial("unixgram", path, syslog.LOG_DAEMON|syslog.LOG_INFO, "spoofskipper")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var stdout, stderr bytes.Buffer
	l := &eventLogger{syslog: w, diagnostics: true, stdout: &stdout, stderr: &stderr}
	for _, tc := range []struct{ event, level, priority string }{
		{"probe_sample", "debug", "<31>"},
		{"probe_recovered", "info", "<30>"},
		{"selector_switched", "info", "<30>"},
		{"probe_failed", "warn", "<28>"},
		{"uplink_down", "warn", "<28>"},
		{"activation_failed", "error", "<27>"},
		{"config_metadata_invalid", "error", "<27>"},
	} {
		l.log(tc.event, nil)
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [2048]byte
		n, _, err := listener.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		line := string(buf[:n])
		if !strings.HasPrefix(line, tc.priority) || !strings.Contains(line, `"level":"`+tc.level+`"`) || !strings.Contains(line, `"event":"`+tc.event+`"`) {
			t.Fatalf("incorrect syslog priority or JSON: %s", line)
		}
	}
	if stdout.Len()+stderr.Len() != 0 {
		t.Fatal("syslog events were duplicated to console")
	}
}

type unavailableSyslog struct{}

func (unavailableSyslog) Debug(string) error   { return errors.New("unavailable") }
func (unavailableSyslog) Info(string) error    { return errors.New("unavailable") }
func (unavailableSyslog) Warning(string) error { return errors.New("unavailable") }
func (unavailableSyslog) Err(string) error     { return errors.New("unavailable") }
func (unavailableSyslog) Close() error         { return nil }

func TestEventLoggerSyslogFallback(t *testing.T) {
	var stdout, stderr bytes.Buffer
	l := &eventLogger{syslog: unavailableSyslog{}, stdout: &stdout, stderr: &stderr}
	l.log("activation_succeeded", nil)
	l.log("activation_failed", nil)
	if !strings.Contains(stdout.String(), `"level":"info"`) || !strings.Contains(stderr.String(), `"level":"error"`) {
		t.Fatal("events lost when syslog unavailable")
	}
}
