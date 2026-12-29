// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/syslog"
	"strings"
	"sync"
)

type eventSyslog interface {
	Debug(string) error
	Info(string) error
	Warning(string) error
	Err(string) error
	Close() error
}

type eventLogger struct {
	mu             sync.Mutex
	diagnostics    bool
	stdout, stderr io.Writer
	syslog         eventSyslog
}

func (l *eventLogger) openSyslog() error {
	w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, "spoofskipper")
	if err == nil {
		l.syslog = w
	}
	return err
}

func eventLevel(event string) string {
	switch event {
	case "probe_sample", "probe_discarded", "passive_confirm_triggered":
		return "debug"
	case "probe_failed", "uplink_down", "control_queue_full", "capture_kernel_pending",
		"saved_capture_format_removed", "saved_egress_incompatible", "egress_restart_required",
		"provider_snapshot_materialization_deferred", "measurement_state_invalid",
		"subscription_unsupported_entries", "subscription_link_warnings", "provider_path_failed":
		return "warn"
	}
	if strings.HasSuffix(event, "_failed") || strings.HasSuffix(event, "_invalid") {
		return "error"
	}
	return "info"
}

func (l *eventLogger) log(event string, fields map[string]any) {
	level := eventLevel(event)
	if level == "debug" && !l.diagnostics {
		return
	}
	entry := make(map[string]any, len(fields)+2)
	for k, v := range fields {
		entry[k] = v
	}
	entry["event"], entry["level"] = event, level
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.syslog != nil {
		var write func(string) error
		switch level {
		case "debug":
			write = l.syslog.Debug
		case "warn":
			write = l.syslog.Warning
		case "error":
			write = l.syslog.Err
		default:
			write = l.syslog.Info
		}
		if write(string(data)) == nil {
			return
		}
	}
	// Retain the event if syslog is temporarily unavailable. Console consumers
	// can use the level field; procd still sees fatal command errors on stderr.
	out := l.stdout
	if level == "warn" || level == "error" {
		out = l.stderr
	}
	_, _ = fmt.Fprintln(out, string(data))
}
