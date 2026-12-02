// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
)

const (
	checkpointInterval = 30 * time.Second
	maxStateSize       = 8 << 20
	maxStateAge        = 30 * 24 * time.Hour
)

var (
	errStateInvalid = errors.New("invalid measurement state")
	errStateRead    = errors.New("cannot read measurement state")
	errStateWrite   = errors.New("cannot write measurement state")
)

type Interruption struct {
	Test     Test
	Provider string
}

type CheckpointState struct {
	Samples     map[Key]*Sample
	Paths       map[Key]string
	Rotation    map[string]time.Time
	Interrupted []Interruption
}

type Store struct {
	path      string
	nextSave  time.Time
	lastSaved *[sha256.Size]byte
	pending   map[Key]restorable
	rotation  map[string]time.Time
}

type restorable struct {
	path   string
	sample *Sample
}

type stateFile struct {
	Version int      `json:"version"`
	SavedAt *float64 `json:"saved_at"`
	checkpointData
}

type checkpointData struct {
	Samples  []stateEntry        `json:"samples"`
	Rotation map[string]*float64 `json:"rotation"`
}

func (data checkpointData) fingerprint() ([sha256.Size]byte, error) {
	encoded, err := json.Marshal(data)
	if err != nil || len(encoded) > maxStateSize {
		return [sha256.Size]byte{}, errStateWrite
	}
	return sha256.Sum256(encoded), nil
}

type stateEntry struct {
	Tag    string      `json:"tag"`
	Digest string      `json:"digest"`
	Path   string      `json:"path"`
	Sample stateSample `json:"sample"`
}

type stateSample struct {
	Latency     *float64                  `json:"latency"`
	Health      Health                    `json:"health"`
	HealthyAt   *float64                  `json:"healthy_at"`
	ThresholdAt *float64                  `json:"threshold_at"`
	FailedAt    *float64                  `json:"failed_at"`
	ReachableAt *float64                  `json:"reachable_at"`
	Failures    int                       `json:"failures"`
	FailedProbe *measure.Kind             `json:"failed_probe"`
	Confirm     *measure.Kind             `json:"confirm"`
	Successes   [][3]*float64             `json:"successes"`
	Last        map[measure.Kind]*float64 `json:"last"`
	Outcomes    map[measure.Kind]string   `json:"outcomes"`
}

// OpenStore returns an empty usable store even when state cannot be restored.
func OpenStore(path string, now time.Time) (*Store, error) {
	s := &Store{path: path, nextSave: now.Add(checkpointInterval), pending: map[Key]restorable{}, rotation: map[string]time.Time{}}
	if path == "" {
		return s, nil
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, errStateRead
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return s, errStateRead
	}
	data, err := io.ReadAll(io.LimitReader(file, maxStateSize+1))
	if err != nil {
		return s, errStateRead
	}
	var saved stateFile
	if len(data) > maxStateSize || json.Unmarshal(data, &saved) != nil || saved.Version != 1 ||
		saved.SavedAt == nil || !finiteNonnegative(*saved.SavedAt) || *saved.SavedAt > unixSeconds(now) ||
		saved.Samples == nil || saved.Rotation == nil {
		return s, errStateInvalid
	}
	if unixSeconds(now)-*saved.SavedAt > maxStateAge.Seconds() {
		return s, nil
	}
	if fingerprint, err := saved.checkpointData.fingerprint(); err == nil {
		s.lastSaved = &fingerprint
	}
	for _, entry := range saved.Samples {
		key := Key{entry.Tag, entry.Digest}
		if key.Tag == "" || !validDigest(key.Digest) || !validDigest(entry.Path) {
			continue
		}
		if sample := decodeSample(entry.Sample, now); sample != nil {
			s.pending[key] = restorable{entry.Path, sample}
		}
	}
	for provider, at := range saved.Rotation {
		if provider != "" && at != nil && finiteNonnegative(*at) {
			if restored := restoreTime(at, now); !restored.IsZero() {
				s.rotation[provider] = restored
			}
		}
	}
	return s, nil
}

func (s *Store) Restore(key Key, pathDigest string) *Sample {
	if pathDigest == "" {
		return nil
	}
	saved := s.pending[key]
	delete(s.pending, key)
	if saved.path != pathDigest {
		return nil
	}
	return saved.sample
}

// Forget drops restorable samples whose key matches, so a restart cannot
// resurrect invalidated measurements for candidates without a current path.
func (s *Store) Forget(match func(Key) bool) {
	for key := range s.pending {
		if match(key) {
			delete(s.pending, key)
		}
	}
}

func (s *Store) Rotation() map[string]time.Time {
	return maps.Clone(s.rotation)
}

func (s *Store) Checkpoint(now time.Time, state CheckpointState, force bool) error {
	if s.path == "" || !force && now.Before(s.nextSave) {
		return nil
	}
	s.nextSave = now.Add(checkpointInterval)
	var entries = make([]stateEntry, 0, len(state.Samples))
	rotation := maps.Clone(state.Rotation)
	interrupted := make(map[Key][]measure.Kind)
	for _, interruption := range state.Interrupted {
		probe := interruption.Test.Probe
		interrupted[interruption.Test.Key] = append(interrupted[interruption.Test.Key], probe)
		if probe == measure.Throughput {
			delete(rotation, interruption.Provider)
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(state.Samples), compareKeys) {
		path, sample := state.Paths[key], state.Samples[key]
		if path == "" {
			saved := s.pending[key]
			path, sample = saved.path, saved.sample
		}
		if !validDigest(path) || !validDigest(key.Digest) || key.Tag == "" || sample == nil {
			continue
		}
		data := encodeSample(sample)
		for _, kind := range interrupted[key] {
			delete(data.Last, kind)
			if sample.FailedProbe == kind && sample.Failures > 0 && sample.Health != Failed {
				data.Confirm = &kind
			}
		}
		entries = append(entries, stateEntry{key.Tag, key.Digest, path, data})
	}
	rotated := make(map[string]*float64, len(rotation))
	for provider, at := range rotation {
		if !at.IsZero() {
			rotated[provider] = timestamp(at)
		}
	}
	payload := checkpointData{Samples: entries, Rotation: rotated}
	fingerprint, err := payload.fingerprint()
	if err != nil {
		s.lastSaved = nil
		return errStateWrite
	}
	if !force && s.lastSaved != nil && *s.lastSaved == fingerprint {
		return nil
	}
	// A failed write must remain eligible for the next checkpoint, even if a
	// forced checkpoint attempted to save the same payload.
	s.lastSaved = nil
	data, err := json.Marshal(stateFile{Version: 1, SavedAt: timestamp(now), checkpointData: payload})
	if err != nil || len(data) > maxStateSize || writeState(s.path, data) != nil {
		return errStateWrite
	}
	s.lastSaved = &fingerprint
	return nil
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func encodeSample(sample *Sample) stateSample {
	health := sample.Health
	if health == "" {
		health = Unknown
	}
	data := stateSample{
		Latency: sample.Latency, Health: health,
		HealthyAt: timestamp(sample.HealthyAt), ThresholdAt: timestamp(sample.ThresholdAt),
		FailedAt: timestamp(sample.FailedAt), ReachableAt: timestamp(sample.ReachableAt),
		Failures: sample.Failures, FailedProbe: probePointer(sample.FailedProbe), Confirm: probePointer(sample.Confirm),
		Successes: make([][3]*float64, 0, len(sample.Successes)),
		Last:      make(map[measure.Kind]*float64, len(sample.Last)),
		Outcomes:  make(map[measure.Kind]string, len(sample.Outcomes)),
	}
	for _, entry := range sample.Successes {
		rate, latency := entry.Mbps, entry.LatencyMS
		data.Successes = append(data.Successes, [3]*float64{timestamp(entry.At), &rate, &latency})
	}
	for kind, at := range sample.Last {
		data.Last[kind] = timestamp(at)
	}
	for kind, outcome := range sample.Outcomes {
		if outcome := safeOutcome(outcome); outcome != "" {
			data.Outcomes[kind] = outcome
		}
	}
	return data
}

func decodeSample(data stateSample, now time.Time) *Sample {
	if data.Health != Healthy && data.Health != Unknown && data.Health != Failed ||
		data.Failures < 0 || data.Latency != nil && !finiteNonnegative(*data.Latency) ||
		len(data.Successes) > 3 || !validOptionalProbe(data.Confirm) || !validOptionalProbe(data.FailedProbe) {
		return nil
	}
	sample := NewSample()
	sample.Latency, sample.Health, sample.Failures = data.Latency, data.Health, data.Failures
	if data.Confirm != nil {
		sample.Confirm = *data.Confirm
	}
	if data.FailedProbe != nil {
		sample.FailedProbe = *data.FailedProbe
	}
	sample.HealthyAt, sample.ThresholdAt = restoreTime(data.HealthyAt, now), restoreTime(data.ThresholdAt, now)
	sample.FailedAt, sample.ReachableAt = restoreTime(data.FailedAt, now), restoreTime(data.ReachableAt, now)
	for _, entry := range data.Successes {
		if entry[0] == nil || entry[1] == nil || entry[2] == nil ||
			!finiteNonnegative(*entry[0]) || !finiteNonnegative(*entry[1]) || !finiteNonnegative(*entry[2]) {
			return nil
		}
		if at := restoreTime(entry[0], now); !at.IsZero() {
			sample.Successes = append(sample.Successes, ThroughputSample{at, *entry[1], *entry[2]})
		}
	}
	for kind, value := range data.Last {
		if !validProbe(kind) {
			return nil
		}
		if at := restoreTime(value, now); !at.IsZero() {
			sample.Last[kind] = at
		}
	}
	for kind, outcome := range data.Outcomes {
		if !validProbe(kind) {
			return nil
		}
		if outcome := safeOutcome(outcome); outcome != "" {
			sample.Outcomes[kind] = outcome
		}
	}
	if sample.Health == Healthy && sample.HealthyAt.IsZero() || sample.Health == Failed && sample.FailedAt.IsZero() {
		return nil
	}
	return sample
}

func unixSeconds(at time.Time) float64 {
	return float64(at.Unix()) + float64(at.Nanosecond())/1e9
}

func timestamp(at time.Time) *float64 {
	if at.IsZero() {
		return nil
	}
	seconds := unixSeconds(at)
	return &seconds
}

func restoreTime(at *float64, now time.Time) time.Time {
	if at == nil || !finiteNonnegative(*at) {
		return time.Time{}
	}
	age := max(0, unixSeconds(now)-*at)
	if age > maxStateAge.Seconds() {
		return time.Time{}
	}
	return now.Add(-time.Duration(age * float64(time.Second)))
}

func probePointer(kind measure.Kind) *measure.Kind {
	if kind == "" {
		return nil
	}
	return &kind
}

func validOptionalProbe(kind *measure.Kind) bool {
	return kind == nil || validProbe(*kind)
}

func validProbe(kind measure.Kind) bool {
	return kind == measure.Gate || kind == measure.Throttle || kind == measure.Throughput
}

func safeOutcome(outcome string) string {
	const fallback = " (fallback endpoint, not scored)"
	if strings.HasPrefix(outcome, "failed (") {
		return "failed"
	}
	base := strings.TrimSuffix(outcome, fallback)
	switch base {
	case "failed", "ok", "too slow, below threshold", "passed", "no rate: too slow to measure":
		return outcome
	}
	if number, ok := strings.CutSuffix(base, " Mbps"); ok && len(number) < 20 &&
		strings.IndexFunc(number, func(r rune) bool { return (r < '0' || r > '9') && r != '.' }) < 0 {
		rate, err := strconv.ParseFloat(number, 64)
		if err == nil && finiteNonnegative(rate) {
			return outcome
		}
	}
	return ""
}

func writeState(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".measurements-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
