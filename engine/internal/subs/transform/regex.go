// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Regexp is a Python (str, Unicode mode) regular expression translated to RE2.
//
// Patterns are parsed against an explicit subset of Python's syntax, so that
// nothing RE2 reads differently from Python gets through. Matching fails with
// an error for the few tags on which the translation would differ.
type Regexp struct {
	source string
	re     *regexp.Regexp

	boundary bool // uses \b or \B, which are ASCII-only in RE2
	dollar   bool // uses $, which in Python also matches before a final newline
	foldI    bool // ignores case over i, which in Python also matches İ and ı
}

// String returns the Python source of the pattern.
func (r *Regexp) String() string { return r.source }

func (r *Regexp) check(s string) error {
	if r.boundary {
		for _, c := range s {
			if c >= utf8.RuneSelf && (unicode.IsLetter(c) || unicode.IsNumber(c)) {
				return errors.New(`unsupported: \b and \B on a tag with non-ASCII letters or digits`)
			}
		}
	}
	if r.dollar && strings.HasSuffix(s, "\n") {
		return errors.New("unsupported: $ on a tag ending in a newline")
	}
	if r.foldI && strings.ContainsAny(s, "İı") {
		return errors.New("unsupported: ignoring case on a tag with a dotted or dotless I")
	}
	return nil
}

func (r *Regexp) search(s string) (bool, error) {
	if err := r.check(s); err != nil {
		return false, err
	}
	return r.re.MatchString(s), nil
}

// matchNameParts returns the named and numbered groups of the first match, with
// "" for unmatched groups and the whole match as "0".
func matchNameParts(tag string, pattern *Regexp) (map[string]string, error) {
	captures := map[string]string{}
	if pattern == nil {
		return captures, nil
	}
	if err := pattern.check(tag); err != nil {
		return nil, err
	}
	match := pattern.re.FindStringSubmatchIndex(tag)
	if match == nil {
		return captures, nil
	}
	group := func(i int) string {
		if match[2*i] < 0 {
			return ""
		}
		return tag[match[2*i]:match[2*i+1]]
	}
	names := pattern.re.SubexpNames()
	for i := 1; i < len(names); i++ {
		if names[i] != "" {
			captures[names[i]] = group(i)
		}
	}
	for i := 1; i < len(names); i++ {
		captures[strconv.Itoa(i)] = group(i)
	}
	captures["0"] = group(0)
	return captures, nil
}

// Python's \d, \w and \s as RE2 class items, and their complements.
var classEscapes = func() map[byte]string {
	m := map[byte]string{}
	for name, items := range map[byte]string{
		'd': `\p{Nd}`,
		'w': `\p{L}\p{N}_`,
		's': `\x{9}-\x{d}\x{1c}-\x{20}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`,
	} {
		m[name] = items
		// A complement cannot be spliced into a larger class, so spell out its ranges.
		parsed, err := syntax.Parse("[^"+items+"]", syntax.Perl)
		if err != nil || parsed.Op != syntax.OpCharClass {
			panic("transform: bad class")
		}
		var b strings.Builder
		for i := 0; i < len(parsed.Rune); i += 2 {
			fmt.Fprintf(&b, `\x{%x}-\x{%x}`, parsed.Rune[i], parsed.Rune[i+1])
		}
		m[name-'a'+'A'] = b.String()
	}
	return m
}()

var (
	countedRepeat = regexp.MustCompile(`^\{([0-9]*)(,([0-9]*))?\}`)
	globalFlags   = regexp.MustCompile(`^\(\?([ims]+)\)`)
	scopedFlags   = regexp.MustCompile(`^\(\?([ims]*)(-[ims]+)?:`)
	namedGroup    = regexp.MustCompile(`^\(\?P<([A-Za-z_][A-Za-z0-9_]*)>`)
)

func unsupported(what string) error {
	return errors.New("unsupported or invalid regex: " + what)
}

type translator struct {
	in  string
	pos int
	out strings.Builder
	res Regexp
}

// compilePattern translates and compiles a Python regex. Errors do not quote
// the pattern.
func compilePattern(pattern string) (*Regexp, error) {
	t := &translator{in: pattern, res: Regexp{source: pattern}}
	if err := t.translate(); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(t.out.String())
	if err != nil {
		// regexp errors quote the expression; report only the kind.
		var parse *syntax.Error
		if errors.As(err, &parse) {
			return nil, unsupported(string(parse.Code))
		}
		return nil, unsupported("does not compile")
	}
	t.res.re = re
	return &t.res, nil
}

func (t *translator) rest() string { return t.in[t.pos:] }

func (t *translator) next() rune {
	r, size := utf8.DecodeRuneInString(t.rest())
	t.pos += size
	return r
}

func (t *translator) literal(r rune) { fmt.Fprintf(&t.out, `\x{%x}`, r) }

func (t *translator) flags(letters string) {
	if strings.Contains(letters, "i") {
		t.res.foldI = true
	}
}

func (t *translator) translate() error {
	if !utf8.ValidString(t.in) {
		return unsupported("invalid UTF-8")
	}
	if m := globalFlags.FindStringSubmatch(t.in); m != nil {
		t.flags(m[1])
		t.out.WriteString(m[0])
		t.pos = len(m[0])
	}
	repeatable := false // whether a quantifier may follow
	names := map[string]bool{}
	for t.pos < len(t.in) {
		quantifier := ""
		switch c := t.in[t.pos]; c {
		case '*', '+', '?':
			quantifier = string(c)
			t.pos++
		case '{':
			m := countedRepeat.FindStringSubmatch(t.rest())
			if m == nil || (m[1] == "" && m[2] == "") {
				t.literal('{')
				t.pos++
				repeatable = true
				continue
			}
			// RE2 reads a count with a leading zero as literal text, so renumber.
			low, err := repeatCount(m[1])
			if err != nil {
				return err
			}
			quantifier = "{" + low
			if m[2] != "" {
				high := ""
				if m[3] != "" {
					if high, err = repeatCount(m[3]); err != nil {
						return err
					}
				}
				quantifier += "," + high
			}
			quantifier += "}"
			t.pos += len(m[0])
		}
		if quantifier != "" {
			if !repeatable {
				return unsupported("nothing to repeat, multiple or possessive repeat")
			}
			t.out.WriteString(quantifier)
			if strings.HasPrefix(t.rest(), "?") {
				t.out.WriteByte('?')
				t.pos++
			}
			repeatable = false
			continue
		}

		repeatable = true
		switch r := t.next(); r {
		case '.':
			t.out.WriteByte('.')
		case '^', '|':
			t.out.WriteRune(r)
			repeatable = false
		case '$':
			t.res.dollar = true
			t.out.WriteByte('$')
			repeatable = false
		case ')':
			t.out.WriteByte(')')
		case '(':
			repeatable = false
			t.pos--
			if m := namedGroup.FindStringSubmatch(t.rest()); m != nil {
				if names[m[1]] {
					return unsupported("duplicate group name")
				}
				names[m[1]] = true
				t.out.WriteString(m[0])
				t.pos += len(m[0])
			} else if m := scopedFlags.FindStringSubmatch(t.rest()); m != nil && !strings.ContainsAny(strings.TrimPrefix(m[2], "-"), m[1]+"-") {
				t.flags(m[1])
				t.out.WriteString(m[0])
				t.pos += len(m[0])
			} else if strings.HasPrefix(t.rest(), "(?") {
				return unsupported("lookaround, backreference, conditional, atomic group, comment, group name or flags")
			} else {
				t.out.WriteByte('(')
				t.pos++
			}
		case '[':
			if err := t.class(); err != nil {
				return err
			}
		case '\\':
			if t.pos == len(t.in) {
				return unsupported("trailing backslash")
			}
			switch e := t.in[t.pos]; e {
			case 'b', 'B':
				t.res.boundary = true
				t.out.WriteString(`\` + string(e))
				t.pos++
				repeatable = false
			case 'A':
				t.out.WriteString(`\A`)
				t.pos++
				repeatable = false
			case 'Z':
				t.out.WriteString(`\z`)
				t.pos++
				repeatable = false
			case 'd', 'D', 'w', 'W', 's', 'S':
				// Category tests are unaffected by (?i).
				t.out.WriteString("(?-i:[" + classEscapes[e] + "])")
				t.pos++
			default:
				r, err := t.escapedRune()
				if err != nil {
					return err
				}
				t.literal(r)
			}
		default:
			t.literal(r)
		}
	}
	return nil
}

// repeatCount normalises a repeat bound; "" is zero. RE2 stops at 1000.
func repeatCount(digits string) (string, error) {
	if digits == "" {
		return "0", nil
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n > 1000 {
		return "", unsupported("repeat count above 1000")
	}
	return strconv.Itoa(n), nil
}

// escapedRune reads what follows a backslash as a single character.
func (t *translator) escapedRune() (rune, error) {
	r := t.next()
	if r >= utf8.RuneSelf {
		return r, nil
	}
	if i := strings.IndexRune("afnrtv", r); i >= 0 {
		return rune("\a\f\n\r\t\v"[i]), nil
	}
	if digits := map[rune]int{'x': 2, 'u': 4, 'U': 8}[r]; digits > 0 {
		if len(t.rest()) < digits {
			return 0, unsupported("incomplete escape")
		}
		n, err := strconv.ParseUint(t.rest()[:digits], 16, 32)
		if err != nil || !utf8.ValidRune(rune(n)) {
			return 0, unsupported("invalid escape")
		}
		t.pos += digits
		return rune(n), nil
	}
	if r >= '0' && r <= '9' {
		return 0, unsupported("backreference or octal escape")
	}
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
		return 0, unsupported("escape")
	}
	return r, nil
}

// classItem reads one member of a [...] class: a character, or the RE2 items of
// a category escape (set != "").
func (t *translator) classItem() (r rune, set string, err error) {
	if t.pos == len(t.in) {
		return 0, "", unsupported("unterminated class")
	}
	if r = t.next(); r != '\\' {
		return r, "", nil
	}
	if t.pos == len(t.in) {
		return 0, "", unsupported("trailing backslash")
	}
	switch e := t.in[t.pos]; e {
	case 'd', 'D', 'w', 'W', 's', 'S':
		t.pos++
		return 0, classEscapes[e], nil
	case 'b':
		t.pos++
		return '\b', "", nil
	}
	r, err = t.escapedRune()
	return r, "", err
}

// class translates a [...] class; the opening bracket is already consumed.
// Inside it "[" is literal to Python, so [[:alpha:]] is not a POSIX class.
func (t *translator) class() error {
	t.out.WriteByte('[')
	if strings.HasPrefix(t.rest(), "^") {
		t.out.WriteByte('^')
		t.pos++
	}
	write := func(r rune, set string) {
		if set != "" {
			t.out.WriteString(set)
		} else {
			t.literal(r)
		}
	}
	for first := true; ; first = false {
		if !first && strings.HasPrefix(t.rest(), "]") {
			t.pos++
			t.out.WriteByte(']')
			return nil
		}
		low, lowSet, err := t.classItem()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(t.rest(), "-") {
			write(low, lowSet)
			continue
		}
		t.pos++
		if strings.HasPrefix(t.rest(), "]") {
			write(low, lowSet)
			t.literal('-')
			continue
		}
		high, highSet, err := t.classItem()
		if err != nil {
			return err
		}
		if lowSet != "" || highSet != "" || low > high {
			return unsupported("bad character range")
		}
		t.literal(low)
		t.out.WriteByte('-')
		t.literal(high)
	}
}
