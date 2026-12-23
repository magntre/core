package token

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/magntre/core/internal/syntax"
)

const (
	equalsMember = "equals"
	prefixMember = "prefix"
)

type Matcher struct {
	Equals []string `json:"equals,omitzero"`
	Prefix []string `json:"prefix,omitzero"`
}

type Rule map[string]Matcher

type Dimensions map[string][]string

func (c Claims) Permit(object map[string]string) error {
	if c.Only == nil || slices.ContainsFunc(c.Only, func(rule Rule) bool { return rule.passes(object) }) {
		return nil
	}
	refusal := refuseSigned(ReasonRestricted, c)
	refusal.Dimensions = dimensionsOf(c.Only)
	return refusal
}

func (r Rule) passes(object map[string]string) bool {
	for dimension, matcher := range r {
		if !matcher.matches(object[dimension]) {
			return false
		}
	}
	return len(r) > 0
}

func (m Matcher) matches(value string) bool {
	if value == "" {
		return false
	}
	return slices.Contains(m.Equals, value) ||
		slices.ContainsFunc(m.Prefix, func(prefix string) bool { return strings.HasPrefix(value, prefix) })
}

func (m Matcher) check() error {
	if len(m.Equals)+len(m.Prefix) == 0 {
		return errors.New("token: only holds a matcher with no value")
	}
	for _, values := range [][]string{m.Equals, m.Prefix} {
		if values != nil && len(values) == 0 || slices.Contains(values, "") {
			return errors.New("token: only holds an empty list or value")
		}
	}
	return nil
}

func checkRules(rules []Rule) error {
	if rules != nil && len(rules) == 0 {
		return errors.New("token: only lists no rule")
	}
	for _, rule := range rules {
		if len(rule) == 0 {
			return errors.New("token: only holds a rule with no dimension")
		}
		for dimension, matcher := range rule {
			if !syntax.IsIdentity(dimension) {
				return fmt.Errorf("token: a dimension of only must be 1 to %d ASCII characters from 0x21 to 0x7E", syntax.MaxIdentityBytes)
			}
			if err := matcher.check(); err != nil {
				return err
			}
		}
	}
	return nil
}

func ParseRule(object []byte) (Rule, error) {
	var decoded map[string]map[string][]string
	if err := json.Unmarshal(object, &decoded); err != nil {
		return nil, errors.New("token: a rule of only is an object of dimensions, each with lists of values")
	}
	rule := Rule{}
	for dimension, members := range decoded {
		matcher, ok := parseMatcher(members)
		if !ok {
			return nil, errors.New("token: a matcher of only holds equals, prefix or both, each with a value")
		}
		rule[dimension] = matcher
	}
	if err := checkRules([]Rule{rule}); err != nil {
		return nil, err
	}
	return rule, nil
}

func parseRules(value jsontext.Value) ([]Rule, bool) {
	var objects []jsontext.Value
	if value.Kind() != jsontext.KindBeginArray || json.Unmarshal(value, &objects) != nil {
		return nil, false
	}
	rules := make([]Rule, len(objects))
	for i, object := range objects {
		rule, err := ParseRule(object)
		if err != nil {
			return nil, false
		}
		rules[i] = rule
	}
	return rules, true
}

func parseMatcher(members map[string][]string) (Matcher, bool) {
	var matcher Matcher
	for name, values := range members {
		if len(values) == 0 {
			return Matcher{}, false
		}
		switch name {
		case equalsMember:
			matcher.Equals = values
		case prefixMember:
			matcher.Prefix = values
		default:
			return Matcher{}, false
		}
	}
	return matcher, true
}

func dimensionsOf(rules []Rule) []string {
	var names []string
	for _, rule := range rules {
		names = slices.AppendSeq(names, maps.Keys(rule))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (d Dimensions) checked() (Dimensions, error) {
	copied := Dimensions{}
	for name, methods := range d {
		if !syntax.IsIdentity(name) || slices.ContainsFunc(methods, func(method string) bool { return !syntax.IsMethodPath(method) }) {
			return nil, errors.New("token: a dimension must have a name a grant can hold and full gRPC method paths")
		}
		copied[name] = slices.Clone(methods)
	}
	return copied, nil
}

func (d Dimensions) missing(method string, rules []Rule) []string {
	return slices.DeleteFunc(dimensionsOf(rules), func(name string) bool { return slices.Contains(d[name], method) })
}
