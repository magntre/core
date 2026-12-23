package policy

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/magntre/core/token"
)

const maxRestrictionBytes = 512

func Union(rules []token.Rule) ([]token.Rule, string, error) {
	encoded := map[string]token.Rule{}
	for _, rule := range rules {
		key, err := json.Marshal(rule, json.Deterministic(true))
		if err != nil {
			return nil, "", fmt.Errorf("policy: encoding a restriction: %w", err)
		}
		encoded[string(key)] = rule
	}
	keys := slices.Sorted(maps.Keys(encoded))
	var union []token.Rule
	for _, key := range keys {
		union = append(union, encoded[key])
	}
	return union, "[" + strings.Join(keys, ",") + "]", nil
}

func canonical(rule token.Rule) token.Rule {
	sorted := cloneRule(rule)
	for dimension, matcher := range sorted {
		slices.Sort(matcher.Equals)
		slices.Sort(matcher.Prefix)
		sorted[dimension] = token.Matcher{Equals: slices.Compact(matcher.Equals), Prefix: slices.Compact(matcher.Prefix)}
	}
	return sorted
}

func cloneRule(rule token.Rule) token.Rule {
	cloned := maps.Clone(rule)
	for dimension, matcher := range cloned {
		cloned[dimension] = token.Matcher{Equals: slices.Clone(matcher.Equals), Prefix: slices.Clone(matcher.Prefix)}
	}
	return cloned
}

func restrictions(grants []Grant) []token.Rule {
	var rules []token.Rule
	for _, grant := range grants {
		if grant.Only != nil {
			rules = append(rules, grant.Only)
		}
	}
	return rules
}
