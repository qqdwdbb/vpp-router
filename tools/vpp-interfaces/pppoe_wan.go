package main

import (
	"slices"
	"strings"
)

func pppoeFallback(file *cliFile, name string) bool {
	line := createdBy(file, name)
	return line != nil && line.kind == linePPPoE && natEnabled(file, line.base)
}

// Only these local listeners belong to the WAN being deleted. Arbitrary
// routes and plugin references still block deletion rather than being guessed.
func wanRule(text, name string) bool {
	f := strings.Fields(text)
	for i, word := range f {
		if word != name {
			continue
		}
		if i == 4 && len(f) > 5 && (strings.HasPrefix(text, "ip punt redirect rx ") || strings.HasPrefix(text, "ip6 punt redirect rx ")) {
			return true
		}
		if i > 0 && f[i-1] == "external" && strings.HasPrefix(text, "nat44 ") && strings.Contains(text, " add identity mapping ") {
			return true
		}
	}
	return false
}

func ruleDelete(text string) string {
	if strings.HasPrefix(text, "ip punt redirect rx ") {
		return strings.Replace(text, "ip punt redirect rx ", "ip punt redirect del rx ", 1)
	}
	if strings.HasPrefix(text, "ip6 punt redirect rx ") {
		return strings.Replace(text, "ip6 punt redirect rx ", "ip6 punt redirect del rx ", 1)
	}
	return text + " del"
}

func moveDeletedWANRules(file *cliFile, c *change, from, to string) {
	var candidates []string
	for _, line := range file.lines {
		if wanRule(strings.TrimSpace(line.text), from) {
			candidates = append(candidates, strings.TrimSpace(line.text))
		}
	}
	var steps []step
	for _, text := range candidates {
		words := strings.Fields(text)
		for i, w := range words {
			if w == from {
				words[i] = to
			}
		}
		replacement := strings.Join(words, " ")
		if !slices.ContainsFunc(file.lines, func(l *cliLine) bool { return strings.TrimSpace(l.text) == replacement }) {
			file.insert(len(file.lines), replacement)
			steps = append(steps, step{replacement, ruleDelete(replacement)})
		}
		steps = append(steps, step{ruleDelete(text), text})
		var remove []int
		for i, l := range file.lines {
			if strings.TrimSpace(l.text) == text {
				remove = append(remove, i)
			}
		}
		file.remove(remove...)
	}
	c.steps = append(steps, c.steps...)
}
