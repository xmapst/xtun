package router

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

type sourcePosition struct {
	line, column int
}

func (pos sourcePosition) errorf(format string, args ...any) error {
	return fmt.Errorf("第 %d 行，第 %d 列: %s", pos.line, pos.column, fmt.Sprintf(format, args...))
}

type argument struct {
	Key   string `json:"key,omitempty"`
	Value string `json:"value"`
}

type routingParser struct {
	source string
	offset int
	line   int
	start  int
}

func (p *routingParser) position() sourcePosition {
	return sourcePosition{line: p.line, column: utf8.RuneCountInString(p.source[p.start:p.offset]) + 1}
}

func (p *routingParser) peek() byte {
	if p.offset < len(p.source) {
		return p.source[p.offset]
	}
	return 0
}

func (p *routingParser) take(value string) bool {
	if strings.HasPrefix(p.source[p.offset:], value) {
		p.offset += len(value)
		return true
	}
	return false
}

func (p *routingParser) whitespace(multiline bool) {
	for p.offset < len(p.source) {
		switch p.peek() {
		case ' ', '\t', '\r':
			p.offset++
		case '#':
			for p.offset < len(p.source) && p.peek() != '\n' {
				p.offset++
			}
		case '\n':
			if !multiline {
				return
			}
			p.offset++
			p.line++
			p.start = p.offset
		default:
			return
		}
	}
}

func (p *routingParser) name() string {
	start := p.offset
	for isNameByte(p.peek()) {
		p.offset++
	}
	return p.source[start:p.offset]
}

func isNameByte(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9' || char == '_' || char == '-'
}

func (p *routingParser) value() (string, error) {
	start := p.offset
	quote := p.peek()
	if quote != '\'' && quote != '"' {
		for {
			switch p.peek() {
			case 0, ' ', '\t', '\r', '\n', ',', ')', '(', '#', '\'', '"':
				if p.offset == start {
					return "", p.position().errorf("缺少条件值")
				}
				return p.source[start:p.offset], nil
			default:
				p.offset++
			}
		}
	}
	p.offset++
	var value strings.Builder
	for p.offset < len(p.source) && p.peek() != '\n' {
		char := p.peek()
		p.offset++
		if char == quote {
			if value.Len() == 0 {
				return "", p.position().errorf("条件值不能为空")
			}
			return value.String(), nil
		}
		if char == '\\' && (p.peek() == quote || p.peek() == '\\') {
			char = p.peek()
			p.offset++
		}
		value.WriteByte(char)
	}
	return "", p.position().errorf("字符串缺少结束引号")
}

func (p *routingParser) arguments(kind string) ([]argument, error) {
	var values []argument
	p.whitespace(true)
	if p.take(")") {
		return nil, nil
	}
	for {
		p.whitespace(true)
		before := p.offset
		key := ""
		if kind == "domain" || kind == "qname" {
			candidate := p.name()
			p.whitespace(false)
			if p.take(":") {
				key = candidate
				p.whitespace(true)
			} else {
				p.offset = before
			}
		}
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		values = append(values, argument{Key: key, Value: value})
		p.whitespace(true)
		if p.take(")") {
			return values, nil
		}
		if !p.take(",") {
			return nil, p.position().errorf("需要逗号或右括号")
		}
	}
}

type syntaxCall struct {
	kind     string
	args     []argument
	text     string
	negated  bool
	position sourcePosition
}

func (p *routingParser) rule(first string, negated bool, start int, position sourcePosition) ([]syntaxCall, string, error) {
	var calls []syntaxCall
	kind := first
	for {
		p.whitespace(false)
		if kind == "" || !p.take("(") {
			return nil, "", position.errorf("需要匹配函数")
		}
		args, err := p.arguments(kind)
		if err != nil {
			return nil, "", err
		}
		calls = append(calls, syntaxCall{kind: kind, args: args, text: p.source[start:p.offset], negated: negated, position: position})
		p.whitespace(true)
		if p.take("->") {
			p.whitespace(true)
			return calls, p.name(), nil
		}
		if !p.take("&&") {
			return nil, "", p.position().errorf("需要 && 或 ->")
		}
		p.whitespace(true)
		start, position = p.offset, p.position()
		negated = p.take("!")
		p.whitespace(false)
		kind = p.name()
	}
}
