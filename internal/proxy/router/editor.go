package router

import "slices"

// RuleEditor 表示可在管理端编辑的规则和兜底目标。
type RuleEditor struct {
	Rules    []EditableRule `json:"rules"`
	Fallback string         `json:"fallback"`
}

// EditableRule 记录一条规则的条件、目标及源行号。
type EditableRule struct {
	Conditions []EditableCondition `json:"conditions"`
	Outbound   string              `json:"outbound"`
	Line       int                 `json:"line"`
}

// EditableCondition 记录一个匹配函数及其参数。
type EditableCondition struct {
	Kind      string     `json:"kind"`
	Arguments []argument `json:"arguments"`
	Negated   bool       `json:"negated,omitempty"`
}

func (editor RuleEditor) clone() RuleEditor {
	editor.Rules = slices.Clone(editor.Rules)
	for i := range editor.Rules {
		rule := &editor.Rules[i]
		rule.Conditions = slices.Clone(rule.Conditions)
		for j := range rule.Conditions {
			condition := &rule.Conditions[j]
			condition.Arguments = slices.Clone(condition.Arguments)
		}
	}
	return editor
}

// PreviewRules 编译规则草稿，并返回可视化编辑器所需的数据。
func (s *Store) PreviewRules(source string) (RuleEditor, error) {
	current := s.current.Load()
	routes, err := New(current.router.outbounds, source)
	if err != nil {
		return RuleEditor{}, err
	}
	return routes.editor, nil
}

// PreviewDNSRules 编译查询规则草稿，并校验它引用的 DNS 池名称。
func (s *Store) PreviewDNSRules(config DNSConfig) (RuleEditor, error) {
	_, editor, err := config.compile(s.dialer)
	return editor, err
}
