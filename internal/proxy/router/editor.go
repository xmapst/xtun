package router

import (
	"slices"

	"github.com/xmapst/xtun/internal/config"
)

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
	editor.Rules = append([]EditableRule{}, editor.Rules...)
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

// Editors 复制两份可视化规则，调用方可独立修改。
func (r *Router) Editors() (routing, dns RuleEditor) {
	return r.editor.clone(), r.dnsEditor.clone()
}

// PreviewRules 编译草稿，不改变生效中的路由。
func (r *Router) PreviewRules(source string) (RuleEditor, error) {
	routes, err := parseRules(r.outbounds, source)
	if err != nil {
		return RuleEditor{}, err
	}
	return routes.editor, nil
}

// PreviewDNSRules 根据已保存的出站校验查询规则和池引用。
func (r *Router) PreviewDNSRules(cfg config.DNS) (RuleEditor, error) {
	_, editor, err := compileDNS(cfg, r.outbounds)
	return editor, err
}
