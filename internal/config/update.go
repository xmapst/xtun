package config

// Update 只携带有改动的分区。提交的分区包含完整配置和编辑时的版本。
type Update struct {
	Settings  *Settings  `json:"settings,omitempty"`
	Outbounds *Outbounds `json:"outbounds,omitempty"`
	Routing   *Routing   `json:"routing,omitempty"`
	DNS       *DNS       `json:"dns,omitempty"`
}

// SectionError 让管理端定位错误所在的配置分区。
type SectionError struct {
	Section string
	Err     error
}

func (e *SectionError) Error() string { return e.Err.Error() }
func (e *SectionError) Unwrap() error { return e.Err }
