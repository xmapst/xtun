package monitor

import (
	"bytes"
	"encoding/json/jsontext"
	"log/slog"
	"strconv"
	"sync"
)

// LogBuffer 按写入顺序缓存最近的 JSON 日志，容量用尽后覆盖最早的记录。
type LogBuffer struct {
	mu      sync.Mutex
	cursor  uint64
	records [1024]jsontext.Value
}

// LogPage 包含本次返回的记录、最新游标和因覆盖而丢失的记录数。
type LogPage struct {
	Cursor  uint64           `json:"cursor"`
	Records []jsontext.Value `json:"records"`
	Lost    uint64           `json:"lost"`
}

// Capture 将默认 slog 日志同步写入缓存，返回恢复原日志处理器的函数。
func (b *LogBuffer) Capture() func() {
	previous := slog.Default()
	writer := slog.NewJSONHandler(b, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Value.Kind() == slog.KindUint64 && a.Key == "flow_id" {
				return slog.String(a.Key, strconv.FormatUint(a.Value.Uint64(), 10))
			}
			return a
		},
	})
	slog.SetDefault(slog.New(slog.NewMultiHandler(previous.Handler(), writer)))
	return func() { slog.SetDefault(previous) }
}

// Write 接收一条完整的 JSON 日志，并将超过 16 KiB 的记录替换为提示。
func (b *LogBuffer) Write(data []byte) (int, error) {
	record := bytes.Clone(data)
	if len(record) > 16384 {
		record = []byte(`{"level":"WARN","msg":"oversized log omitted"}`)
	}
	b.mu.Lock()
	b.records[b.cursor%uint64(len(b.records))] = record
	b.cursor++
	b.mu.Unlock()
	return len(data), nil
}

// Since 返回游标之后仍在缓存中的记录。游标超出最新位置时从头读取。
func (b *LogBuffer) Since(cursor uint64) LogPage {
	b.mu.Lock()
	defer b.mu.Unlock()
	if cursor > b.cursor {
		cursor = 0
	}
	page := LogPage{Cursor: b.cursor}
	if b.cursor-cursor > uint64(len(b.records)) {
		page.Lost = b.cursor - cursor - uint64(len(b.records))
		cursor += page.Lost
	}
	page.Records = make([]jsontext.Value, 0, b.cursor-cursor)
	for ; cursor < b.cursor; cursor++ {
		page.Records = append(page.Records, b.records[cursor%uint64(len(b.records))])
	}
	return page
}
