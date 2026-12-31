package monitor

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"log"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// LogBuffer 按写入顺序缓存最近的 JSON 日志，容量用尽后覆盖最早的记录。
type LogBuffer struct {
	session sessionLogs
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

// Capture 在网关启动时安装会话日志策略，根据需要同时写入 WebUI 缓存。
func (b *LogBuffer) Capture(web bool, mode func() string) func() {
	previous := slog.Default()
	// 标准库的初始 slog 处理器通过 log 输出。保留原出口，避免 SetDefault
	// 把它写回会话处理器，导致同一个日志锁被重复获取。
	writer, flags := log.Writer(), log.Flags()
	output := previous.Handler()
	if web {
		output = slog.NewMultiHandler(output, b.jsonHandler())
	}
	b.session.mode = mode
	slog.SetDefault(slog.New(sessionHandler{output, &b.session}))
	log.SetOutput(writer)
	log.SetFlags(flags)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				b.session.flush()
			case <-stop:
				b.session.flush()
				return
			}
		}
	}()
	return func() {
		close(stop)
		<-done
		slog.SetDefault(previous)
	}
}

func (b *LogBuffer) jsonHandler() slog.Handler {
	return slog.NewJSONHandler(b, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Value.Kind() == slog.KindUint64 && a.Key == "flow_id" {
				return slog.String(a.Key, strconv.FormatUint(a.Value.Uint64(), 10))
			}
			return a
		},
	})
}

// 每类事件使用独立额度，连接突增时仍保留失败样本。计数器不随连接数增长。
const sessionSamples = 5
const debugSamples = 30

type sessionLogs struct {
	mode                                     func() string
	routes, allowed, denied, warnings, debug atomic.Int64
}

// AllowRoute 在构造路由日志属性之前检查额度。
func (b *LogBuffer) AllowRoute() bool {
	s := &b.session
	return s.mode == nil || s.mode() == "full" || s.routes.Add(1) <= sessionSamples
}

// AllowAudit 在查询本机网卡、统计流量和格式化审计事件之前检查额度。
func (b *LogBuffer) AllowAudit(allowed bool) bool {
	s := &b.session
	if s.mode == nil || s.mode() != "auto" {
		return true
	}
	if allowed {
		return s.allowed.Add(1) <= sessionSamples
	}
	return s.denied.Add(1) <= sessionSamples
}

func (s *sessionLogs) flush() {
	routes := max(0, s.routes.Swap(0)-sessionSamples)
	allowed := max(0, s.allowed.Swap(0)-sessionSamples)
	denied := max(0, s.denied.Swap(0)-sessionSamples)
	warnings := max(0, s.warnings.Swap(0)-sessionSamples)
	debug := max(0, s.debug.Swap(0)-debugSamples)
	if routes+allowed+denied+warnings+debug == 0 {
		return
	}
	level := slog.LevelInfo
	if warnings > 0 {
		level = slog.LevelWarn
	}
	slog.LogAttrs(context.Background(), level, "session log summary",
		slog.Int64("skipped_routes", routes), slog.Int64("skipped_allowed", allowed),
		slog.Int64("skipped_denied", denied), slog.Int64("skipped_warnings", warnings),
		slog.Int64("skipped_debug", debug))
}

// 仅限制关联了 trace_id 的调试和警告日志。系统事件和错误原样输出。
type sessionHandler struct {
	slog.Handler
	limits *sessionLogs
}

func (h sessionHandler) Handle(ctx context.Context, record slog.Record) error {
	if (record.Level == slog.LevelDebug || record.Level == slog.LevelWarn) && h.limits.mode() != "full" {
		var session bool
		record.Attrs(func(attr slog.Attr) bool {
			session = attr.Key == "trace_id"
			return !session
		})
		if session {
			if record.Level == slog.LevelDebug && h.limits.debug.Add(1) > debugSamples {
				return nil
			}
			if record.Level == slog.LevelWarn && h.limits.warnings.Add(1) > sessionSamples {
				return nil
			}
		}
	}
	return h.Handler.Handle(ctx, record)
}

func (h sessionHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return sessionHandler{h.Handler.WithAttrs(attrs), h.limits}
}

func (h sessionHandler) WithGroup(name string) slog.Handler {
	return sessionHandler{h.Handler.WithGroup(name), h.limits}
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
