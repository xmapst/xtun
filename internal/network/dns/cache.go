package dns

import (
	"container/list"
	"context"
	"encoding/binary"
	"slices"
	"sync"
	"time"

	wire "github.com/miekg/dns"
)

const cacheByteLimit = 8 << 20

type cacheEntry struct {
	key      string
	data     []byte
	storedAt time.Time
	ttl      uint32
}

type pendingAnswer struct {
	done  chan struct{}
	data  []byte
	retry bool
}

type answerCache struct {
	mu       sync.Mutex
	capacity int
	bytes    int
	queue    list.List // 队首存放最早写入的条目。
	entries  map[string]*list.Element
	pending  map[string]*pendingAnswer
}

// exchange 合并相同缓存键的上游查询。发起查询的一方取消后，仍在等待的调用方可以重新发起查询。
func (c *answerCache) exchange(ctx context.Context, key string, id uint16, resolve func() reply) []byte {
	for ctx.Err() == nil {
		c.mu.Lock()
		if entry := c.entries[key]; entry != nil {
			cached := entry.Value.(cacheEntry)
			elapsed := time.Since(cached.storedAt) / time.Second
			if elapsed < time.Duration(cached.ttl) {
				c.mu.Unlock()
				if data := cached.response(id, uint32(elapsed)); data != nil {
					return data
				}
				return resolve().data
			}
			c.remove(entry)
		}
		if pending := c.pending[key]; pending != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil
			case <-pending.done:
				if pending.retry {
					continue
				}
				return copyWithID(pending.data, id)
			}
		}

		pending := &pendingAnswer{done: make(chan struct{})}
		c.pending[key] = pending
		c.mu.Unlock()
		response := resolve()
		shareable := response.shareable()
		ttl := uint32(0)
		if response.complete() && shareable {
			ttl = response.ttl()
		}
		c.mu.Lock()
		if ttl > 0 {
			c.store(key, response.data, ttl)
		}
		pending.data = response.data
		pending.retry = !shareable || (response.data == nil && ctx.Err() != nil)
		delete(c.pending, key)
		close(pending.done)
		c.mu.Unlock()
		return response.data
	}
	return nil
}

func (c *answerCache) store(key string, data []byte, ttl uint32) {
	size := len(key) + len(data)
	if size > cacheByteLimit {
		return
	}
	for len(c.entries) >= c.capacity || c.bytes+size > cacheByteLimit {
		c.remove(c.queue.Front())
	}
	entry := cacheEntry{key: key, data: slices.Clone(data), storedAt: time.Now(), ttl: ttl}
	c.entries[key] = c.queue.PushBack(entry)
	c.bytes += size
}

func (c *answerCache) remove(element *list.Element) {
	entry := c.queue.Remove(element).(cacheEntry)
	delete(c.entries, entry.key)
	c.bytes -= len(entry.key) + len(entry.data)
}

func (entry cacheEntry) response(id uint16, elapsed uint32) []byte {
	var msg wire.Msg
	if err := msg.Unpack(entry.data); err != nil {
		return nil
	}
	msg.Id = id
	msg.Compress = true
	for i, section := range [][]wire.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, record := range section {
			header := record.Header()
			if header.Rrtype != wire.TypeOPT {
				if soa, ok := record.(*wire.SOA); ok && i == 1 && negativeResponse(&msg) {
					header.Ttl = min(header.Ttl, soa.Minttl)
				}
				header.Ttl -= elapsed
			}
		}
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func newAnswerCache(capacity int) *answerCache {
	return &answerCache{
		capacity: capacity,
		entries:  make(map[string]*list.Element),
		pending:  make(map[string]*pendingAnswer),
	}
}

func cacheableQuery(query *wire.Msg) bool {
	question := query.Question[0]
	if question.Qclass != wire.ClassINET || question.Qtype == wire.TypeAXFR || question.Qtype == wire.TypeIXFR ||
		query.Truncated || len(query.Answer) != 0 || len(query.Ns) != 0 {
		return false
	}
	if len(query.Extra) == 0 {
		return true
	}
	opt, ok := query.Extra[0].(*wire.OPT)
	return len(query.Extra) == 1 && ok && opt.Version() == 0 && len(opt.Option) == 0
}

// shareable 报告同一缓存键的等待者能否共用当前应答。
func (r reply) shareable() bool {
	if r.msg == nil {
		return true
	}
	if signedMessage(r.msg) {
		return false
	}
	if opt := r.msg.IsEdns0(); opt != nil && len(opt.Option) != 0 {
		return false
	}
	return true
}

func copyWithID(data []byte, id uint16) []byte {
	if data == nil {
		return nil
	}
	result := slices.Clone(data)
	binary.BigEndian.PutUint16(result, id)
	return result
}

func negativeResponse(msg *wire.Msg) bool {
	return msg.Rcode == wire.RcodeNameError || (msg.Rcode == wire.RcodeSuccess && len(msg.Answer) == 0)
}

// ttl 返回完整应答的缓存时长，单位为秒。
func (r reply) ttl() uint32 {
	msg := r.msg
	if msg.Rcode != wire.RcodeSuccess && msg.Rcode != wire.RcodeNameError {
		return 0
	}
	ttl := ^uint32(0)
	if negativeResponse(msg) {
		foundSOA := false
		for _, record := range msg.Ns {
			if soa, ok := record.(*wire.SOA); ok {
				foundSOA = true
				ttl = min(ttl, soa.Hdr.Ttl, soa.Minttl)
			}
		}
		if !foundSOA {
			return 0
		}
	}
	for _, section := range [][]wire.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, record := range section {
			if header := record.Header(); header.Rrtype != wire.TypeOPT {
				ttl = min(ttl, header.Ttl)
			}
		}
	}
	return ttl
}
