package session

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmapst/xtun/internal/network/icmp"
	"github.com/xmapst/xtun/internal/network/mipstack"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/router"
	"github.com/xmapst/xtun/internal/telemetry/monitor"
)

type echoHandler struct {
	client   icmp.Client
	local    atomic.Pointer[[]netip.Addr]
	requests chan *mipstack.ICMPForwarderResponder
}

func newEchoHandler() echoHandler {
	return echoHandler{requests: make(chan *mipstack.ICMPForwarderResponder, 128)}
}

// SetLocalAddresses 与 TC 使用同一份地址表，本机发出的报文不占用网关这一跳。
func (h *Handler) SetLocalAddresses(addresses []netip.Addr) {
	addrs := slices.Clone(addresses)
	h.echo.local.Store(&addrs)
}

func (h *Handler) hops(src netip.Addr, ttl int) int {
	if local := h.echo.local.Load(); local != nil && slices.Contains(*local, src) {
		return ttl
	}
	return ttl - 1
}

// HandleICMP 在协议栈的同步回调中交接报文，队列饱和时不阻塞 TCP/UDP。
func (h *Handler) HandleICMP(r *mipstack.ICMPForwarderResponder) {
	select {
	case h.echo.requests <- r:
	default:
		_ = r.Drop()
	}
}

func (h *Handler) RunICMP(ctx context.Context) error {
	var wg sync.WaitGroup
	for range 128 {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case r := <-h.echo.requests:
					h.forwardEcho(ctx, r)
				}
			}
		})
	}
	<-ctx.Done()
	h.echo.client.Close()
	wg.Wait()
	return nil
}

func (h *Handler) forwardEcho(ctx context.Context, r *mipstack.ICMPForwarderResponder) {
	defer r.Drop()
	start := time.Now()
	ip, err := mipstack.ParseIPPacket(r.IPPacket())
	if err != nil || !ip.Source.IsGlobalUnicast() || !ip.Destination.IsGlobalUnicast() {
		return
	}
	msg := r.Message()
	meta := inbound.Metadata{Entry: "tun", Protocol: "tun", Source: netip.AddrPortFrom(ip.Source, 0), Destination: ip.Destination.String(), DSCP: uint8(ip.TrafficClass >> 2), HasDSCP: true}
	selected, _ := h.router.SessionRoutes().Plan("icmp", meta)
	h.logRoute(ctx, "icmp", &meta, selected)
	var tracked *monitor.Session
	if h.monitor != nil {
		ctx, tracked = h.monitor.Track(ctx, "icmp", meta, selected.Info, selected.RuleID, selected.Revision)
		tracked.Receive(int64(len(msg.Payload)))
		defer tracked.Finish()
	}
	if selected.Info.Type == outbound.RejectType {
		_ = r.Reject()
		h.auditEvent(meta, "icmp", "", "denied", outbound.ErrRejected.Error(), selected, tracked, start)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ip.HopLimit = h.hops(ip.Source, ip.HopLimit)
	var packet []byte
	var received int
	reason := "time exceeded"
	if ip.HopLimit <= 0 {
		packet, err = icmp.LocalError(ip.Source, ip.Destination, r.IPPacket(), nil, 0, "", h.router.BypassMark())
	} else {
		result := h.exchangeEcho(ctx, ip, msg.Payload, selected)
		selected.Info = result.member
		if tracked != nil {
			tracked.SetRemote(&net.IPAddr{IP: ip.Destination.AsSlice()}, nil, nil, &result.member)
			tracked.Send(int64(result.sent))
		}
		if result.err != nil {
			packet, err = icmp.LocalError(ip.Source, ip.Destination, r.IPPacket(), result.err, 0, result.member.Interface, h.router.BypassMark())
			reason = result.err.Error()
		} else {
			received = 4 + len(result.reply.Message.Body)
			reason = "echo reply"
			if failure, e := result.reply.Message.ICMPError(); e == nil {
				reason = failure.Error()
			}
			packet, err = result.reply.Restore(msg, r.IPPacket())
		}
	}
	if err == nil {
		if received == 0 {
			err = h.echo.client.SendLocal(ctx, h.router.BypassMark(), packet)
		} else {
			err = r.ReplyIPPacket(packet)
		}
	}
	if err != nil {
		if tracked != nil {
			tracked.DialFailed(err)
		}
		h.auditEvent(meta, "icmp", meta.Destination, "denied", err.Error(), selected, tracked, start)
		return
	}
	if tracked != nil {
		header := 20
		if ip.Source.Is6() {
			header = 40
		}
		tracked.Reply(int64(received), int64(len(packet)-header))
	}
	h.auditEvent(meta, "icmp", meta.Destination, "allowed", reason, selected, tracked, start)
}

type echoResult struct {
	member outbound.Info
	reply  icmp.Response
	sent   int
	err    error
}

func (h *Handler) exchangeEcho(ctx context.Context, ip mipstack.IPPacket, payload []byte, selected router.Decision) echoResult {
	send := func(ctx context.Context, m outbound.Info) echoResult {
		reply, n, err := h.echo.client.Echo(ctx, h.router.BypassMark(), m.Interface, ip, payload)
		return echoResult{m, reply, n, err}
	}
	pool, ok := selected.Outbound.(*outbound.Pool)
	if !ok {
		return send(ctx, selected.Info)
	}
	members, parallel := pool.ICMPMembers()
	if len(members) == 0 {
		return echoResult{member: selected.Info, err: outbound.ErrUnsupportedNetwork}
	}
	var result echoResult
	var failures []error
	var total int
	if parallel {
		attempts, stop := context.WithCancel(ctx)
		defer stop()
		done := make(chan echoResult, len(members))
		for _, m := range members {
			go func() { done <- send(attempts, m) }()
		}
		won := false
		for range members {
			attempt := <-done
			total += attempt.sent
			if won {
				continue
			}
			result = attempt
			if result.err == nil {
				won = true
				stop()
				continue
			}
			failures = append(failures, result.err)
		}
		if won {
			result.sent = total
			return result
		}
	} else {
		deadline, _ := ctx.Deadline()
		for i, m := range members {
			attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(members)-i))
			result = send(attempt, m)
			total += result.sent
			result.sent = total
			stop()
			if result.err == nil {
				return result
			}
			failures = append(failures, result.err)
			if ctx.Err() != nil {
				break
			}
		}
	}
	result.sent = total
	result.err = errors.Join(failures...)
	return result
}
