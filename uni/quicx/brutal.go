package quicx

// Brutal is the congestion control of Hysteria (MIT, by its authors): it does not slow down on losses but sends more,
// to get the rate the user has set. This is core/internal/congestion/brutal without the debug output.

import (
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/parewes/uniconnect-core/v2/uni/quicx/pacer"
)

const (
	brutalSlots      = 5 // seconds of history
	brutalMinSamples = 50
	brutalMinAckRate = 0.8
	brutalWindow     = 2 // in rate × RTT
)

type brutal struct {
	rtt     congestion.RTTStatsProvider
	rate    congestion.ByteCount
	size    congestion.ByteCount
	pacer   *pacer.Pacer
	ackRate float64
	slots   [brutalSlots]struct {
		second      int64
		acked, lost int
	}
}

var _ congestion.CongestionControlEx = (*brutal)(nil)

func newBrutal(rate uint64) *brutal {
	b := &brutal{rate: congestion.ByteCount(rate), size: congestion.InitialPacketSize, ackRate: 1}
	b.pacer = pacer.NewPacer(func() congestion.ByteCount { return congestion.ByteCount(float64(b.rate) / b.ackRate) })
	return b
}

func (b *brutal) SetRTTStatsProvider(r congestion.RTTStatsProvider) { b.rtt = r }
func (b *brutal) TimeUntilSend(congestion.ByteCount) monotime.Time  { return b.pacer.TimeUntilSend() }
func (b *brutal) HasPacingBudget(now monotime.Time) bool            { return b.pacer.Budget(now) >= b.size }
func (b *brutal) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight <= b.GetCongestionWindow()
}
func (b *brutal) MaybeExitSlowStart()          {}
func (b *brutal) OnRetransmissionTimeout(bool) {}
func (b *brutal) InSlowStart() bool            { return false }
func (b *brutal) InRecovery() bool             { return false }
func (b *brutal) SetMaxDatagramSize(size congestion.ByteCount) {
	b.size = size
	b.pacer.SetMaxDatagramSize(size)
}
func (b *brutal) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (b *brutal) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}

func (b *brutal) OnPacketSent(at monotime.Time, _ congestion.ByteCount, _ congestion.PacketNumber, size congestion.ByteCount, _ bool) {
	b.pacer.SentPacket(at, size)
}

func (b *brutal) GetCongestionWindow() congestion.ByteCount {
	rtt := b.rtt.SmoothedRTT()
	if rtt <= 0 {
		return 10240
	}
	return max(b.size, congestion.ByteCount(float64(b.rate)*rtt.Seconds()*brutalWindow/b.ackRate))
}

func (b *brutal) OnCongestionEventEx(_ congestion.ByteCount, at monotime.Time, acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo) {
	now := int64(time.Duration(at) / time.Second)
	s := &b.slots[now%brutalSlots]
	if s.second != now {
		s.second, s.acked, s.lost = now, 0, 0
	}
	s.acked += len(acked)
	s.lost += len(lost)
	var a, l int
	for _, s := range b.slots {
		if s.second >= now-brutalSlots {
			a += s.acked
			l += s.lost
		}
	}
	b.ackRate = 1
	if a+l >= brutalMinSamples {
		b.ackRate = max(brutalMinAckRate, float64(a)/float64(a+l))
	}
}
