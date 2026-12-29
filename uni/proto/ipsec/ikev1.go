package ipsec

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// IKEv1 (RFC 2409) in the one form that L2TP needs: main mode with a shared key, quick mode for the packets of one port, NAT
// traversal (RFC 3947). Only as the side that begins, but new keys may be asked for by either side.

const (
	modeMain   = 2
	modeInform = 5
	modeQuick  = 32

	p1SA      = 1
	p1KE      = 4
	p1ID      = 5
	p1Hash    = 8
	p1Nonce   = 10
	p1Notify  = 11
	p1Delete  = 12
	p1Vendor  = 13
	p1NATD    = 20
	p1NATOA   = 21
	v1Cipher  = 1 // the flag of a message that is encrypted
	v1InUDP   = 4 // UDP-encapsulated transport mode
	dpdAsk    = 36136
	dpdAnswer = 36137
)

var vendors = []string{"4a131c81070358455c5728f20e95452f", "afcad71368a1f1c96b8696fc77570100"} // NAT traversal, DPD

type phase1 struct {
	key   int
	hash  digest
	group uint16
}

type phase2 struct {
	key   int
	auth  uint16
	check digest
}

var firstPhase = []phase1{{32, sha256_128, groupMODP2048}, {32, sha1_96, groupMODP2048}, {16, sha256_128, groupMODP2048}, {16, sha1_96, groupMODP2048},
	{32, sha256_128, groupP256}, {16, sha256_128, groupP256}}
var secondPhase = []phase2{{32, 5, sha256_128}, {16, 5, sha256_128}, {32, 2, sha1_96}, {16, 2, sha1_96}}

type isakmp struct {
	w      *wire
	psk    []byte
	ci, cr [8]byte
	hash   digest
	d, a   []byte
	block  cipher.Block
	last   []byte // the last block of the first phase
	plain  bool   // still on the port 500
}

func attribute(b []byte, kind, value uint16) []byte {
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, 0x8000|kind), value)
}

func longAttribute(b []byte, kind uint16, value uint32) []byte {
	return binary.BigEndian.AppendUint32(append(binary.BigEndian.AppendUint16(b, kind), 0, 4), value)
}

// offer makes the payload of a proposal of version 1.
func offer(proto byte, spi []byte, id byte, transforms [][]byte) []byte {
	var body []byte
	for i, t := range transforms {
		more := byte(3)
		if i+1 == len(transforms) {
			more = 0
		}
		body = append(body, more, 0)
		body = binary.BigEndian.AppendUint16(body, uint16(8+len(t)))
		body = append(append(body, byte(i+1), id, 0, 0), t...)
	}
	p := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(8+len(spi)+len(body)))
	p = append(append(append(p, 1, proto, byte(len(spi)), byte(len(transforms))), spi...), body...)
	return append([]byte{0, 0, 0, 1, 0, 0, 0, 1}, p...) // IPsec, by who we are
}

type agreed struct {
	spi  []byte
	id   byte
	attr map[uint16]uint32
}

// readOffer gives the transforms of the first proposal.
func readOffer(b []byte) (list []agreed, err error) {
	bad := errors.New("a proposal is damaged")
	if len(b) < 16 {
		return nil, bad
	}
	b = b[8:]
	n, spi := int(binary.BigEndian.Uint16(b[2:])), int(b[6])
	if n > len(b) || n < 8+spi {
		return nil, bad
	}
	number := b[8 : 8+spi]
	for t := b[8+spi : n]; len(t) > 0; {
		if len(t) < 8 {
			return nil, bad
		}
		size := int(binary.BigEndian.Uint16(t[2:]))
		if size < 8 || size > len(t) {
			return nil, bad
		}
		x := agreed{spi: number, id: t[5], attr: map[uint16]uint32{}}
		for a := t[8:size]; len(a) >= 4; {
			kind, v := binary.BigEndian.Uint16(a), binary.BigEndian.Uint16(a[2:])
			if kind&0x8000 != 0 {
				x.attr[kind&0x7fff] = uint32(v)
				a = a[4:]
				continue
			}
			if len(a) < 4+int(v) {
				return nil, bad
			}
			if v == 4 {
				x.attr[kind] = binary.BigEndian.Uint32(a[4:])
			}
			a = a[4+int(v):]
		}
		list, t = append(list, x), t[size:]
	}
	return
}

func (i *isakmp) head(kind, mode, flags byte, id uint32, size int) []byte {
	b := append(append(make([]byte, 0, size), i.ci[:]...), i.cr[:]...)
	b = append(b, kind, 0x10, mode, flags)
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(b, id), uint32(size))
}

func (i *isakmp) tell(b []byte) error {
	if i.plain {
		return i.w.tellPlain(b)
	}
	return i.w.tell(b)
}

func (i *isakmp) clear(list []payload) []byte {
	body := appendPayloads(nil, list)
	return append(i.head(first(list), modeMain, 0, 0, 28+len(body)), body...)
}

// closed makes a message that is encrypted; chain is the block before it, and becomes the last one of this message.
func (i *isakmp) closed(mode byte, id uint32, list []payload, chain *[]byte) []byte {
	body := appendPayloads(nil, list)
	body = append(body, make([]byte, (aes.BlockSize-len(body)%aes.BlockSize)%aes.BlockSize)...)
	cipher.NewCBCEncrypter(i.block, *chain).CryptBlocks(body, body)
	*chain = bytes.Clone(body[len(body)-aes.BlockSize:])
	return append(i.head(first(list), mode, v1Cipher, id, 28+len(body)), body...)
}

type message1 struct {
	mode byte
	id   uint32
	list []payload
	text []byte // the payloads as they were, for the digest
}

// read opens a message; chain gives the block before it, nil: there is no key yet.
func (i *isakmp) read(p []byte, chain func(mode byte, id uint32) *[]byte) (*message1, error) {
	if len(p) < 28 || p[17] != 0x10 || !bytes.Equal(p[:8], i.ci[:]) || i.cr != [8]byte{} && !bytes.Equal(p[8:16], i.cr[:]) {
		return nil, errors.New("not a message of this session")
	}
	n := int(binary.BigEndian.Uint32(p[24:]))
	if n < 28 || n > len(p) {
		return nil, errors.New("a message is cut off")
	}
	m := &message1{mode: p[18], id: binary.BigEndian.Uint32(p[20:])}
	body := bytes.Clone(p[28:n])
	if p[19]&v1Cipher != 0 {
		var before *[]byte
		if chain != nil {
			before = chain(m.mode, m.id)
		}
		if before == nil || i.block == nil || len(body) == 0 || len(body)%aes.BlockSize != 0 {
			return nil, errors.New("a message cannot be opened")
		}
		last := bytes.Clone(body[len(body)-aes.BlockSize:])
		cipher.NewCBCDecrypter(i.block, *before).CryptBlocks(body, body)
		list, err := readPayloads(p[16], body)
		if err != nil {
			return nil, err // another key: nothing has been changed
		}
		*before = last
		m.list, m.text = list, body
		return m, nil
	}
	if i.block != nil && m.mode != modeInform {
		return nil, errors.New("a message without a cipher")
	}
	var err error
	m.list, err = readPayloads(p[16], body)
	return m, err
}

func (m *message1) refusal() error {
	for _, p := range m.list {
		if p.kind == p1Notify && len(p.body) >= 8 {
			switch n := binary.BigEndian.Uint16(p.body[6:]); {
			case n == 14:
				return refused("the server has no cipher that is known here")
			case n == 24 || n == 23 || n == 18:
				return refused("the server does not take the shared key")
			case n < 1<<14:
				return fmt.Errorf("the server refuses: error %d of IKEv1", n)
			}
		}
	}
	return nil
}

// phase1 is main mode: a cipher, the keys, who is who.
func (i *isakmp) phase1(ctx context.Context) error {
	copy(i.ci[:], random(8))
	i.ci[0] |= 1
	i.plain = true
	var transforms [][]byte
	for _, p := range firstPhase {
		hash := uint16(2)
		if p.hash.key == 32 {
			hash = 4
		}
		t := attribute(attribute(attribute(attribute(attribute(nil, 1, 7), 14, uint16(p.key*8)), 2, hash), 4, p.group), 3, 1)
		transforms = append(transforms, longAttribute(attribute(t, 11, 1), 12, 28800))
	}
	sa := offer(1, nil, 1, transforms)
	list := []payload{{p1SA, sa}}
	for _, v := range vendors {
		b, _ := hex.DecodeString(v)
		list = append(list, payload{p1Vendor, b})
	}
	var m *message1
	step := func(send []byte, chain func(byte, uint32) *[]byte, need byte) error {
		return i.w.ask(ctx, func() error { return i.tell(send) }, func(p []byte) (bool, error) {
			before := i.cr
			if i.cr == [8]byte{} && len(p) >= 16 {
				copy(i.cr[:], p[8:16])
			}
			got, err := i.read(p, chain)
			if err != nil {
				i.cr = before
				return false, nil
			}
			if err := got.refusal(); err != nil && find(got.list, need) == nil {
				return false, err
			}
			if got.mode != modeMain || find(got.list, need) == nil {
				i.cr = before
				return false, nil
			}
			m = got
			return true, nil
		})
	}
	if err := step(i.clear(list), nil, p1SA); err != nil {
		return err
	}
	offers, err := readOffer(find(m.list, p1SA))
	if err != nil || len(offers) != 1 {
		return errors.New("the server has chosen no cipher")
	}
	at := offers[0].attr
	var chosen *phase1
	for n := range firstPhase {
		if p := &firstPhase[n]; at[1] == 7 && at[14] == uint32(p.key*8) && at[4] == uint32(p.group) && (at[2] == 4) == (p.hash.key == 32) {
			chosen = p
		}
	}
	if chosen == nil {
		return refused("the server has chosen a cipher that nobody has offered")
	}
	i.hash = chosen.hash
	ex, err := newExchange(chosen.group)
	if err != nil {
		return err
	}
	ni := random(32)
	// digests of the addresses, wrong on purpose: the server then takes us for somebody behind a router, and packets go in UDP
	size := i.hash.key
	if err := step(i.clear([]payload{{p1KE, ex.public}, {p1Nonce, ni}, {p1NATD, random(size)}, {p1NATD, random(size)}}), nil, p1KE); err != nil {
		return err
	}
	theirs, nr := bytes.Clone(find(m.list, p1KE)), bytes.Clone(find(m.list, p1Nonce))
	if find(m.list, p1NATD) == nil {
		return refused("the server does not know NAT traversal")
	}
	secret, err := ex.finish(theirs)
	if err != nil {
		return err
	}
	id := i.hash.mac(i.psk, ni, nr)
	i.d = i.hash.mac(id, secret, i.ci[:], i.cr[:], []byte{0})
	i.a = i.hash.mac(id, i.d, secret, i.ci[:], i.cr[:], []byte{1})
	e := i.hash.mac(id, i.a, secret, i.ci[:], i.cr[:], []byte{2})
	if len(e) < chosen.key {
		var long []byte
		for k := i.hash.mac(e, []byte{0}); len(long) < chosen.key; k = i.hash.mac(e, k) {
			long = append(long, k...)
		}
		e = long
	}
	if i.block, err = aes.NewCipher(e[:chosen.key]); err != nil {
		return err
	}
	i.last = i.hash.sum(ex.public, theirs)[:aes.BlockSize]
	i.plain = false
	me := append([]byte{1, 0, 0, 0}, 10, 0, 0, 2) // an address behind a router: the server knows that it is not the real one
	proof := i.hash.mac(id, ex.public, theirs, i.ci[:], i.cr[:], sa, me)
	send := i.closed(modeMain, 0, []payload{{p1ID, me}, {p1Hash, proof}}, &i.last)
	if err := step(send, func(mode byte, _ uint32) *[]byte {
		if mode != modeMain {
			return nil
		}
		return &i.last
	}, p1Hash); err != nil {
		if errors.Is(err, errSilent) { // that is how many servers say it
			return refused("the server does not answer to the shared key: it is probably wrong")
		}
		return err
	}
	if want := i.hash.mac(id, theirs, ex.public, i.cr[:], i.ci[:], sa, find(m.list, p1ID)); !bytes.Equal(want, find(m.list, p1Hash)) {
		return refused("the server does not know the shared key")
	}
	return nil
}

func (i *isakmp) chain(id uint32) []byte {
	return i.hash.sum(i.last, binary.BigEndian.AppendUint32(nil, id))[:aes.BlockSize]
}

func (i *isakmp) number(id uint32) []byte { return binary.BigEndian.AppendUint32(nil, id) }

func quickOffer(spi uint32) []byte {
	var transforms [][]byte
	for _, p := range secondPhase {
		t := attribute(attribute(attribute(nil, 6, uint16(p.key*8)), 5, p.auth), 4, v1InUDP)
		transforms = append(transforms, longAttribute(attribute(t, 1, 1), 2, 28800))
	}
	return offer(protoESP, binary.BigEndian.AppendUint32(nil, spi), encrCBC, transforms)
}

func quickPick(a agreed) *phase2 {
	for n := range secondPhase {
		if p := &secondPhase[n]; a.id == encrCBC && a.attr[6] == uint32(p.key*8) && a.attr[5] == uint32(p.auth) && (a.attr[4] == v1InUDP || a.attr[4] == 61444) && len(a.spi) == 4 {
			return p
		}
	}
	return nil
}

// material are the keys of one direction.
func (i *isakmp) material(p *phase2, spi, ni, nr []byte) []byte {
	var out, last []byte
	for len(out) < p.key+p.check.key {
		last = i.hash.mac(i.d, last, []byte{protoESP}, spi, ni, nr)
		out = append(out, last...)
	}
	return out[:p.key+p.check.key]
}

func (i *isakmp) child(p *phase2, theirs []byte, ours uint32, ni, nr []byte) error {
	in := binary.BigEndian.AppendUint32(nil, ours)
	keys := append(i.material(p, theirs, ni, nr), i.material(p, in, ni, nr)...) // what goes to them has their number
	k, err := newChild(suite{key: p.key, check: p.check}, keys, true, binary.BigEndian.Uint32(theirs), ours)
	if err == nil {
		i.w.use(k)
	}
	return err
}

// phase2 is quick mode: the keys for the packets of the port of L2TP.
func (i *isakmp) phase2(ctx context.Context, server []byte) error {
	id := binary.BigEndian.Uint32(random(4)) | 1
	chain := i.chain(id)
	ni, spi := random(32), newSPI()
	me := append([]byte{1, nextUDP, 1701 >> 8, 1701 & 0xff}, 10, 0, 0, 2)
	them := append([]byte{1, nextUDP, 1701 >> 8, 1701 & 0xff}, server...)
	list := []payload{{p1SA, quickOffer(spi)}, {p1Nonce, ni}, {p1ID, me}, {p1ID, them},
		{p1NATOA, append([]byte{1, 0, 0, 0}, 10, 0, 0, 2)}, {p1NATOA, append([]byte{1, 0, 0, 0}, server...)}}
	hashed := func(list []payload, before ...[]byte) []payload {
		return append([]payload{{p1Hash, i.hash.mac(i.a, append(append([][]byte{i.number(id)}, before...), appendPayloads(nil, list))...)}}, list...)
	}
	send := i.closed(modeQuick, id, hashed(list), &chain)
	var m *message1
	err := i.w.ask(ctx, func() error { return i.tell(send) }, func(p []byte) (bool, error) {
		var side []byte
		got, err := i.read(p, func(mode byte, n uint32) *[]byte {
			if mode == modeQuick && n == id {
				return &chain
			}
			if mode == modeInform {
				side = i.chain(n)
				return &side
			}
			return nil
		})
		if err != nil {
			return false, nil
		}
		if got.mode == modeInform {
			return false, got.refusal()
		}
		m = got
		return got.mode == modeQuick && got.id == id, nil
	})
	if err != nil {
		return err
	}
	rest, proof := m.after(p1Hash)
	if !bytes.Equal(proof, i.hash.mac(i.a, i.number(id), ni, rest)) {
		return errors.New("the answer of the server is not real")
	}
	offers, err := readOffer(find(m.list, p1SA))
	if err != nil || len(offers) != 1 {
		return errors.New("the server has chosen no cipher for the packets")
	}
	p := quickPick(offers[0])
	if p == nil {
		return refused("the server has chosen a cipher that nobody has offered")
	}
	nr := bytes.Clone(find(m.list, p1Nonce))
	if err := i.tell(i.closed(modeQuick, id, []payload{{p1Hash, i.hash.mac(i.a, []byte{0}, i.number(id), ni, nr)}}, &chain)); err != nil {
		return err
	}
	return i.child(p, bytes.Clone(offers[0].spi), spi, ni, nr)
}

// after gives what follows the digest, without the padding, and the digest.
func (m *message1) after(kind byte) (rest, proof []byte) {
	if len(m.list) == 0 || m.list[0].kind != kind {
		return nil, nil
	}
	size := 0
	for _, p := range m.list {
		size += 4 + len(p.body)
	}
	return m.text[4+len(m.list[0].body) : size], m.list[0].body
}

type quick struct {
	chain  []byte
	ni, nr []byte
	at     time.Time
}

// listen answers what the server begins: it asks whether we are here, wants new keys, ends the session.
func (i *isakmp) listen() {
	going := map[uint32]*quick{}
	for {
		select {
		case <-i.w.done:
			return
		case p := <-i.w.talk:
			if err := i.hear(p, going); err != nil {
				i.w.end(err)
				return
			}
			for id, q := range going {
				if time.Since(q.at) > time.Minute {
					delete(going, id)
				}
			}
		}
	}
}

func (i *isakmp) inform(list []payload) {
	id := binary.BigEndian.Uint32(random(4)) | 1
	chain := i.chain(id)
	list = append([]payload{{p1Hash, i.hash.mac(i.a, i.number(id), appendPayloads(nil, list))}}, list...)
	_ = i.tell(i.closed(modeInform, id, list, &chain))
}

func (i *isakmp) dpd(kind uint16, seq []byte) payload {
	b := []byte{0, 0, 0, 1, 1, 16}
	b = binary.BigEndian.AppendUint16(b, kind)
	return payload{p1Notify, append(append(append(b, i.ci[:]...), i.cr[:]...), seq...)}
}

func (i *isakmp) hear(p []byte, going map[uint32]*quick) error {
	var q *quick
	var side []byte
	m, err := i.read(p, func(mode byte, id uint32) *[]byte {
		if mode == modeQuick {
			if q = going[id]; q == nil {
				q = &quick{chain: i.chain(id), at: time.Now()}
			}
			return &q.chain
		}
		side = i.chain(id)
		return &side
	})
	if err != nil || q == nil && side == nil {
		return nil // nothing without a cipher is believed
	}
	rest, proof := m.after(p1Hash)
	switch m.mode {
	case modeInform:
		if !bytes.Equal(proof, i.hash.mac(i.a, i.number(m.id), rest)) {
			return nil
		}
		i.w.heard.Store(time.Now().UnixNano())
		for _, x := range m.list {
			switch {
			case x.kind == p1Notify && len(x.body) >= 8+16+4 && binary.BigEndian.Uint16(x.body[6:]) == dpdAsk:
				i.inform([]payload{i.dpd(dpdAnswer, x.body[len(x.body)-4:])})
			case x.kind == p1Delete && len(x.body) >= 8 && x.body[4] == protoIKE:
				return errors.New("the server has ended the session")
			case x.kind == p1Delete && len(x.body) >= 12 && x.body[4] == protoESP:
				for b := x.body[8:]; len(b) >= 4; b = b[4:] {
					if c := i.w.current.Load(); c != nil && c.spiOut == binary.BigEndian.Uint32(b) {
						return errors.New("the server has ended the session")
					}
				}
			}
		}
	case modeQuick:
		if q.ni != nil { // the third message, or the first one once more
			if bytes.Equal(proof, i.hash.mac(i.a, []byte{0}, i.number(m.id), q.ni, q.nr)) {
				delete(going, m.id)
			}
			return nil
		}
		if !bytes.Equal(proof, i.hash.mac(i.a, i.number(m.id), rest)) {
			return nil
		}
		offers, err := readOffer(find(m.list, p1SA))
		if err != nil {
			return nil
		}
		for n, o := range offers {
			p := quickPick(o)
			if p == nil {
				continue
			}
			q.ni, q.nr = bytes.Clone(find(m.list, p1Nonce)), random(32)
			spi := newSPI()
			t := attribute(attribute(attribute(nil, 6, uint16(p.key*8)), 5, p.auth), 4, uint16(o.attr[4]))
			t = longAttribute(attribute(t, 1, 1), 2, 28800)
			sa := offer(protoESP, binary.BigEndian.AppendUint32(nil, spi), encrCBC, [][]byte{t})
			sa[8+8+4+4] = byte(n + 1) // the number of the one that is taken
			list := []payload{{p1SA, sa}, {p1Nonce, q.nr}}
			for _, x := range m.list {
				if x.kind == p1ID {
					list = append(list, x)
				}
			}
			list = append([]payload{{p1Hash, i.hash.mac(i.a, i.number(m.id), q.ni, appendPayloads(nil, list))}}, list...)
			_ = i.tell(i.closed(modeQuick, m.id, list, &q.chain))
			going[m.id] = q
			return i.child(p, bytes.Clone(o.spi), spi, q.ni, q.nr)
		}
	}
	return nil
}
