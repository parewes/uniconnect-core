package wfp

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Hold is an open session with filters.
type Hold struct {
	once    sync.Once
	session uintptr
}

// Strict closes the ways around a tunnel while the core works: nobody but the core (app) asks DNS anywhere but in the tunnel,
// and if the tunnel has no IPv6, nothing goes out by IPv6 but to the local network. It needs the rights of an administrator.
func Strict(app string, tunnel uint64, six bool) (*Hold, error) {
	return open("UniConnect", "No leaks past the tunnel", strictRules(app, tunnel, six))
}

func open(title, about string, rules []rule) (*Hold, error) {
	name, err := label(title, about)
	if err != nil {
		return nil, err
	}
	opts := wtFwpmSession0{displayData: *name, flags: cFWPM_SESSION_FLAG_DYNAMIC, txnWaitTimeoutInMSec: 5000}
	h := &Hold{}
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &opts, unsafe.Pointer(&h.session)); err != nil {
		return nil, fmt.Errorf("FwpmEngineOpen0: %w", err)
	}
	if err := h.install(rules); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// Close removes all filters at once.
func (h *Hold) Close() {
	h.once.Do(func() { _ = fwpmEngineClose0(h.session) })
}

func label(name, about string) (*wtFwpmDisplayData0, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	a, err := windows.UTF16PtrFromString(about)
	if err != nil {
		return nil, err
	}
	return &wtFwpmDisplayData0{name: n, description: a}, nil
}

// install adds all filters in one transaction: either all of them work or none.
func (h *Hold) install(rules []rule) (err error) {
	if err := fwpmTransactionBegin0(h.session, 0); err != nil {
		return fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	defer func() {
		if err != nil {
			_ = fwpmTransactionAbort0(h.session)
		}
	}()
	layer, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	name, err := label("UniConnect", "")
	if err != nil {
		return err
	}
	if err := fwpmSubLayerAdd0(h.session, &wtFwpmSublayer0{subLayerKey: layer, displayData: *name, weight: ^uint16(0)}, 0); err != nil {
		return fmt.Errorf("FwpmSubLayerAdd0: %w", err)
	}
	for _, r := range rules {
		for _, v6 := range []bool{false, true} {
			if r.only != 0 && (r.only == 6) != v6 {
				continue
			}
			if err := h.add(layer, r, v6); err != nil {
				return fmt.Errorf("%s: %w", r.name, err)
			}
		}
	}
	if err := fwpmTransactionCommit0(h.session); err != nil {
		return fmt.Errorf("FwpmTransactionCommit0: %w", err)
	}
	return nil
}

func (h *Hold) add(layer windows.GUID, r rule, v6 bool) error {
	conds, keep, free, err := conditions(r, v6)
	defer free()
	if err != nil {
		return err
	}
	if len(r.nets) > 0 && len(conds) == 0 {
		return nil // the rule has no addresses of this kind
	}
	name, err := label("UniConnect: "+r.name, "")
	if err != nil {
		return err
	}
	f := &wtFwpmFilter0{displayData: *name, subLayerKey: layer, layerKey: cFWPM_LAYER_ALE_AUTH_CONNECT_V4,
		weight: wtFwpValue0{_type: cFWP_UINT8, value: uintptr(r.weight)}, action: wtFwpmAction0{_type: cFWP_ACTION_PERMIT}}
	if v6 {
		f.layerKey = cFWPM_LAYER_ALE_AUTH_CONNECT_V6
	}
	if r.block {
		f.action._type = cFWP_ACTION_BLOCK
	}
	if len(conds) > 0 {
		f.numFilterConditions, f.filterCondition = uint32(len(conds)), &conds[0]
	}
	var id uint64
	err = fwpmFilterAdd0(h.session, f, 0, &id)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(keep)
	if err != nil {
		return fmt.Errorf("FwpmFilterAdd0: %w", err)
	}
	return nil
}

// imagePath is the path of a program as Windows knows it: without short names (RUNNER~1), links and substituted folders. With
// another spelling of the same path the rule would not match, and the core would be shut out together with all others.
func imagePath(p string) string {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return p
	}
	defer windows.CloseHandle(h)
	b := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &b[0], uint32(len(b)), 0)
	if err != nil || n == 0 || int(n) >= len(b) {
		return p
	}
	full := windows.UTF16ToString(b[:n])
	if unc, ok := strings.CutPrefix(full, `\\?\UNC\`); ok {
		return `\\` + unc
	}
	return strings.TrimPrefix(full, `\\?\`)
}

// conditions of a rule for WFP. Equal fields are "or", different ones are "and". keep holds what the conditions point to with
// a number: the garbage collector does not see such pointers.
func conditions(r rule, v6 bool) (conds []wtFwpmFilterCondition0, keep []any, free func(), err error) {
	free = func() {}
	if r.loopback {
		conds = append(conds, wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_FLAGS, matchType: cFWP_MATCH_FLAGS_ALL_SET,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(cFWP_CONDITION_FLAG_IS_LOOPBACK)}})
	}
	if r.tunnel != 0 {
		id := new(uint64)
		*id = r.tunnel
		keep = append(keep, id)
		conds = append(conds, wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_LOCAL_INTERFACE, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT64, value: uintptr(unsafe.Pointer(id))}})
	}
	if r.app != "" {
		path, err := windows.UTF16PtrFromString(imagePath(r.app))
		if err != nil {
			return nil, nil, free, err
		}
		blob := new(*wtFwpByteBlob)
		if err := fwpmGetAppIdFromFileName0(path, unsafe.Pointer(blob)); err != nil {
			return nil, nil, free, fmt.Errorf("FwpmGetAppIdFromFileName0: %w", err)
		}
		keep, free = append(keep, blob), func() { fwpmFreeMemory0(unsafe.Pointer(blob)) }
		conds = append(conds, wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_ALE_APP_ID, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_BYTE_BLOB_TYPE, value: uintptr(unsafe.Pointer(*blob))}})
	}
	if r.port != 0 {
		conds = append(conds, wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_REMOTE_PORT, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT16, value: uintptr(r.port)}})
		for _, proto := range []wtIPProto{cIPPROTO_UDP, cIPPROTO_TCP} {
			conds = append(conds, wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_PROTOCOL, matchType: cFWP_MATCH_EQUAL,
				conditionValue: wtFwpConditionValue0{_type: cFWP_UINT8, value: uintptr(proto)}})
		}
	}
	for _, n := range r.nets {
		if n.Addr().Is6() != v6 {
			continue
		}
		c := wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: cFWP_MATCH_EQUAL}
		if v6 {
			m := &wtFwpV6AddrAndMask{addr: n.Addr().As16(), prefixLength: uint8(n.Bits())}
			keep = append(keep, m)
			c.conditionValue = wtFwpConditionValue0{_type: cFWP_V6_ADDR_MASK, value: uintptr(unsafe.Pointer(m))}
		} else {
			a := n.Addr().As4()
			m := &wtFwpV4AddrAndMask{addr: binary.BigEndian.Uint32(a[:]), mask: ^uint32(0) << (32 - n.Bits())}
			keep = append(keep, m)
			c.conditionValue = wtFwpConditionValue0{_type: cFWP_V4_ADDR_MASK, value: uintptr(unsafe.Pointer(m))}
		}
		conds = append(conds, c)
	}
	return conds, keep, free, nil
}
