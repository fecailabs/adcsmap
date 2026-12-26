package ber

import (
	"fmt"
	"strconv"
	"strings"
)

const maxSubidentifierBytes = 9

func appendSubidentifier(out []byte, v int64) []byte {
	var tmp [10]byte
	n := 0
	tmp[n] = byte(v & 0x7F)
	v >>= 7
	for v > 0 {
		n++
		tmp[n] = byte(v&0x7F) | 0x80
		v >>= 7
	}
	for i := n; i >= 0; i-- {
		out = append(out, tmp[i])
	}
	return out
}

func EncodeOID(dotted string) ([]byte, error) {
	parts := strings.Split(dotted, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("ber: OID %q must contain at least two arcs", dotted)
	}
	nums := make([]int64, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil || v < 0 {
			return nil, fmt.Errorf("ber: invalid OID arc %q", p)
		}
		nums = append(nums, v)
	}
	if nums[0] > 2 || (nums[0] < 2 && nums[1] > 39) {
		return nil, fmt.Errorf("ber: invalid OID prefix %s.%s", parts[0], parts[1])
	}
	var out []byte
	out = appendSubidentifier(out, nums[0]*40+nums[1])
	for _, v := range nums[2:] {
		out = appendSubidentifier(out, v)
	}
	return out, nil
}

func DecodeOID(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("ber: empty OID content")
	}
	var arcs []int64
	value := int64(0)
	pending := 0
	for _, b := range raw {
		value = value<<7 | int64(b&0x7F)
		if b&0x80 == 0 {
			arcs = append(arcs, value)
			value = 0
			pending = 0
			continue
		}
		pending++
		if pending > maxSubidentifierBytes {
			return "", fmt.Errorf("ber: OID subidentifier exceeds %d bytes", maxSubidentifierBytes)
		}
	}
	if pending > 0 {
		return "", fmt.Errorf("ber: truncated OID subidentifier")
	}
	if len(arcs) == 0 {
		return "", fmt.Errorf("ber: OID contains no subidentifiers")
	}
	first, second := int64(2), arcs[0]-80
	if arcs[0] < 40 {
		first, second = 0, arcs[0]
	} else if arcs[0] < 80 {
		first, second = 1, arcs[0]-40
	}
	out := make([]string, 0, len(arcs)+1)
	out = append(out, strconv.FormatInt(first, 10), strconv.FormatInt(second, 10))
	for _, v := range arcs[1:] {
		out = append(out, strconv.FormatInt(v, 10))
	}
	return strings.Join(out, "."), nil
}
