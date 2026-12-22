package dnssec

import "errors"

// maxBERDepth bounds constructed-element nesting before pkcs7.Parse: at
// most this many constructed elements may enclose any value. Real CMS
// structures nest a handful of levels. The value is gmsm's own limit
// (pkcs7 commit af57142, first tagged after v0.45.6) so that the walk
// can simply be deleted once the pin carries the fix.
const maxBERDepth = 64

// errBERDepth rejects a nesting level the parser's recursion must never
// reach.
var errBERDepth = errors.New("CMS BER nesting exceeds depth limit")

// checkBERDepth walks the BER tag/length structure iteratively and rejects
// nesting deeper than maxBERDepth. gmsm's ber2der recurses once per
// constructed element, so an attacker-supplied blob nested a million deep
// is a fatal stack overflow, not a returned error — and the parse runs on
// bytes fetched from data.iana.org before any signature is checked, where
// the ICANN root pin cannot help. Malformed input is left to the parser:
// only the depth verdict is this walk's to make.
//
// The walk mirrors readObject exactly — constructed is bit 6 of the
// identifier octet, a definite element ends when its cursor reaches
// contentEnd, an indefinite one at the end-of-contents octets sitting at
// the cursor — because a parser that reads the structure differently would
// let a deep tree hide behind a shallow one. That includes the cursor
// reset: readObject returns the element's contentEnd, not its cursor, so a
// child that overran its parent's boundary is re-read from that boundary as
// the grandparent's next child.
func checkBERDepth(ber []byte) error {
	type frame struct {
		end        int  // definite: offset just past the content
		indefinite bool // indefinite: ends at the next end-of-contents octets
	}
	var stack []frame
	for pos := 0; pos < len(ber); {
		// Close what ended here, innermost first — the same two exit checks
		// readObject's children loop makes before reading a child.
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.indefinite {
				if pos+2 > len(ber) || ber[pos] != 0 || ber[pos+1] != 0 {
					break
				}
				pos += 2
			} else {
				if pos < top.end {
					break
				}
				pos = top.end
			}
			stack = stack[:len(stack)-1]
		}
		if pos >= len(ber) {
			break
		}
		if len(stack) > maxBERDepth {
			return errBERDepth
		}

		// Identifier octet (high tag number form skips its base-128 tail).
		id := ber[pos]
		pos++
		if pos >= len(ber) {
			return nil
		}
		if id&0x1f == 0x1f {
			for pos < len(ber) && ber[pos] >= 0x80 {
				pos++
			}
			pos++
			if pos > len(ber) {
				return nil
			}
		}

		// Length octets.
		if pos >= len(ber) {
			return nil
		}
		length, indefinite := 0, false
		switch l := ber[pos]; {
		case l > 0x80:
			n := int(l & 0x7f)
			pos++
			if n > 4 || pos+n > len(ber) {
				return nil
			}
			for _, v := range ber[pos : pos+n] {
				length = length<<8 | int(v)
			}
			pos += n
		case l == 0x80:
			indefinite = true
			pos++
		default:
			length = int(l)
			pos++
		}
		if length < 0 || (indefinite && id&0x20 == 0) {
			return nil
		}
		contentEnd := pos + length
		if contentEnd > len(ber) {
			return nil
		}

		if id&0x20 == 0 {
			// Primitive: its content is opaque to the parser.
			pos = contentEnd
			continue
		}
		if indefinite {
			stack = append(stack, frame{indefinite: true})
		} else {
			stack = append(stack, frame{end: contentEnd})
		}
	}
	return nil
}
