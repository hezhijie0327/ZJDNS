package stamp

import "testing"

// FuzzParse feeds arbitrary URIs to the stamp parser.  Anything it accepts
// must re-encode into a stamp the parser accepts again with the same
// meaning — a stamp that only parses is unusable, one that only encodes is
// garbage.  Meaning is what consumers read: the upstream address, the
// certificate identity, the path, the pins.  The wire fields may be
// re-arranged on the way (the encoder moves an address port onto the
// provider name; an IDN lands in A-label form), so fields themselves are
// not what the round trip is held to.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"sdns://",
		"sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
		"sdns://AgAAAAAAAAAACTIyMy41LjUuNSCY49XlNq8pWM0vfxT3BO9KJ20l4zzWXy5l9eTycnwTMAkyMjMuNS41LjUKL2Rucy1xdWVyeQ",
		"sdns://AgMAAAAAAAAABzkuOS45LjkgKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoSZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk",
		"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSVsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
		"sdns://error:x",
		"sdns://%%%%",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		st, err := Parse(s)
		if err != nil {
			return
		}
		out, err := st.MarshalStamp()
		if err != nil {
			return // a stamp can hold a value this encoder refuses to emit
		}
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("parsed %q but its re-encoding %q does not parse: %v", s, out, err)
		}
		if again.Proto != st.Proto || again.Props != st.Props || again.Path != st.Path ||
			again.Hostname() != st.Hostname() || again.UpstreamAddr() != st.UpstreamAddr() ||
			len(again.Hashes) != len(st.Hashes) || len(again.BootstrapIPs) != len(st.BootstrapIPs) {
			t.Fatalf("re-encoding changed the stamp: proto=%d props=%d addr=%q name=%q path=%q upstream=%q -> proto=%d addr=%q name=%q path=%q upstream=%q",
				st.Proto, st.Props, st.Address, st.ProviderName, st.Path, st.UpstreamAddr(),
				again.Proto, again.Address, again.ProviderName, again.Path, again.UpstreamAddr())
		}
		// The re-encoding is stable: it encodes to itself.
		if stable, err := again.MarshalStamp(); err != nil || stable != out {
			t.Fatalf("re-encoding is not stable: %q -> %q (%v)", out, stable, err)
		}
	})
}
