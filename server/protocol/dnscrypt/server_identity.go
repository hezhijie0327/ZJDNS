// DNSCrypt server signing identity: the Ed25519 pair validation and the
// certificate-window restore/mint — the construction-time crypto setup
// New() delegates to, kept out of the lifecycle file.

package dnscrypt

import (
	"bytes"
	"errors"
	"fmt"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/statestore"

	dnscryptcrypto "zjdns/internal/dnscryptcrypto"

	"github.com/cloudflare/circl/sign/ed25519"
	dnscert "zjdns/dnscert"
)

// newSigningIdentity validates the configured Ed25519 pair and derives the
// resolver config from it.  Explicit keys are required — like TLS requires a
// certificate: the identity is pinned in config so the sdns:// stamp stays
// valid across restarts.  A mismatched pair would sign certificates no
// client can verify — every query would fail with "no valid dnscrypt
// certificate", far from the config that caused it.
func newSigningIdentity(certificateCfg *config.DNSCryptCertificate, providerName string) (ed25519.PrivateKey, dnscert.ResolverConfig, error) {
	if certificateCfg.PublicKey == "" || certificateCfg.PrivateKey == "" {
		return nil, dnscert.ResolverConfig{}, errors.New("certificate.dnscrypt.public_key and private_key are required — generate them with `zjdns --generate dnscrypt`")
	}
	skBytes, err := dnscryptcrypto.HexDecodeKey(certificateCfg.PrivateKey)
	if err != nil {
		return nil, dnscert.ResolverConfig{}, fmt.Errorf("decoding ed25519 private key: %w", err)
	}
	// Ed25519 private keys carry their public half in the last 32 bytes,
	// so the match check is a plain comparison.
	if len(skBytes) != ed25519.PrivateKeySize {
		return nil, dnscert.ResolverConfig{}, fmt.Errorf("ed25519 private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(skBytes))
	}
	signingSK := ed25519.PrivateKey(skBytes)
	signingPK, ok := signingSK.Public().(ed25519.PublicKey)
	if !ok {
		return nil, dnscert.ResolverConfig{}, errors.New("signing key is not Ed25519")
	}
	cfgPK, pErr := dnscryptcrypto.HexDecodeKey(certificateCfg.PublicKey)
	if pErr != nil {
		return nil, dnscert.ResolverConfig{}, fmt.Errorf("decoding ed25519 public key: %w", pErr)
	}
	if !bytes.Equal(cfgPK, signingPK) {
		return nil, dnscert.ResolverConfig{}, errors.New("public_key does not match private_key — the server would sign certificates no client can verify")
	}
	return signingSK, dnscert.ResolverConfig{
		ProviderName: providerName,
		PublicKey:    dnscryptcrypto.HexEncodeKey(signingPK),
		PrivateKey:   certificateCfg.PrivateKey,
	}, nil
}

// restoreOrMintWindows reuses the persisted cert windows while the identity
// matches (a config key change means the old windows would be re-signed
// under a new identity — a fresh window is minted instead) and mints a fresh
// seed window when there is nothing restorable.  The seed chain extends the
// windows forward on each renewal.
func restoreOrMintWindows(rc *dnscert.ResolverConfig, store *statestore.Namespace, signingPK ed25519.PublicKey) ([]keyEntry, error) {
	var persistedWindows []windowRecord
	if store != nil {
		identity, windowsBlob, err := loadDNSCryptState(store)
		if err != nil {
			log.Warnf("DNSCRYPT: state load failed (starting fresh): %v", err)
		} else if len(identity) == 96 {
			if !bytes.Equal(signingPK, identity[64:96]) {
				log.Warnf("DNSCRYPT: config public_key changed, dropping old persisted state")
			} else {
				// _ = error: corrupt persisted windows fall back to a fresh
				// generation below (windowsFromState returns nil) — logged,
				// not fatal.
				persistedWindows, err = decodeWindows(windowsBlob)
				if err != nil {
					log.Warnf("DNSCRYPT: corrupt persisted windows, starting fresh: %v", err)
				} // else: window count is logged once below (restored N from snapshot)
			}
		}
	}

	var entries []keyEntry
	if windows := windowsFromState(persistedWindows); len(windows) > 0 {
		restored, err := windowsToKeyEntries(rc, windows)
		if err != nil {
			log.Warnf("DNSCRYPT: restoring windows failed (starting fresh): %v", err)
		} else {
			entries = restored
			log.Infof("DNSCRYPT: restored %d cert window(s) from snapshot", len(restored))
		}
	}
	if len(entries) == 0 {
		// Mint a fresh window from a random seed.  Generate the resolver
		// keys explicitly: the classical cert carries rc.ResolverSk
		// verbatim, so an empty rc would silently produce a cert keyed to
		// all zeros.
		sk, pk, err := dnscryptcrypto.GenerateRandomKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generating resolver keys: %w", err)
		}
		rc.ResolverSk = dnscryptcrypto.HexEncodeKey(sk[:])
		rc.ResolverPk = dnscryptcrypto.HexEncodeKey(pk[:])
		now := dnscryptcrypto.NowUnix32()
		pair, err := rc.NewCertPair(now, now+uint32(config.DefaultDNSCryptCertificateTTL/time.Second))
		if err != nil {
			return nil, fmt.Errorf("creating certificate pair: %w", err)
		}
		entries = []keyEntry{newKeyEntry(pair)}
		log.Debugf("DNSCRYPT: generated initial key pair (serial=%d)", pair.Classical.Serial)
	}
	return entries, nil
}
