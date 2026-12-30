package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"testing"
	"time"
)

func holderTestKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	return priv, hex.EncodeToString(sum[:])
}

// TestHolderSwapNoMixedPair proves the amendment I atomic
// pair invariant under concurrency: every snapshot a reader
// observes pairs the signing key with its own key id —
// never a mixed (new client key, old signer) pair.
func TestHolderSwapNoMixedPair(t *testing.T) {
	privA, idA := holderTestKey(t)
	privB, idB := holderTestKey(t)
	snapA := Snapshot{SigningKey: privA, SignerKeyID: idA}
	snapB := Snapshot{SigningKey: privB, SignerKeyID: idB}
	holder := NewHolder(snapA)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap := holder.Get()
				pub := snap.SigningKey.Public().(ed25519.PublicKey)
				sum := sha256.Sum256(pub)
				if hex.EncodeToString(sum[:]) != snap.SignerKeyID {
					t.Errorf("mixed pair observed: signerkey=%s key=%s", snap.SignerKeyID, hex.EncodeToString(sum[:]))
					return
				}
			}
		}()
	}
	for i := 0; i < 2000; i++ {
		if i%2 == 0 {
			holder.Swap(snapB)
		} else {
			holder.Swap(snapA)
		}
	}
	close(stop)
	wg.Wait()
}

func TestHolderUnsetDelegation(t *testing.T) {
	holder := NewHolder(Snapshot{})
	if holder.Client() != nil {
		t.Fatal("unset holder client not nil")
	}
	if holder.ClientCertificateValidAt(time.Now()) {
		t.Fatal("unset holder reports valid certificate")
	}
	if holder.ServerName() != "" {
		t.Fatal("unset holder server name not empty")
	}
	if _, err := holder.Do(context.Background(), Call{Method: "GET", Path: "/v1/heartbeat", ResponseCap: 1}); err == nil {
		t.Fatal("unset holder Do succeeded")
	}
	holder.CloseIdleConnections() // must not panic
	var nilHolder *Holder
	if got := nilHolder.Get(); got.Client != nil {
		t.Fatal("nil holder Get returned a client")
	}
}
