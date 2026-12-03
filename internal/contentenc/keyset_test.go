package contentenc

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rfjakob/gocryptfs/v2/internal/cryptocore"
)

// newTestAEAD builds a content AEAD from a master key whose bytes are all "seed".
func newTestAEAD(seed byte) cipher.AEAD {
	key := make([]byte, cryptocore.KeyLen)
	for i := range key {
		key[i] = seed
	}
	return cryptocore.New(key, cryptocore.BackendGoGCM, DefaultIVBits).AEADCipher
}

func newTestContentEnc(aeads ...cipher.AEAD) *ContentEnc {
	return New(newTestCore(), aeads, DefaultBS)
}

// aead has to answer for every index the ring holds, refuse anything past it, and refuse a nil
// entry, a key the mount does not hold. The distinction matters: a nil entry is a specific,
// nameable index, not "out of range".
func TestAeadForKey(t *testing.T) {
	cc := cryptocore.New(make([]byte, cryptocore.KeyLen), cryptocore.BackendGoGCM, DefaultIVBits)
	k0, k2 := newTestAEAD(1), newTestAEAD(2)
	be := New(cc, []cipher.AEAD{k0, nil, k2}, DefaultBS)
	ks := be.keys.Load()

	if a, err := ks.aead(0); err != nil || a != k0 {
		t.Errorf("index 0: got (%v, %v), want the first key", a, err)
	}
	if a, err := ks.aead(2); err != nil || a != k2 {
		t.Errorf("index 2: got (%v, %v), want the third key", a, err)
	}
	if _, err := ks.aead(1); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("index 1 is not held: got %v, want ErrKeyMissing, not a silent fallback", err)
	}
	if _, err := ks.aead(3); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("index 3 is past the end of the ring: got %v, want ErrKeyMissing", err)
	}
	if got := be.WriteKeyIdx(); got != 2 {
		t.Errorf("WriteKeyIdx = %d, want 2 (the newest entry)", got)
	}
}

// Every snapshot change publishes a whole new snapshot rather than growing the live one, so readers
// that are mid-decrypt keep a consistent view. Run this under -race with concurrent readers.
func TestInstallKeyConcurrent(t *testing.T) {
	be := newTestContentEnc(newTestAEAD(0))

	const readers = 8
	const rotations = 50
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Every install must carry the earlier keys into the new snapshot, so a
				// reader that lands on one mid-rotation still resolves index 0.
				if _, err := be.keys.Load().aead(0); err != nil {
					t.Errorf("index 0 missing from a published snapshot: %v", err)
					return
				}
				// The write index must always resolve, whichever snapshot we land on.
				if ks := be.keys.Load(); ks.aeads[ks.writeIdx] == nil {
					t.Error("write index did not resolve")
					return
				}
			}
		}()
	}
	var err error
	for i := uint16(1); i <= rotations && err == nil; i++ {
		if err = be.InstallKey(i, newTestAEAD(byte(i))); err == nil {
			_, err = be.SetWriteKey(i)
		}
	}
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}

	if got := be.WriteKeyIdx(); got != rotations {
		t.Errorf("WriteKeyIdx = %d, want %d", got, rotations)
	}
	for i := 0; i <= rotations; i++ {
		if _, err := be.keys.Load().aead(uint16(i)); err != nil {
			t.Errorf("index %d: %v", i, err)
		}
	}
}

// SetWriteKey waits out an encryption still in flight, so none seals under the outgoing key after it
// returns.
func TestSetWriteKeyWaitsForInFlightEncryption(t *testing.T) {
	cc := cryptocore.New(make([]byte, cryptocore.KeyLen), cryptocore.BackendGoGCM, DefaultIVBits)
	be := New(cc, []cipher.AEAD{newTestAEAD(1)}, DefaultBS)
	if err := be.InstallKey(1, newTestAEAD(2)); err != nil {
		t.Fatal(err)
	}
	be.writeLock.RLock()
	done := make(chan struct{})
	go func() {
		be.SetWriteKey(1)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("SetWriteKey returned while an encryption was in flight")
	case <-time.After(50 * time.Millisecond):
	}
	be.writeLock.RUnlock()
	<-done
}

// Keys arrive at explicit indices, in order, and an install never moves the write key: a
// mount learning a peer's entry decides separately whether to write under it.
func TestInstallKey(t *testing.T) {
	k0, k1 := newTestAEAD(1), newTestAEAD(2)
	be := newTestContentEnc(k0)
	_, ctr := be.OpCounter()

	for _, idx := range []uint16{0, 2} {
		if err := be.InstallKey(idx, newTestAEAD(9)); err == nil {
			t.Errorf("InstallKey(%d) with one key held succeeded, want an error", idx)
		}
	}
	if a, err := be.keys.Load().aead(0); err != nil || a != k0 {
		t.Errorf("index 0 after refused installs: got (%v, %v), want the original key", a, err)
	}

	if err := be.InstallKey(1, k1); err != nil {
		t.Fatal(err)
	}
	if a, err := be.keys.Load().aead(1); err != nil || a != k1 {
		t.Errorf("index 1: got (%v, %v), want the installed key", a, err)
	}
	if err := be.InstallKey(2, nil); err != nil {
		t.Fatalf("installing a hole: %v", err)
	}
	if _, err := be.keys.Load().aead(2); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("index 2 is a hole: got %v, want ErrKeyMissing", err)
	}
	if idx, c := be.OpCounter(); idx != 0 || c != ctr {
		t.Errorf("after installs the write key is %d (same counter: %v), want 0 and the same counter", idx, c == ctr)
	}
}

// The write key only moves forward, and only onto a key the mount holds. Each move hands out a
// fresh counter; a refused one leaves the write key and its counter alone.
func TestSetWriteKey(t *testing.T) {
	be := newTestContentEnc(newTestAEAD(1), newTestAEAD(2))
	if err := be.InstallKey(2, nil); err != nil {
		t.Fatal(err)
	}
	if err := be.InstallKey(3, newTestAEAD(4)); err != nil {
		t.Fatal(err)
	}
	_, before := be.OpCounter()

	for _, tc := range []struct {
		idx  uint16
		what string
	}{{0, "backwards"}, {2, "a hole"}, {4, "out of range"}} {
		if ctr, err := be.SetWriteKey(tc.idx); err == nil || ctr != nil {
			t.Errorf("SetWriteKey(%d), %s: got (%v, %v), want (nil, error)", tc.idx, tc.what, ctr, err)
		}
	}
	if idx, c := be.OpCounter(); idx != 1 || c != before {
		t.Errorf("after refused moves the write key is %d (same counter: %v), want 1 and the same counter", idx, c == before)
	}

	same, err := be.SetWriteKey(1)
	if err != nil {
		t.Fatalf("re-setting the current write key: %v", err)
	}
	if same == before {
		t.Error("re-setting the write key must still hand out a fresh counter")
	}
	ctr, err := be.SetWriteKey(3)
	if err != nil {
		t.Fatal(err)
	}
	if ctr == nil || ctr == same || ctr.Load() != 0 {
		t.Errorf("SetWriteKey(3) counter = %p (value %d), want a fresh zero counter", ctr, ctr.Load())
	}
	if idx, c := be.OpCounter(); idx != 3 || c != ctr {
		t.Errorf("OpCounter = (%d, same counter: %v), want (3, the counter SetWriteKey returned)", idx, c == ctr)
	}
	if got := be.WriteKeyIdx(); got != 3 {
		t.Errorf("WriteKeyIdx = %d, want 3", got)
	}
}

// Every block names the key that sealed it, so one file can hold blocks under several keys and
// each decrypts under its own. Relabelling a block with another held index must fail, not
// decrypt under the wrong key.
func TestBlocksNameTheirOwnKey(t *testing.T) {
	cc := cryptocore.New(make([]byte, cryptocore.KeyLen), cryptocore.BackendGoGCM, DefaultIVBits)
	be := New(cc, []cipher.AEAD{newTestAEAD(1)}, DefaultBS)

	fileID := make([]byte, headerIDLen)
	fileID[0] = 7
	// A full block first, so the two concatenate into one DecryptBlocks request.
	plain0 := bytes.Repeat([]byte("0"), DefaultBS)
	block0 := be.EncryptBlock(plain0, 0, fileID)
	const newIdx = 1
	if err := be.InstallKey(newIdx, newTestAEAD(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := be.SetWriteKey(newIdx); err != nil {
		t.Fatal(err)
	}
	plain1 := []byte("after the rotation")
	block1 := be.EncryptBlock(plain1, 1, fileID)

	for _, tc := range []struct {
		block   []byte
		blockNo uint64
		idx     uint16
		plain   []byte
	}{
		{block0, 0, 0, plain0},
		{block1, 1, newIdx, plain1},
	} {
		if got := binary.BigEndian.Uint16(tc.block); got != tc.idx {
			t.Errorf("block %d names index %d, want %d", tc.blockNo, got, tc.idx)
		}
		if got, err := be.DecryptBlock(tc.block, tc.blockNo, fileID); err != nil || !bytes.Equal(got, tc.plain) {
			t.Errorf("block %d: got %q, err %v", tc.blockNo, got, err)
		}
	}
	if got, err := be.DecryptBlocks(slices.Concat(block0, block1), 0, fileID); err != nil || !bytes.Equal(got, slices.Concat(plain0, plain1)) {
		t.Errorf("a request spanning both keys: err %v", err)
	}
	relabelled := slices.Clone(block1)
	binary.BigEndian.PutUint16(relabelled, 0)
	if _, err := be.DecryptBlock(relabelled, 1, fileID); err == nil {
		t.Error("a block sealed under index 1 must not decrypt when relabelled as index 0")
	}
	binary.BigEndian.PutUint16(relabelled, 2)
	if _, err := be.DecryptBlock(relabelled, 1, fileID); err == nil {
		t.Error("a block naming an index past the ring must be an error")
	}
}

// The op counter is what auto-rotation reads. Every nonce draw is under the write key and counts,
// including each block of a parallel EncryptBlocks. An install leaves the count alone; moving the
// write key hands out a fresh counter, and the old one keeps its count.
func TestOpCounter(t *testing.T) {
	cc := cryptocore.New(make([]byte, cryptocore.KeyLen), cryptocore.BackendGoGCM, DefaultIVBits)
	be := New(cc, []cipher.AEAD{newTestAEAD(1)}, DefaultBS)

	idx, c0 := be.OpCounter()
	if idx != 0 || c0.Load() != 0 {
		t.Fatalf("a fresh mount = (%d, %d), want (0, 0)", idx, c0.Load())
	}
	block := make([]byte, 16)
	for range 3 {
		be.EncryptBlock(block, 0, nil)
	}
	if got := c0.Load(); got != 3 {
		t.Errorf("after 3 blocks = %d, want 3", got)
	}

	if err := be.InstallKey(1, newTestAEAD(2)); err != nil {
		t.Fatal(err)
	}
	be.EncryptBlock(block, 0, nil)
	if got := c0.Load(); got != 4 {
		t.Errorf("index 0 is still the write key after an install: count = %d, want 4", got)
	}
	c1, err := be.SetWriteKey(1)
	if err != nil {
		t.Fatal(err)
	}
	if c1.Load() != 0 || c0.Load() != 4 {
		t.Errorf("after moving the write key: new = %d, old = %d, want 0 and 4", c1.Load(), c0.Load())
	}
	// 40 blocks takes the parallel path.
	blocks := make([][]byte, 40)
	for i := range blocks {
		blocks[i] = make([]byte, DefaultBS)
	}
	out := be.EncryptBlocks(blocks, 0, make([]byte, headerIDLen))
	if got := c1.Load(); got != 40 {
		t.Errorf("after a 40-block request = %d, want 40", got)
	}
	for i := range blocks {
		if idx := binary.BigEndian.Uint16(out[uint64(i)*be.CipherBS():]); idx != 1 {
			t.Errorf("block %d names index %d, want the write key's 1", i, idx)
		}
	}
}

// A draw that loaded its snapshot before the write key moved lands on the replaced counter, so the
// sum over every counter handed out must equal the draws made under the write key. Run under -race.
func TestOpCountersConserveDraws(t *testing.T) {
	be := newTestContentEnc(newTestAEAD(1))
	_, first := be.OpCounter()
	counters := []*atomic.Uint64{first}

	const writers, draws = 4, 500
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			block := make([]byte, 16)
			for range draws {
				be.EncryptBlock(block, 0, nil)
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()

	close(start)
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		ctr, err := be.SetWriteKey(0)
		if err != nil {
			<-done
			t.Fatal(err)
		}
		counters = append(counters, ctr)
	}

	var sum uint64
	for _, c := range counters {
		sum += c.Load()
	}
	if sum != writers*draws {
		t.Errorf("sum over %d counters = %d, want %d", len(counters), sum, writers*draws)
	}
}

// The learner is asked only for an index past the held prefix, holes included in that prefix. A
// learner that installs the key makes the lookup succeed; any other answer is ErrKeyMissing.
func TestKeyLearner(t *testing.T) {
	k0, k3 := newTestAEAD(1), newTestAEAD(4)
	be := newTestContentEnc(k0, nil, newTestAEAD(3))
	var asked []uint16
	be.SetKeyLearner(func(keyIdx uint16) bool {
		asked = append(asked, keyIdx)
		switch keyIdx {
		case 3:
			return be.InstallKey(3, k3) == nil
		case 9:
			// Claims success without installing anything.
			return true
		}
		return false
	})

	for idx := range uint16(3) {
		be.aeadFor(be.keys.Load(), idx)
	}
	if _, err := be.aeadFor(be.keys.Load(), 1); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("hole at index 1: got %v, want ErrKeyMissing", err)
	}
	if len(asked) != 0 {
		t.Fatalf("held indices asked the learner for %v, want nothing", asked)
	}

	if a, err := be.aeadFor(be.keys.Load(), 3); err != nil || a != k3 {
		t.Errorf("index 3 via the learner: got (%v, %v), want the learned key", a, err)
	}
	if got := be.WriteKeyIdx(); got != 2 {
		t.Errorf("learning index 3 moved the write key to %d, want it at 2", got)
	}
	if _, err := be.aeadFor(be.keys.Load(), 3); err != nil {
		t.Errorf("index 3 once learned: %v", err)
	}
	if _, err := be.aeadFor(be.keys.Load(), 5); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("index 5, not learned: got %v, want ErrKeyMissing", err)
	}
	if _, err := be.aeadFor(be.keys.Load(), 9); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("index 9, learner claims success but installs nothing: got %v, want ErrKeyMissing", err)
	}
	if want := []uint16{3, 5, 9}; !slices.Equal(asked, want) {
		t.Errorf("learner was asked for %v, want %v", asked, want)
	}
}

// A mount reading a block a sibling wrote under a key it has not learned yet learns it on the miss.
func TestDecryptLearnsSiblingKey(t *testing.T) {
	k0, k1 := newTestAEAD(1), newTestAEAD(2)
	sibling := newTestContentEnc(k0, k1)
	be := newTestContentEnc(k0)

	fileID := make([]byte, headerIDLen)
	fileID[0] = 3
	plain := []byte("written by a sibling mount")
	cBlock := sibling.EncryptBlock(plain, 0, fileID)

	if _, err := be.DecryptBlock(cBlock, 0, fileID); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("without a learner: got %v, want ErrKeyMissing", err)
	}
	be.SetKeyLearner(func(keyIdx uint16) bool { return keyIdx == 1 && be.InstallKey(1, k1) == nil })
	got, err := be.DecryptBlock(cBlock, 0, fileID)
	if err != nil || string(got) != string(plain) {
		t.Errorf("with a learner: got %q, err %v", got, err)
	}
}

// EnsureKey learns the key if it can, and otherwise reports ErrKeyMissing.
func TestEnsureKey(t *testing.T) {
	be := newTestContentEnc(newTestAEAD(1))
	if err := be.InstallKey(1, nil); err != nil {
		t.Fatal(err)
	}
	if err := be.EnsureKey(0); err != nil {
		t.Errorf("EnsureKey(0): %v", err)
	}
	for _, idx := range []uint16{1, 2} {
		if err := be.EnsureKey(idx); !errors.Is(err, ErrKeyMissing) {
			t.Errorf("EnsureKey(%d) without a learner: got %v, want ErrKeyMissing", idx, err)
		}
	}

	be.SetKeyLearner(func(keyIdx uint16) bool { return keyIdx == 2 && be.InstallKey(2, newTestAEAD(3)) == nil })
	if err := be.EnsureKey(2); err != nil {
		t.Fatalf("EnsureKey(2) with a learner: %v", err)
	}
}

// The rotator still reads the counter at the final flush, after the keys are gone.
func TestWipeKeepsCounter(t *testing.T) {
	be := newTestContentEnc(newTestAEAD(1), newTestAEAD(2))
	be.EncryptBlock(make([]byte, 16), 0, nil)
	idx, ctr := be.OpCounter()
	be.Wipe()
	if gotIdx, got := be.OpCounter(); gotIdx != idx || got != ctr || got.Load() != 1 {
		t.Errorf("after a wipe OpCounter = (%d, same counter: %v, %d), want (%d, the same counter, 1)",
			gotIdx, got == ctr, got.Load(), idx)
	}
}

// A wipe can overlap a mount that is still answering reads, so it has to publish a whole new
// snapshot rather than clear the live one: a reader must see either the old valid set or the
// all-nil one. Run under -race with concurrent readers.
//
// Reads only. A write after a wipe panics, because EncryptBlock treats a wiped write key as a
// caller bug; nothing may be writing once the FUSE server is down.
func TestWipeConcurrent(t *testing.T) {
	cc := cryptocore.New(make([]byte, cryptocore.KeyLen), cryptocore.BackendGoGCM, DefaultIVBits)
	be := New(cc, []cipher.AEAD{newTestAEAD(1), newTestAEAD(2)}, DefaultBS)
	block := be.EncryptBlock([]byte("content"), 0, nil)

	const readers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 200 {
				// Either decrypts or reports a missing key; neither may panic, and the
				// backend properties cryptoCore carries stay readable throughout.
				be.DecryptBlock(block, 0, nil)
			}
		}()
	}
	close(start)
	be.Wipe()
	wg.Wait()

	if _, err := be.keys.Load().aead(1); !errors.Is(err, ErrKeyMissing) {
		t.Errorf("after a wipe every index must report a missing key: got %v", err)
	}
	if _, err := be.DecryptBlock(block, 0, nil); err == nil {
		t.Error("a block must not decrypt after a wipe")
	}
}
