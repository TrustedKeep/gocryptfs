package main

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/TrustedKeep/tkutils/v2/model"

	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/internal/tkc"
	"github.com/rfjakob/gocryptfs/v2/internal/tlog"
)

// heartbeatInterval is how often the mount reports itself to the key service, and how often it flushes
// the key op counter. With heartbeatFailureLimit it also sets the window a revoked instance can
// keep serving for: fifteen minutes.
const heartbeatInterval = 5 * time.Minute

// heartbeatFailureLimit is how many consecutive failures suspend the mount's file operations. A refusal
// does not wait the count out. Rotations a rekey or the op counter demand get the same budget.
const heartbeatFailureLimit = 3

// firstHeartbeatAttempts is how many times the pre-mount heartbeat is tried before the mount gives
// up. A key service that has just minted this instance's KEK may answer from a node that cannot see
// it yet, and a gateway can briefly fail a binding check it cannot make; neither is a refusal.
const firstHeartbeatAttempts = 4

// firstHeartbeatRetryDelay is the wait between pre-mount heartbeat attempts. A variable so tests do
// not sleep.
var firstHeartbeatRetryDelay = 5 * time.Second

// firstHeartbeatBudget bounds the pre-mount retries in time as well as in attempts: one attempt can
// take a request timeout per key-service host, and a mount that blows systemd's start timeout is
// killed instead of exiting with a code that says why. No retry starts after this much time.
var firstHeartbeatBudget = 45 * time.Second

// ringRefreshInterval is how often a mount looks for key-ring entries other mounts published. A mount
// lags a sibling's rotation by at most this, and learns at once when it meets the new index.
const ringRefreshInterval = 10 * time.Second

// defaultRotateOpThreshold is how many encrypt operations one data key covers before the mount
// rotates to a fresh one — about 4.4 TB at the default block size. A quarter of NIST's 2^32 bound
// for random 96-bit IVs. It is also the ceiling: -rotate-op-threshold may only lower it.
const defaultRotateOpThreshold = 1 << 30

// resolveRotateOpThreshold maps a -rotate-op-threshold value onto the threshold to use. Zero is
// unset and means the default; there is no value that turns auto-rotation off.
func resolveRotateOpThreshold(v int64) uint64 {
	if v <= 0 {
		return defaultRotateOpThreshold
	}
	return uint64(v)
}

// autoRotateThreshold resolves -rotate-op-threshold for this mount. A read-only mount performs no
// encrypt operations, so what turning the counter off there actually suppresses is rotating on a
// count inherited from disk, which would write the cipherdir behind a flag that refuses to.
func autoRotateThreshold(args *argContainer) uint64 {
	if args.ro {
		return 0
	}
	return resolveRotateOpThreshold(args.rotateOpThreshold)
}

// keyServiceMonitor is the mount's periodic key-service work: the heartbeat that keeps its
// authorization current, reports its key-ring index and collects any rekey asked of it, the op-counter
// flush that drives auto-rotation, and the key-ring refresh. One goroutine runs them all, and waits on
// the key ring at most ringWait at a time (onRing), so a hung cipherdir cannot hold back the heartbeat.
type keyServiceMonitor struct {
	// hb is nil when the connector has no heartbeat route, as under -mock-kms.
	hb      tkc.Heartbeater
	rotator *keyRotator
	// readOnly suppresses the rekey a heartbeat can bring back, for the reason -ro suppresses
	// auto-rotation: rotating writes the key ring, and this mount may not write the cipherdir.
	readOnly bool
	// opThreshold is the operation count that triggers auto-rotation. Zero disables it.
	opThreshold uint64
	mountpoint  string
	// exit ends the process; only failures before mounting use it.
	exit func(code int)

	// failures counts heartbeats that failed in a row. rotateFailures counts ticks in a row in which
	// a demanded rotation (rekey or op counter) failed or key-ring work stalled: one per tick however
	// many failed in it, and back to zero after a tick in which none did. rotationFailedThisTick tracks
	// the current tick. A refusal sets its count to the limit at once.
	failures               int
	rotateFailures         int
	rotationFailedThisTick bool
	// ringFault is why the latest ring refresh left this mount unable to write safely: another host's
	// entry without -sharedstorage. nil otherwise.
	ringFault error
	// gate suspends file operations while either count is at heartbeatFailureLimit, or ringFault is set.
	gate *keyGate
	// stop ends the background loop before the final flush, which runs once.
	stop      chan struct{}
	finalOnce sync.Once

	// mountReported is set once the key service has heard this mount, before mounting, so before any
	// goroutine that reports the unmount starts; only then is its unmount reported.
	mountReported bool
	unmountOnce   sync.Once
	// tickMu serializes a tick with ending the ticks; ended stops them for good.
	tickMu sync.Mutex
	ended  bool

	// stalled delivers the result of the key-ring call that outlived ringWait; nil while none is out.
	stalled chan ringResult
}

// ringResult is what a key-ring call returned, and how long it took.
type ringResult struct {
	err  error
	took time.Duration
}

// ringWait bounds how long the monitor waits on one key-ring call. A variable so tests do not wait.
var ringWait = 20 * time.Second

// errRingStalled is a key-ring call that outlived ringWait, or that was not started because one had.
var errRingStalled = errors.New("a key-ring call has not returned")

// onRing runs f, which reads or writes the key ring, and waits for it at most ringWait. One that runs
// longer is left running, no other starts until it returns, and a failure it then returns that must
// suspend the mount still does.
func (m *keyServiceMonitor) onRing(f func() error) error {
	if m.stalled != nil {
		select {
		case res := <-m.stalled:
			m.stalled = nil
			what := fmt.Sprintf("Key ring: the call returned after %v", res.took.Round(time.Second))
			switch {
			case suspendsAtOnce(res.err):
				m.rotationFailed(what, res.err)
			case res.err != nil:
				tlog.Info.Printf("%s: %v", what, res.err)
			default:
				tlog.Info.Printf("%s", what)
			}
		default:
			return errRingStalled
		}
	}
	done := make(chan ringResult, 1)
	start := time.Now()
	go func() {
		err := f()
		done <- ringResult{err, time.Since(start)}
	}()
	timer := time.NewTimer(ringWait)
	defer timer.Stop()
	select {
	case res := <-done:
		return res.err
	case <-timer.C:
		tlog.Info.Printf("Key ring: a call has not returned in %v; the cipherdir's storage or the key service is not answering", ringWait)
		m.stalled = done
		return errRingStalled
	}
}

// unmountReportBudget bounds how long ending a mount waits to report it.
var unmountReportBudget = 5 * time.Second

// report sends one heartbeat carrying event and the key this mount writes under, and returns that key's index.
func (m *keyServiceMonitor) report(event model.TKFSHeartbeatEvent) (model.TKFSHeartbeatResponse, uint16, error) {
	idx, createdAt := m.rotator.writeKey()
	resp, err := m.hb.Heartbeat(event, idx, createdAt)
	return resp, idx, err
}

// reportUnmount ends the ticks and then tells the key service, once and within unmountReportBudget, that
// a mount it heard of is ending. It is best effort, so a crash or an unreachable key service leaves the
// mount shown as mounted.
func (m *keyServiceMonitor) reportUnmount() {
	m.unmountOnce.Do(func() {
		done := make(chan error, 1)
		go func() {
			// keep counts any later heartbeat as a running mount, so a tick still running finishes first.
			m.endTicks()
			if m.hb == nil || !m.mountReported {
				done <- nil
				return
			}
			_, _, err := m.report(model.TKFSEventUnmount)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				tlog.Info.Printf("Could not report the unmount to the key service: %v", err)
			}
		case <-time.After(unmountReportBudget):
			tlog.Info.Printf("Gave up reporting the unmount to the key service after %v", unmountReportBudget)
		}
	})
}

// outageExit is the exit code for a mount that could not reach the key service before mounting. An
// outage is restartable, unless the failures were the key service rejecting this instance's
// credentials (a 401, or a TLS alert refusing its certificate), which a restart would only repeat.
func outageExit(err error) int {
	return keyServiceExit(err, exitcodes.KeyServiceUnreachable)
}

// verifyKeyService sends the first heartbeat, before anything is mounted. The heartbeat is what bounds
// how long a revoked instance keeps serving, so a key service that will not answer it — refused,
// unreachable, or too old to have the route — must not get a mountpoint in the first place. Anything
// but a refusal is retried a few times first, since it may be an outage that clears.
func (m *keyServiceMonitor) verifyKeyService() {
	if m.hb == nil {
		return
	}
	resp, idx, err := m.firstHeartbeat()
	switch {
	case errors.Is(err, tkc.ErrNotImplemented):
		// Possibly a key service too old for the route, but a proxy or a deploy answers 404 too, so
		// this exits as an outage: a restart will mount once the route answers.
		tlog.Fatal.Printf("The key service does not answer the heartbeat routes.")
		m.exit(exitcodes.KeyServiceUnreachable)
	case errors.Is(err, tkc.ErrSharedStorageRefused):
		tlog.Fatal.Printf("%v", err)
		m.exit(exitcodes.SharedStorageRefused)
	case errors.Is(err, tkc.ErrDenied):
		tlog.Fatal.Printf("The key service refused this instance: %v", err)
		m.exit(exitcodes.Revoked)
	case err != nil:
		tlog.Fatal.Printf("The first heartbeat did not reach the key service: %v", err)
		m.exit(outageExit(err))
	case resp.Command == model.TKFSCommandRekey:
		// A short mount never reaches the first scheduled beat. Before mounting there is no old key in
		// use to keep serving under, so a rekey that fails ends the mount rather than being retried.
		if err := m.rekey(idx); err != nil {
			m.exitBeforeMount(fmt.Sprintf("The key service asked for a rekey before mounting and it failed: %v", err),
				keyServiceExit(err, exitcodes.RotateFailed))
		}
	}
}

// refused reports whether err is the key service deciding against this instance, not failing to answer.
func refused(err error) bool {
	return errors.Is(err, tkc.ErrDenied) || errors.Is(err, tkc.ErrSharedStorageRefused)
}

// firstHeartbeat sends the pre-mount heartbeat, retrying anything but a refusal up to
// firstHeartbeatAttempts times.
func (m *keyServiceMonitor) firstHeartbeat() (model.TKFSHeartbeatResponse, uint16, error) {
	var resp model.TKFSHeartbeatResponse
	var idx uint16
	var err error
	start := time.Now()
	for attempt := 1; ; attempt++ {
		resp, idx, err = m.report(model.TKFSEventMount)
		if err == nil {
			m.mountReported = true
		}
		if err == nil || refused(err) || errors.Is(err, tkc.ErrUnauthenticated) ||
			attempt == firstHeartbeatAttempts || time.Since(start)+firstHeartbeatRetryDelay > firstHeartbeatBudget {
			return resp, idx, err
		}
		tlog.Info.Printf("The first heartbeat failed (attempt %d of %d), retrying in %v: %v",
			attempt, firstHeartbeatAttempts, firstHeartbeatRetryDelay, err)
		time.Sleep(firstHeartbeatRetryDelay)
	}
}

// startKeyServiceMonitor runs the monitor in the background, once the filesystem is serving.
func startKeyServiceMonitor(m *keyServiceMonitor) {
	go m.run()
}

func (m *keyServiceMonitor) run() {
	beat := time.NewTicker(heartbeatInterval)
	defer beat.Stop()
	refresh := time.NewTicker(ringRefreshInterval)
	defer refresh.Stop()
	for {
		select {
		case <-m.stop:
			return
		case err := <-m.rotator.refused:
			// A refusal of an entry another mount published.
			m.countHeartbeat(err)
		case <-refresh.C:
			m.refreshRing()
		case <-beat.C:
			if !m.tickUnlessEnded() {
				return
			}
		}
	}
}

// refreshRing learns the entries other mounts published and sets ringFault. A fault suspends file
// operations at once; only the end of a tick resumes them.
func (m *keyServiceMonitor) refreshRing() {
	faulted := m.ringFault != nil
	err := m.onRing(m.rotator.refresh)
	switch {
	case errors.Is(err, errRingChanged):
		m.ringFault = err
	case errors.Is(err, errRingStalled):
		// Logged when the call stalled; the tick strikes it.
	case err != nil:
		tlog.Info.Printf("Refreshing the key ring: %v", err)
	default:
		m.ringFault = nil
	}
	if m.ringFault != nil && !faulted {
		tlog.Fatal.Printf("Key ring: %v", m.ringFault)
	}
	m.suspendIfDue()
}

// tickUnlessEnded runs one tick unless endTicks has been called, and reports whether it ran.
func (m *keyServiceMonitor) tickUnlessEnded() bool {
	m.tickMu.Lock()
	defer m.tickMu.Unlock()
	if m.ended {
		return false
	}
	m.tick()
	return true
}

// endTicks stops all further ticks, waiting out one that is running.
func (m *keyServiceMonitor) endTicks() {
	m.tickMu.Lock()
	m.ended = true
	m.tickMu.Unlock()
}

// tick is one interval's work: the heartbeat, then the op-counter flush. A tick whose heartbeat
// answered and in which no demanded rotation failed clears the rotation failure count, which keeps
// "in a row" honest once a rotation stops being demanded, for example after a -ctlsock Rotate. A tick
// whose heartbeat failed clears nothing: it could not even learn whether a rekey is still pending.
func (m *keyServiceMonitor) tick() {
	m.rotationFailedThisTick = false
	// Report the head, not a key a sibling has already rotated away from.
	m.refreshRing()
	heard := true
	if m.hb != nil {
		heard = m.beat()
	}
	switch err := m.onRing(m.flushOpCounts); {
	case errors.Is(err, errRingStalled):
		m.rotationFailed("Key-ring work", err)
	case err != nil:
		m.rotationFailed("Op counter", err)
	}
	if heard && !m.rotationFailedThisTick {
		m.rotateFailures = 0
	}
	// A refusal this tick's refresh queued outranks the answered heartbeat.
	select {
	case err := <-m.rotator.refused:
		m.countHeartbeat(err)
	default:
	}
	if m.gate.suspended.Load() && !m.due() {
		m.reportResume()
	}
	m.setSuspended(m.due())
}

// reportResume reports a mount event before file operations resume, so keep stamps the record's LastMounted.
// A refusal keeps the mount suspended; any other failure only logs.
func (m *keyServiceMonitor) reportResume() {
	if m.hb == nil {
		return
	}
	_, _, err := m.report(model.TKFSEventMount)
	switch {
	case refused(err):
		m.countHeartbeat(err)
	case err != nil:
		tlog.Info.Printf("Could not report the resume to the key service: %v", err)
	}
}

// beat sends one heartbeat and acts on the answer, including any rekey it brings back. It reports
// whether the key service answered.
func (m *keyServiceMonitor) beat() bool {
	resp, idx, err := m.report(model.TKFSEventNone)
	m.countHeartbeat(err)
	if err != nil {
		return false
	}
	switch resp.Command {
	case model.TKFSCommandRekey:
		if err := m.rekey(idx); err != nil {
			m.rotationFailed("Heartbeat: the key service asked for a rekey and it failed", err)
		}
	case model.TKFSCommandNone:
	default:
		// An unrecognized command means carry on. The unambiguous "stop" is the 403, not a
		// string this build has to understand.
		tlog.Info.Printf("Heartbeat: ignoring unrecognized command %q from the key service", resp.Command)
	}
	return true
}

// rekeyRounds bounds how often one rekey directive rotates. Mounts that adopt each other's entry satisfy
// it together, so a second round only happens when a key from before the request was adopted.
const rekeyRounds = 3

// rekey carries out a rotation the key service asked for of a mount that reported index reported, and
// reports the new index at once, so what an operator watches moves within seconds rather than at the
// next tick. It returns the rotation's error, or a refusal of that report, for the caller to judge:
// retried at runtime, fatal before mounting.
func (m *keyServiceMonitor) rekey(reported uint16) error {
	if m.readOnly {
		// The directive stays pending, for a writable mount of this instance to collect.
		tlog.Info.Printf("Heartbeat: rekey requested, but a read-only mount cannot rotate")
		return nil
	}
	for range rekeyRounds {
		var idx uint16
		err := m.onRing(func() (err error) {
			idx, err = m.rotator.rotate(rotateTrigger{pastIdx: reported})
			return err
		})
		if err != nil {
			return err
		}
		tlog.Info.Printf("Heartbeat: rekey requested; writing under key-ring index %d", idx)
		// A report, not a liveness check: an outage here spends none of the three-strike budget.
		resp, _, err := m.report(model.TKFSEventNone)
		switch {
		case refused(err):
			return fmt.Errorf("the key service refused the report of key-ring index %d: %w", idx, err)
		case err != nil:
			tlog.Info.Printf("Heartbeat: reporting key-ring index %d failed: %v.", idx, err)
			return nil
		case resp.Command != model.TKFSCommandRekey:
			return nil
		}
		reported = idx
	}
	return nil
}

// rotationFailed counts a rotation a rekey or the op counter demanded that did not happen, or key-ring
// work that stalled, one strike per tick. The next tick retries it, since a rekey directive stays
// pending and the op counter stays due, and nothing is written before generate succeeds. A refusal,
// errRotationFatal or errRingChanged reaches heartbeatFailureLimit at once: a filesystem told its key
// should change must not write under the old one.
func (m *keyServiceMonitor) rotationFailed(what string, err error) {
	if !m.rotationFailedThisTick {
		m.rotateFailures++
		m.rotationFailedThisTick = true
	}
	if suspendsAtOnce(err) {
		m.rotateFailures = max(m.rotateFailures, heartbeatFailureLimit)
	}
	tlog.Info.Printf("%s (%d in a row): %v", what, m.rotateFailures, err)
	m.suspendIfDue()
}

// suspendsAtOnce reports whether a failed rotation suspends without waiting out the strikes.
func suspendsAtOnce(err error) bool {
	return refused(err) || errors.Is(err, errRotationFatal) || errors.Is(err, errRingChanged)
}

// countHeartbeat advances the heartbeat failure count; a refusal reaches heartbeatFailureLimit at once.
// A 404/501 counts as an outage, since the pre-mount heartbeat already showed the key service has the route.
func (m *keyServiceMonitor) countHeartbeat(err error) {
	switch {
	case refused(err):
		m.failures = max(m.failures+1, heartbeatFailureLimit)
		tlog.Fatal.Printf("Heartbeat: the key service refused this instance: %v", err)
	case err != nil:
		m.failures++
		tlog.Info.Printf("Heartbeat failed (%d in a row): %v", m.failures, err)
	default:
		m.failures = 0
	}
	m.suspendIfDue()
}

// due reports whether either failure count is at heartbeatFailureLimit, or the key ring is at fault.
func (m *keyServiceMonitor) due() bool {
	return m.failures >= heartbeatFailureLimit || m.rotateFailures >= heartbeatFailureLimit || m.ringFault != nil
}

// suspendIfDue suspends file operations as soon as a count reaches its limit. Only the end of a tick
// resumes them, so a heartbeat that answers cannot reopen them before that tick's rotations have run.
func (m *keyServiceMonitor) suspendIfDue() {
	if m.due() {
		m.setSuspended(true)
	}
}

// setSuspended suspends or resumes file operations, logging the change. The mount itself stays up, and
// suspending drops the open files' cached pages.
func (m *keyServiceMonitor) setSuspended(suspend bool) {
	if m.gate.suspended.Swap(suspend) == suspend {
		return
	}
	if suspend {
		tlog.Fatal.Printf("File operations on %s now fail (%v) until the key service vouches for this mount again.",
			m.mountpoint, suspendedErrno)
		m.gate.dropCache()
	} else {
		tlog.Info.Printf("File operations on %s resume.", m.mountpoint)
	}
}

// exitBeforeMount ends a mount that never started serving, reporting its unmount if the key service heard it.
func (m *keyServiceMonitor) exitBeforeMount(reason string, code int) {
	tlog.Fatal.Printf("%s.", reason)
	m.reportUnmount()
	m.exit(code)
}

// flushOpCounts persists this mount's encrypt-op counts and rotates when the write key's count, summed
// over every mount, has crossed the threshold. Its error is the caller's to judge: a strike at runtime
// (rotationFailed), fatal before mounting (flushOpCountsBeforeMount).
func (m *keyServiceMonitor) flushOpCounts() error {
	if m.rotator == nil || m.opThreshold == 0 {
		return nil
	}
	due, head, err := m.rotator.flushOpCounts(m.opThreshold)
	if err != nil || !due {
		return err
	}
	idx, err := m.rotator.rotate(rotateTrigger{pastIdx: head})
	if err != nil {
		return fmt.Errorf("the active key passed %d operations but rotating away from it failed: %w", m.opThreshold, err)
	}
	tlog.Info.Printf("Writing under key-ring index %d: index %d passed %d operations", idx, head, m.opThreshold)
	return nil
}

// flushOpCountsBeforeMount is flushOpCounts before anything is mounted. A key already past its budget
// must not start serving, so a rotation that fails here ends the mount rather than being retried.
func (m *keyServiceMonitor) flushOpCountsBeforeMount() {
	if err := m.flushOpCounts(); err != nil {
		m.exitBeforeMount(fmt.Sprintf("Op counter, before mounting: %v", err), keyServiceExit(err, exitcodes.RotateFailed))
	}
}

// flushOpCountsAtUnmount stops the background loop and persists the counts one last time, so a mount
// that lived less than one interval still contributes the budget its writes spent. Nothing writes the
// cipherdir after it.
func (m *keyServiceMonitor) flushOpCountsAtUnmount() {
	m.finalOnce.Do(func() {
		if m.stop != nil {
			close(m.stop)
		}
		if m.rotator == nil {
			return
		}
		if m.opThreshold > 0 {
			if _, _, err := m.rotator.flushOpCounts(m.opThreshold); err != nil {
				tlog.Info.Printf("Could not persist the key operation count at unmount: %v", err)
			}
		}
		m.rotator.close()
	})
}
