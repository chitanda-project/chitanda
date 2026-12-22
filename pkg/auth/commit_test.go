package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Stop both syncs at the storage boundary. A write that joined after the
// first snapshot must wait for the second sync, even on shutdown.
func TestCommitSnapshotAndClose(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail-%t", fail), func(t *testing.T) {
			c, err := OpenReplayCache(filepath.Join(t.TempDir(), "log"), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			started := make(chan int, 4)
			resume := make(chan struct{}, 2)
			defer close(resume)
			calls := 0
			failure := errors.New("storage error")
			c.syncFile = func(f *os.File) error {
				calls++
				started <- calls
				<-resume
				if fail && calls == 2 {
					return failure
				}
				return f.Sync()
			}
			results := make(chan error, 8)
			write := func(id int) {
				ok, err := c.Accept(strconv.Itoa(id), time.Now())
				if ok != (err == nil) {
					err = fmt.Errorf("unexpected admission result %v, %v", ok, err)
				}
				results <- err
			}
			go write(0)
			if <-started != 1 {
				t.Fatal("expected first sync")
			}
			for i := 1; i < cap(results); i++ {
				go write(i)
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				c.mu.Lock()
				n := c.currentTx
				c.mu.Unlock()
				if n == uint64(cap(results)) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("writers could not join while syncing")
				}
				time.Sleep(time.Millisecond)
			}
			if len(results) != 0 {
				t.Fatal("returned before the first sync")
			}
			closed := make(chan error, 1)
			go func() { closed <- c.Close() }()
			resume <- struct{}{}
			if <-started != 2 {
				t.Fatal("expected second sync")
			}
			if err := <-results; err != nil {
				t.Fatal(err)
			}
			if len(results) != 0 || len(closed) != 0 {
				t.Fatal("returned before the second sync")
			}
			resume <- struct{}{}
			for i := 1; i < cap(results); i++ {
				err := <-results
				if (fail && !errors.Is(err, failure)) || (!fail && err != nil) {
					t.Fatalf("sync result: %v", err)
				}
			}
			if err := <-closed; err != nil {
				t.Fatal(err)
			}
			if calls != 2 {
				t.Fatalf("wanted two durable batches, got %d", calls)
			}
		})
	}
}

func TestConcurrentCommitSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.log")
	now := time.Now()
	c, err := OpenReplayCache(path, now)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.writesSince = replayCompactAfter - 2
	const count = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, err := c.Accept(strconv.Itoa(i), now); !ok || err != nil {
				t.Errorf("admission %d: ok=%v err=%v", i, ok, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := OpenReplayCache(path, now)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	for i := range count {
		if ok, err := next.Accept(strconv.Itoa(i), now); ok || err != nil {
			t.Fatalf("duplicate %d after reopening: ok=%v err=%v", i, ok, err)
		}
	}
}

func BenchmarkDurableAdmission(b *testing.B) {
	for _, workers := range []int{1, 16} {
		b.Run(fmt.Sprintf("writers-%d", workers), func(b *testing.B) {
			c, err := OpenReplayCache(filepath.Join(b.TempDir(), "replay.log"), time.Now())
			if err != nil {
				b.Fatal(err)
			}
			defer c.Close()
			var wg sync.WaitGroup
			b.ResetTimer()
			for id := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := id; i < b.N; i += workers {
						if ok, err := c.Accept(strconv.Itoa(i), time.Now()); err != nil || !ok {
							b.Errorf("admission failed: %v", err)
							return
						}
					}
				}()
			}
			wg.Wait()
			b.StopTimer()
		})
	}
}
