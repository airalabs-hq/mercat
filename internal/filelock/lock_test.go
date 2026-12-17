package filelock_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airalabs-hq/mercat/internal/filelock"
)

func TestWithLockEmptyPathAndErrorPropagation(t *testing.T) {
	called := false
	if err := filelock.WithLock("", func() error {
		called = true
		return nil
	}); err != nil || !called {
		t.Fatalf("expected empty lockPath to run fn directly, called=%v err=%v", called, err)
	}

	wantErr := errors.New("boom")
	lockPath := filepath.Join(t.TempDir(), "nested", "dir", "test.lock")
	err := filelock.WithLock(lockPath, func() error { return wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error propagation %v, got %v", wantErr, err)
	}
	fi, statErr := os.Stat(lockPath)
	if statErr != nil {
		t.Fatalf("expected lock file created at %s: %v", lockPath, statErr)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on lock file, got %o", fi.Mode().Perm())
	}
}

func TestWithLockSerializesConcurrentWorkers(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "contend.lock")
	counterPath := filepath.Join(dir, "counter.txt")
	if err := os.WriteFile(counterPath, []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var inCritical atomic.Int32
	var maxOverlap atomic.Int32

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := filelock.WithLock(lockPath, func() error {
				curIn := inCritical.Add(1)
				for {
					prev := maxOverlap.Load()
					if curIn <= prev || maxOverlap.CompareAndSwap(prev, curIn) {
						break
					}
				}
				defer inCritical.Add(-1)

				raw, rErr := os.ReadFile(counterPath)
				if rErr != nil {
					return rErr
				}
				n, pErr := strconv.Atoi(strings.TrimSpace(string(raw)))
				if pErr != nil {
					return pErr
				}
				time.Sleep(2 * time.Millisecond)
				return os.WriteFile(counterPath, []byte(strconv.Itoa(n+1)), 0o600)
			})
			if err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("WithLock returned error: %v", err)
	}
	raw, err := os.ReadFile(counterPath)
	if err != nil {
		t.Fatal(err)
	}
	finalCount, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if finalCount != workers || maxOverlap.Load() != 1 {
		t.Fatalf("expected strict mutual exclusion (counter=%d, maxOverlap=%d)", finalCount, maxOverlap.Load())
	}
}
