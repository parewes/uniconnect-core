//go:build profile && !windows

package main

// Only in a build for measuring: on SIGUSR1 the program writes what its memory is used for to the directory where it runs.

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"syscall"
)

func init() {
	runtime.MemProfileRate = 4096
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGUSR1)
	go func() {
		for range c {
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if f, err := os.Create("memory.txt"); err == nil {
				_, _ = fmt.Fprintf(f, "live heap %d KiB, spans in use %d KiB, idle %d KiB, stacks %d KiB, runtime %d KiB, goroutines %d\n",
					m.HeapAlloc>>10, m.HeapInuse>>10, (m.HeapIdle-m.HeapReleased)>>10, m.StackInuse>>10, (m.MSpanInuse+m.MCacheInuse+m.GCSys+m.OtherSys+m.BuckHashSys)>>10, runtime.NumGoroutine())
				_ = f.Close()
			}
			for name, file := range map[string]string{"heap": "heap.pprof", "goroutine": "goroutines.txt"} {
				if f, err := os.Create(file); err == nil {
					debug := 0
					if name == "goroutine" {
						debug = 1
					}
					_ = pprof.Lookup(name).WriteTo(f, debug)
					_ = f.Close()
				}
			}
			_ = os.WriteFile("done", nil, 0o600)
		}
	}()
}
