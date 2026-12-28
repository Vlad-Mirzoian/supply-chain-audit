package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// progress shows on a terminal what a scan is doing, because the first scan of a
// project loads data for a minute or two. It writes to the standard error output
// and nothing at all if that is a file or a pipe.
type progress struct {
	mu      sync.Mutex
	on      bool // a person looks at it
	redraw  bool // the terminal can clear a line
	text    string
	started time.Time
	done    chan struct{}
}

func newProgress(quiet bool) *progress {
	return &progress{on: !quiet && isTerminal(os.Stderr), redraw: coloured(os.Stderr)}
}

const clearLine = "\r\x1b[K"

// step shows a new step. Its text comes from ssca and holds no names.
func (p *progress) step(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on {
		return
	}
	p.text, p.started = text, time.Now()
	if !p.redraw {
		fmt.Fprintf(os.Stderr, "ssca: %s\n", text)
		return
	}
	p.draw()
	if p.done == nil {
		p.done = make(chan struct{})
		go p.tick(p.done)
	}
}

func (p *progress) draw() {
	s := fmt.Sprintf("%sssca: %s", clearLine, p.text)
	if d := time.Since(p.started); d >= time.Second {
		s += fmt.Sprintf(" (%d s)", int(d.Seconds()))
	}
	fmt.Fprint(os.Stderr, s)
}

// tick counts the seconds of a step.
func (p *progress) tick(done chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			p.mu.Lock()
			if p.done == done && p.text != "" {
				p.draw()
			}
			p.mu.Unlock()
		}
	}
}

// clear removes the line, so that something else can be written.
func (p *progress) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done != nil {
		p.text = ""
		fmt.Fprint(os.Stderr, clearLine)
	}
}

// stop ends the display; it can be called again.
func (p *progress) stop() {
	p.clear()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done != nil {
		close(p.done)
		p.done = nil
	}
	p.on = false
}
