package routes

import "time"

const (
	// maxWork is how many tokens are looked at, again and again: a second or
	// two. The code is of whoever uploads it, and some of it would take hours.
	maxWork = 100_000_000
	// maxTokens is how many are kept in memory, of all the files, and
	// tokenBytes the memory that each one takes at most, with what is known of
	// it.
	maxTokens  = 3_000_000
	tokenBytes = 512
	// checkEvery is the work between two looks at the clock.
	checkEvery = 100_000
)

// budget is what is left to spend on reading some code.
type budget struct {
	work, unchecked int
	tokens          int
	until           time.Time
	// over: something was not read.
	over bool
}

// spend takes some work away. It says whether there was any left.
func (b *budget) spend(n int) bool {
	b.work -= n
	if b.unchecked += n; b.unchecked >= checkEvery {
		b.unchecked = 0
		b.over = b.over || time.Now().After(b.until)
	}
	b.over = b.over || b.work < 0
	return !b.over
}
