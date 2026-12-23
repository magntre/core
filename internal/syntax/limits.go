package syntax

const (
	MaxMethods        = 16
	maxBoundSeconds   = 300
	maxUnboundSeconds = 60
)

func LongestLifetime(bound bool) int64 {
	if bound {
		return maxBoundSeconds
	}
	return maxUnboundSeconds
}
