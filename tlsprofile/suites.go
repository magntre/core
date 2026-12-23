package tlsprofile

import (
	"crypto/tls"
	_ "unsafe"
)

//go:linkname defaultSuites crypto/tls.defaultCipherSuitesTLS13
var defaultSuites []uint16

//go:linkname defaultSuitesWithoutAES crypto/tls.defaultCipherSuitesTLS13NoAES
var defaultSuitesWithoutAES []uint16

func init() {
	defaultSuites = []uint16{tls.TLS_AES_256_GCM_SHA384}
	defaultSuitesWithoutAES = []uint16{tls.TLS_AES_256_GCM_SHA384}
}
