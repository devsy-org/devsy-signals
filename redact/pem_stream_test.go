package redact

const (
	pemDashes   = "-----"
	pemBeginRSA = pemDashes + "BEGIN RSA PRIVATE KEY" + pemDashes
	pemEndRSA   = pemDashes + "END RSA PRIVATE KEY" + pemDashes
	pemBodyOne  = "canary-aaaa1111"
	pemBodyTwo  = "canary-bbbb2222"
)
