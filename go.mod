module github.com/truto/staticgate

go 1.24

// Keep the TLS, certificate and HTTP defaults this gate has always run with:
// customers' old servers depend on them. Raising the go line alone would switch
// to stricter ones.
godebug default=go1.21
